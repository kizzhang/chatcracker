"""macOS Mach VM process memory scanner and environment diagnostics for WeChat 4.x.

Uses /usr/lib/libSystem.dylib Mach VM APIs (task_for_pid, mach_vm_region,
mach_vm_read_overwrite) directly via ctypes with zero third-party dependencies.
Keys stay strictly in memory and are never printed, logged, or persisted.
"""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import time
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

_LIBSYSTEM = ctypes.CDLL('/usr/lib/libSystem.dylib')

KERN_SUCCESS = 0
VM_REGION_BASIC_INFO_64 = 9
VM_REGION_BASIC_INFO_COUNT_64 = 9
VM_REGION_SUBMAP_INFO_COUNT_64 = 19
VM_PROT_READ = 1
VM_PROT_WRITE = 2
VM_PROT_EXECUTE = 4

PAGE = 4096
ANCHOR = b'com.Tencent.WCDB.Config.Cipher'
MASK = bytes.fromhex('d2c7442458020000004889442450488b450048844c2448488944254048584c24')
LITERAL = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")
HEX64_LOWER = re.compile(rb"(?<![0-9a-fA-F])([0-9a-f]{64})(?![0-9a-fA-F])")

# Maximum single leaf region size to scan in one pass.
MAX_SCAN_REGION_BYTES = 512 * 1024 * 1024
READ_CHUNK_BYTES = 8 * 1024 * 1024


class VmRegionBasicInfo64(ctypes.Structure):
    # Matches macOS <mach/vm_region.h> #pragma pack(4) layout (sizeof == 36).
    _pack_ = 4
    _fields_ = [
        ('protection', ctypes.c_int32),
        ('max_protection', ctypes.c_int32),
        ('inheritance', ctypes.c_uint32),
        ('shared', ctypes.c_uint32),
        ('reserved', ctypes.c_uint32),
        ('offset', ctypes.c_uint64),
        ('behavior', ctypes.c_int32),
        ('user_wired_count', ctypes.c_uint16),
    ]


class VmRegionSubmapInfo64(ctypes.Structure):
    # Matches macOS <mach/vm_region.h> vm_region_submap_info_64 (sizeof == 76, protection@0, is_submap@48).
    _pack_ = 4
    _fields_ = [
        ('protection', ctypes.c_int32),
        ('max_protection', ctypes.c_int32),
        ('inheritance', ctypes.c_uint32),
        ('offset', ctypes.c_uint64),
        ('user_tag', ctypes.c_uint32),
        ('pages_resident', ctypes.c_uint32),
        ('pages_shared_now_private', ctypes.c_uint32),
        ('pages_swapped_out', ctypes.c_uint32),
        ('pages_dirtied', ctypes.c_uint32),
        ('ref_count', ctypes.c_uint32),
        ('shadow_depth', ctypes.c_uint16),
        ('external_pager', ctypes.c_uint8),
        ('share_mode', ctypes.c_uint8),
        ('is_submap', ctypes.c_uint32),
        ('behavior', ctypes.c_int32),
        ('object_id', ctypes.c_uint32),
        ('user_wired_count', ctypes.c_uint16),
        ('pages_reusable', ctypes.c_uint32),
        ('object_id_full', ctypes.c_uint64),
    ]


_LIBSYSTEM.task_for_pid.argtypes = [
    ctypes.c_uint32,
    ctypes.c_int32,
    ctypes.POINTER(ctypes.c_uint32),
]
_LIBSYSTEM.task_for_pid.restype = ctypes.c_int32

_LIBSYSTEM.mach_port_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
_LIBSYSTEM.mach_port_deallocate.restype = ctypes.c_int32

_LIBSYSTEM.mach_vm_region.argtypes = [
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.c_int32,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(ctypes.c_uint32),
]
_LIBSYSTEM.mach_vm_region.restype = ctypes.c_int32

_LIBSYSTEM.mach_vm_region_recurse.argtypes = [
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint32),
]
_LIBSYSTEM.mach_vm_region_recurse.restype = ctypes.c_int32

_LIBSYSTEM.mach_vm_read_overwrite.argtypes = [
    ctypes.c_uint32,
    ctypes.c_uint64,
    ctypes.c_uint64,
    ctypes.c_uint64,
    ctypes.POINTER(ctypes.c_uint64),
]
_LIBSYSTEM.mach_vm_read_overwrite.restype = ctypes.c_int32


def mach_task_self() -> int:
    return int(ctypes.c_uint32.in_dll(_LIBSYSTEM, 'mach_task_self_').value)


def target_owner_uid() -> int:
    """Return invoking user UID even when running via sudo."""
    sudo_uid = os.environ.get('SUDO_UID')
    if os.geteuid() == 0 and sudo_uid and sudo_uid.isdigit():
        return int(sudo_uid)
    return os.getuid()


def target_home_dir() -> Path:
    """Return invoking user's home directory even when running via sudo."""
    sudo_user = os.environ.get('SUDO_USER')
    if os.geteuid() == 0 and sudo_user:
        try:
            import pwd
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    return Path.home()


def verify_raw_key(key: bytes, page: bytes, salt: Optional[bytes] = None) -> bool:
    """Verify a 32-byte SQLCipher 4 raw encryption key against page 1 HMAC-SHA512."""
    if len(key) != 32 or len(page) != PAGE:
        return False
    effective_salt = salt if salt is not None else page[:16]
    if len(effective_salt) != 16:
        return False
    msalt = bytes(b ^ 0x3A for b in effective_salt)
    mkey = hashlib.pbkdf2_hmac('sha512', key, msalt, 2, dklen=32)
    computed = hmac.new(mkey, page[16:4032] + struct.pack('<I', 1), hashlib.sha512).digest()
    return hmac.compare_digest(computed, page[-64:])


def derive_and_verify_key(passphrase_or_raw: bytes, page: bytes, salt: Optional[bytes] = None) -> Optional[Tuple[bytes, bytes]]:
    """Verify either a direct 32-byte raw enc_key or a pre-KDF SQLCipher 4 key (256,000 iter).

    Returns (enc_key_32_bytes, salt_16_bytes) on match, or None.
    """
    if len(page) != PAGE:
        return None
    effective_salt = salt if salt is not None else page[:16]
    if len(effective_salt) != 16:
        return None
    if len(passphrase_or_raw) == 32 and verify_raw_key(passphrase_or_raw, page, effective_salt):
        return passphrase_or_raw, effective_salt
    if passphrase_or_raw:
        derived = hashlib.pbkdf2_hmac('sha512', passphrase_or_raw, effective_salt, 256000, dklen=32)
        if verify_raw_key(derived, page, effective_salt):
            return derived, effective_salt
    return None


def check_sip_enabled() -> Optional[bool]:
    try:
        proc = subprocess.run(['csrutil', 'status'], capture_output=True, text=True, timeout=5)
        out = (proc.stdout + proc.stderr).lower()
        if 'enabled' in out:
            return True
        if 'disabled' in out:
            return False
    except Exception:
        pass
    return None


def inspect_wechat_app(app_path: Path = Path('/Applications/WeChat.app')) -> Dict[str, object]:
    info: Dict[str, object] = {
        'path': str(app_path),
        'exists': app_path.is_dir(),
        'version': None,
        'build': None,
        'bundle_id': None,
        'hardened_runtime': None,
        'app_sandbox': None,
        'get_task_allow': None,
        'team_identifier': None,
        'adhoc_signed': None,
    }
    if not app_path.is_dir():
        return info
    plist_path = app_path / 'Contents' / 'Info.plist'
    if plist_path.is_file():
        try:
            with plist_path.open('rb') as stream:
                pl = plistlib.load(stream)
            info['version'] = pl.get('CFBundleShortVersionString')
            info['build'] = pl.get('CFBundleVersion')
            info['bundle_id'] = pl.get('CFBundleIdentifier')
        except Exception:
            pass
    try:
        proc = subprocess.run(
            ['codesign', '-dv', '--entitlements', '-', str(app_path)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        combined = proc.stderr + '\n' + proc.stdout
        flags_match = re.search(r'flags=0x[0-9a-fA-F]+\(([^)]*)\)', combined)
        if flags_match:
            flags_text = flags_match.group(1)
            info['hardened_runtime'] = 'runtime' in flags_text
            info['adhoc_signed'] = 'adhoc' in flags_text
        elif 'Signature=adhoc' in combined:
            info['hardened_runtime'] = False
            info['adhoc_signed'] = True
        team_match = re.search(r'TeamIdentifier=(\S+)', combined)
        if team_match:
            team = team_match.group(1)
            info['team_identifier'] = None if team == 'not' else team
        if 'com.apple.security.app-sandbox' in combined:
            info['app_sandbox'] = True
        elif proc.returncode == 0:
            info['app_sandbox'] = False
        info['get_task_allow'] = 'com.apple.security.get-task-allow' in combined
    except Exception:
        pass
    return info


def find_wechat_pids() -> List[int]:
    """Return PIDs of running macOS WeChat main processes owned by the current user."""
    owner_uid = target_owner_uid()
    try:
        proc = subprocess.run(
            ['ps', '-axo', 'pid=,uid=,comm='],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except Exception:
        return []
    if proc.returncode != 0:
        return []
    pids: List[int] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid = int(parts[0])
        uid = int(parts[1])
        comm = parts[2].strip()
        if uid != owner_uid:
            continue
        # Match /Applications/WeChat.app/Contents/MacOS/WeChat or custom debug copy .../Contents/MacOS/WeChat
        if comm.endswith('/Contents/MacOS/WeChat') or comm == 'WeChat':
            pids.append(pid)
    return pids


def open_task(pid: int) -> int:
    """Attach to target PID via task_for_pid, returning Mach task port."""
    if pid == os.getpid():
        return mach_task_self()
    task = ctypes.c_uint32(0)
    kr = _LIBSYSTEM.task_for_pid(mach_task_self(), pid, ctypes.byref(task))
    if kr != KERN_SUCCESS:
        raise PermissionError(f'task_for_pid(pid={pid}) 失败，kern_return={kr}')
    return int(task.value)


def close_task(task: int) -> None:
    if task and task != mach_task_self():
        _LIBSYSTEM.mach_port_deallocate(mach_task_self(), task)


def iter_readable_regions(task: int, writable_only: bool = True) -> Iterable[Tuple[int, int]]:
    """Enumerate leaf readable Mach VM regions, recursing into macOS heap submaps."""
    address = ctypes.c_uint64(0)
    depth = ctypes.c_uint32(0)
    while True:
        size = ctypes.c_uint64(0)
        info = VmRegionSubmapInfo64()
        count = ctypes.c_uint32(VM_REGION_SUBMAP_INFO_COUNT_64)
        kr = _LIBSYSTEM.mach_vm_region_recurse(
            task,
            ctypes.byref(address),
            ctypes.byref(size),
            ctypes.byref(depth),
            ctypes.byref(info),
            ctypes.byref(count),
        )
        if kr != KERN_SUCCESS:
            break
        region_base = int(address.value)
        region_size = int(size.value)
        if info.is_submap:
            depth.value += 1
            continue
        if region_size == 0:
            break
        prot = info.protection
        is_readable = bool(prot & VM_PROT_READ)
        is_writable = bool(prot & VM_PROT_WRITE)
        is_exec = bool(prot & VM_PROT_EXECUTE)
        if is_readable and region_size <= MAX_SCAN_REGION_BYTES:
            if writable_only:
                if is_writable and not is_exec:
                    yield region_base, region_size
            else:
                if not is_exec:
                    yield region_base, region_size
        next_addr = region_base + region_size
        if next_addr <= region_base:
            break
        address.value = next_addr


def read_task_memory(task: int, address: int, size: int) -> Optional[bytes]:
    if size <= 0:
        return b''
    buf = ctypes.create_string_buffer(size)
    out_size = ctypes.c_uint64(0)
    kr = _LIBSYSTEM.mach_vm_read_overwrite(
        task,
        ctypes.c_uint64(address),
        ctypes.c_uint64(size),
        ctypes.c_uint64(ctypes.addressof(buf)),
        ctypes.byref(out_size),
    )
    if kr != KERN_SUCCESS or out_size.value == 0:
        return None
    return buf.raw[: out_size.value]


def iter_memory_blocks(
    task: int,
    regions: List[Tuple[int, int]],
    deadline: Optional[float] = None,
) -> Iterable[Tuple[int, bytes]]:
    for base, size in regions:
        for offset in range(0, size, READ_CHUNK_BYTES):
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError('WeChat 进程内存扫描超时')
            n = min(READ_CHUNK_BYTES + 256, size - offset)
            data = read_task_memory(task, base + offset, n)
            if data:
                yield base + offset, data


def _test_key_candidate(
    key: bytes,
    explicit_salt: bytes,
    pages: Dict[str, bytes],
    keys: Dict[str, Tuple[bytes, bytes]],
    tested: Set[Tuple[bytes, bytes]],
) -> None:
    token = (key, explicit_salt)
    if len(key) != 32 or token in tested:
        return
    tested.add(token)
    for rel, page in pages.items():
        if rel in keys:
            continue
        if verify_raw_key(key, page):
            keys[rel] = (key, page[:16])
        elif len(explicit_salt) == 16 and verify_raw_key(key, page, explicit_salt):
            keys[rel] = (key, explicit_salt)


def scan_candidates_in_blob(
    blob: bytes,
    pages: Dict[str, bytes],
    keys: Dict[str, Tuple[bytes, bytes]],
    tested: Set[Tuple[bytes, bytes]],
    salt_hex_index: Optional[Dict[bytes, List[str]]] = None,
) -> None:
    # 1. Scan SQLCipher x'<hex>' literals (64..192 hex chars)
    for match in LITERAL.finditer(blob):
        text = match.group(1).decode('ascii')
        material = bytes.fromhex(text[: len(text) & ~1])
        for offset in range(0, max(1, len(material) - 31), 16):
            key = material[offset : offset + 32]
            explicit = material[offset + 32 : offset + 48]
            _test_key_candidate(key, explicit, pages, keys, tested)
            if len(keys) == len(pages):
                return

    # 2. Fast salt-anchored ASCII hex scan (<64-hex-key><32-hex-salt> without x'...')
    if salt_hex_index:
        for salt_hex, rels in salt_hex_index.items():
            if all(r in keys for r in rels):
                continue
            pos = 0
            while (pos := blob.find(salt_hex, pos)) >= 0:
                if pos >= 64:
                    key_hex = blob[pos - 64 : pos]
                    try:
                        key = bytes.fromhex(key_hex.decode('ascii'))
                        salt = bytes.fromhex(salt_hex.decode('ascii'))
                        _test_key_candidate(key, salt, pages, keys, tested)
                    except (ValueError, UnicodeDecodeError):
                        pass
                pos += 1
                if len(keys) == len(pages):
                    return


    # 3. Standalone 64-char lowercase hex strings (fast 2-iter raw-key check)
    for match in HEX64_LOWER.finditer(blob):
        try:
            key = bytes.fromhex(match.group(1).decode('ascii'))
        except ValueError:
            continue
        _test_key_candidate(key, b'', pages, keys, tested)
        if len(keys) == len(pages):
            return


def scan_raw_salt_neighborhood(
    blob: bytes,
    pages: Dict[str, bytes],
    keys: Dict[str, Tuple[bytes, bytes]],
    tested: Set[Tuple[bytes, bytes]],
) -> None:
    """Fallback pass: locate raw 16-byte page-1 salts in RAM and test adjacent 32-byte slots."""
    for rel, page in pages.items():
        if rel in keys:
            continue
        salt = page[:16]
        pos = 0
        hits = 0
        while (pos := blob.find(salt, pos)) >= 0 and hits < 64:
            hits += 1
            start = max(0, (pos - 256) & ~7)
            end = min(len(blob) - 32, pos + 256)
            for off in range(start, end + 1, 8):
                cand = blob[off : off + 32]
                token = (cand, salt)
                if token in tested:
                    continue
                tested.add(token)
                if verify_raw_key(cand, page, salt):
                    keys[rel] = (cand, salt)
                    break
            if rel in keys:
                break
            pos += 1


def recover_keys_from_task(
    task: int,
    pages: Dict[str, bytes],
    timeout: int = 120,
    verbose_cb: Optional[Callable[..., None]] = None,
    pid: int = 0,
) -> Dict[str, Tuple[bytes, bytes]]:
    """Scan a Mach task's memory to recover and HMAC-verify all SQLCipher 4 DB keys."""
    keys: Dict[str, Tuple[bytes, bytes]] = {}
    tested: Set[Tuple[bytes, bytes]] = set()
    deadline = time.monotonic() + timeout

    salt_hex_index: Dict[bytes, List[str]] = {}
    for rel, page in pages.items():
        sh = page[:16].hex().encode('ascii')
        salt_hex_index.setdefault(sh, []).append(rel)
        sh_upper = sh.upper()
        if sh_upper != sh:
            salt_hex_index.setdefault(sh_upper, []).append(rel)

    # Pass 1: Writable non-executable regions (heap/malloc submaps) — fast path
    rw_regions = list(iter_readable_regions(task, writable_only=True))
    total_bytes = sum(sz for _, sz in rw_regions)
    anchors: Set[int] = set()
    for base, data in iter_memory_blocks(task, rw_regions, deadline):
        scan_candidates_in_blob(data, pages, keys, tested, salt_hex_index)
        pos = 0
        while (pos := data.find(ANCHOR, pos)) >= 0:
            anchors.add(base + pos)
            pos += 1
        if len(keys) == len(pages):
            if verbose_cb:
                verbose_cb(
                    event='memory_pass',
                    pid=pid,
                    regions=len(rw_regions),
                    scanned_mb=round(total_bytes / 1048576, 1),
                    validated_databases=len(keys),
                    total=len(pages),
                )
            return keys

    if verbose_cb:
        verbose_cb(
            event='memory_pass',
            pid=pid,
            regions=len(rw_regions),
            scanned_mb=round(total_bytes / 1048576, 1),
            validated_databases=len(keys),
            total=len(pages),
        )

    # Pass 2: WCDB Config.Cipher pointer chasing if anchor strings were found
    if anchors and len(keys) < len(pages):
        pairs = [struct.pack('<QQ', a, len(ANCHOR)) for a in anchors]
        pattern = re.compile(b'|'.join(re.escape(p) for p in pairs))
        visited: Set[int] = set()
        for base, data in iter_memory_blocks(task, rw_regions, deadline):
            for match in pattern.finditer(data):
                address = base + match.start()
                if address in visited:
                    continue
                visited.add(address)
                node = read_task_memory(task, address - 0x10, 0x50)
                if not node or len(node) < 0x40:
                    continue
                ptr = struct.unpack_from('<Q', node, 0x28)[0]
                if not 0x10000 <= ptr < 0x800000000000:
                    continue
                obj = read_task_memory(task, ptr + 0x88, 0x28)
                if not obj or len(obj) < 0x18:
                    continue
                bptr, length = struct.unpack_from('<QQ', obj, 8)
                if not (0 < length <= 1024 and 0x10000 <= bptr < 0x800000000000):
                    continue
                blob = read_task_memory(task, bptr, length)
                if blob and len(blob) == length:
                    unmasked = bytes(v ^ MASK[i % len(MASK)] for i, v in enumerate(blob))
                    scan_candidates_in_blob(unmasked, pages, keys, tested, salt_hex_index)
                    scan_candidates_in_blob(blob, pages, keys, tested, salt_hex_index)
            if len(keys) == len(pages):
                break
        if verbose_cb:
            verbose_cb(event='config_pass', pid=pid, validated_databases=len(keys), total=len(pages))

    # Pass 3: Raw 16-byte salt neighborhood scan in RW regions (handles SQLCipher cipher_ctx in RAM)
    if len(keys) < len(pages):
        for _base, data in iter_memory_blocks(task, rw_regions, deadline):
            scan_raw_salt_neighborhood(data, pages, keys, tested)
            if len(keys) == len(pages):
                break
        if verbose_cb:
            verbose_cb(event='salt_neighborhood_pass', pid=pid, validated_databases=len(keys), total=len(pages))

    return keys


def recover_keys_from_wechat(
    files: Dict[str, Path],
    timeout: int = 120,
    verbose_cb: Optional[Callable[..., None]] = None,
) -> Dict[str, Tuple[bytes, bytes]]:
    """Recover verified SQLCipher 4 keys from running macOS WeChat processes."""
    if not files:
        raise ValueError('未发现可解密的微信数据库')
    pages: Dict[str, bytes] = {}
    for rel, path in files.items():
        with path.open('rb') as stream:
            pages[rel] = stream.read(PAGE)

    pids = find_wechat_pids()
    if not pids:
        raise RuntimeError('未检测到当前用户运行中的 WeChat 进程；请先启动并登录微信')

    keys: Dict[str, Tuple[bytes, bytes]] = {}
    attach_errors: List[str] = []
    for pid in pids:
        try:
            task = open_task(pid)
        except PermissionError as error:
            attach_errors.append(str(error))
            if verbose_cb:
                verbose_cb(event='process_unavailable', pid=pid)
            continue
        try:
            remaining_pages = {rel: p for rel, p in pages.items() if rel not in keys}
            found = recover_keys_from_task(
                task,
                remaining_pages,
                timeout=timeout,
                verbose_cb=verbose_cb,
                pid=pid,
            )
            keys.update(found)
            if len(keys) == len(files):
                return keys
        except TimeoutError:
            if verbose_cb:
                verbose_cb(event='scan_timeout', pid=pid)
        finally:
            close_task(task)

    if not keys and attach_errors:
        app_info = inspect_wechat_app()
        sip = check_sip_enabled()
        hints = []
        if os.geteuid() != 0:
            hints.append('需要使用 sudo 在终端运行（macOS task_for_pid 要求 root 或调试授权）')
        if app_info.get('hardened_runtime') and sip is not False:
            hints.append(
                '当前 /Applications/WeChat.app 启用了 Hardened Runtime 且系统已开启 SIP，'
                'macOS 内核会阻止读取进程内存；请参阅 references/macos-wechat.md 中的安全说明'
            )
        detail = '；'.join(hints) if hints else '; '.join(attach_errors)
        raise PermissionError(f'无法附加到 WeChat 进程读取内存：{detail}')
    return keys


def _parse_hex_material(text: str) -> List[Tuple[bytes, Optional[bytes]]]:
    """Extract (key_bytes, optional_salt_bytes) candidates from a hex or x'...' string."""
    cleaned = text.strip()
    if cleaned.lower().startswith("x'") and cleaned.endswith("'"):
        cleaned = cleaned[2:-1]
    elif cleaned.lower().startswith('0x'):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        return []
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return []
    results: List[Tuple[bytes, Optional[bytes]]] = []
    if len(raw) == 32:
        results.append((raw, None))
    elif len(raw) == 48:
        results.append((raw[:32], raw[32:48]))
    elif len(raw) > 48:
        for off in range(0, len(raw) - 31, 16):
            results.append((raw[off : off + 32], raw[off + 32 : off + 48] if off + 48 <= len(raw) else None))
    return results


def load_and_verify_keys_from_stdin(
    files: Dict[str, Path],
    raw_input: Optional[str] = None,
) -> Dict[str, Tuple[bytes, bytes]]:
    """Read key material from stdin (JSON or line-separated hex) and verify via HMAC-SHA512.

    Supports:
    - JSON dict mapping relative path or db filename -> hex key / x'...' / {"enc_key": ..., "key": ...}
    - JSON list of hex strings
    - Plain text lines containing 64-hex or 96-hex keys (or x'...')
    """
    payload = sys.stdin.read() if raw_input is None else raw_input
    if not payload or not payload.strip():
        raise ValueError('标准输入为空，未收到任何密钥材料')

    pages: Dict[str, bytes] = {}
    for rel, path in files.items():
        with path.open('rb') as stream:
            pages[rel] = stream.read(PAGE)

    candidates: List[Tuple[bytes, Optional[bytes]]] = []
    preferred: Dict[str, List[Tuple[bytes, Optional[bytes]]]] = {}

    stripped = payload.strip()
    parsed_json = None
    if stripped.startswith('{') or stripped.startswith('['):
        try:
            parsed_json = json.loads(stripped)
        except ValueError:
            parsed_json = None

    if isinstance(parsed_json, dict):
        for k, v in parsed_json.items():
            hex_values: List[str] = []
            if isinstance(v, str):
                hex_values.append(v)
            elif isinstance(v, dict):
                for field in ('enc_key', 'raw_key', 'key', 'pragma_key'):
                    if isinstance(v.get(field), str):
                        hex_values.append(v[field])
            for hv in hex_values:
                items = _parse_hex_material(hv)
                preferred.setdefault(str(k), []).extend(items)
                candidates.extend(items)
    elif isinstance(parsed_json, list):
        for item in parsed_json:
            if isinstance(item, str):
                candidates.extend(_parse_hex_material(item))
            elif isinstance(item, dict):
                for field in ('enc_key', 'raw_key', 'key', 'pragma_key'):
                    if isinstance(item.get(field), str):
                        candidates.extend(_parse_hex_material(item[field]))
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            for token in re.split(r'[\s,=]+', line):
                candidates.extend(_parse_hex_material(token))

    keys: Dict[str, Tuple[bytes, bytes]] = {}
    for rel, page in pages.items():
        # Try database-specific entries first, then global pool
        pool: List[Tuple[bytes, Optional[bytes]]] = []
        for lookup in (rel, Path(rel).name, Path(rel).stem):
            if lookup in preferred:
                pool.extend(preferred[lookup])
        pool.extend(candidates)
        seen: Set[Tuple[bytes, Optional[bytes]]] = set()
        for raw_key, explicit_salt in pool:
            token = (raw_key, explicit_salt)
            if token in seen:
                continue
            seen.add(token)
            verified = derive_and_verify_key(raw_key, page, explicit_salt)
            if verified is not None:
                keys[rel] = verified
                break
    return keys
