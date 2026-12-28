"""Read the current macOS user's WeChat 4.x SQLCipher 4 data; never persist keys.

Ported from kizzhang/chatcracker (wechat_backend.py) for macOS. Uses macOS
CommonCrypto (AES-256-CBC) and Mach VM APIs with zero third-party Python
dependencies, compatible with macOS system Python 3.9+.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import time
from typing import Dict, List, Optional, Tuple

import macos_crypto as crypto
import macos_memory as memory

PAGE = 4096
RESERVE = 80
MAGIC = b'SQLite format 3\x00'
TZ = timezone.utc

# macOS standard root-level system symlinks (/var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc)
_MACOS_SYSTEM_SYMLINKS = {Path('/var'), Path('/tmp'), Path('/etc')}


def now() -> str:
    return datetime.now(TZ).isoformat()


def _json_default(value: object) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode('utf-8', 'replace')
    return repr(value)


def emit(**data: object) -> None:
    print(json.dumps(data, ensure_ascii=False, default=_json_default), flush=True)


def timestamp_to_utc_iso(value: object) -> Optional[str]:
    if not isinstance(value, (int, float)) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, tz=TZ).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sqlite_readonly_uri(path: Path) -> str:
    return path.resolve().as_uri() + '?mode=ro&immutable=1'


def assert_no_plaintext_wal(path: Path) -> None:
    wal_path = path.with_name(path.name + '-wal')
    try:
        wal_bytes = wal_path.stat().st_size
    except FileNotFoundError:
        return
    if wal_bytes:
        raise RuntimeError(
            f'存在非空明文 WAL，拒绝执行不可变查询：{wal_path}（{wal_bytes} 字节）。'
            '请查询已完成且保持静态的快照。'
        )


def is_utf8(data: bytes) -> bool:
    try:
        data.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False


def ro_open(path: Path) -> sqlite3.Connection:
    assert_no_plaintext_wal(path)
    conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True)
    conn.execute('PRAGMA query_only=ON')
    conn.execute('PRAGMA trusted_schema=OFF')
    conn.text_factory = lambda b: b.decode('utf-8') if is_utf8(b) else b
    try:
        assert_no_plaintext_wal(path)
    except Exception:
        conn.close()
        raise
    return conn


def _has_unsafe_symlink_component(path: Path) -> bool:
    """Reject symlink components in output path while allowing macOS /var, /tmp, /etc."""
    current = path.absolute()
    while True:
        if current.exists() or current.is_symlink():
            if current.is_symlink() and current not in _MACOS_SYSTEM_SYMLINKS:
                return True
        if current.parent == current:
            return False
        current = current.parent


def assert_safe_output(db_dir: Path, out_dir: Path) -> None:
    source = db_dir.resolve()
    output = out_dir.resolve(strict=False)
    if source == output or source in output.parents or output in source.parents:
        raise ValueError('输出目录必须与源目录树分离，且不能是源目录的祖先目录')
    if out_dir.exists() or out_dir.is_symlink():
        raise FileExistsError(f'输出路径已存在；请选择一个全新目录：{out_dir}')
    if _has_unsafe_symlink_component(out_dir.parent):
        raise ValueError('输出路径不得经过用户态符号链接')


def verify(key: bytes, page: bytes, salt: Optional[bytes] = None) -> bool:
    return memory.verify_raw_key(key, page, salt)


def page_auth(page: bytes, number: int, mkey: bytes) -> bool:
    start = 16 if number == 1 else 0
    computed = hmac.new(mkey, page[start:4032] + struct.pack('<I', number), hashlib.sha512).digest()
    return hmac.compare_digest(computed, page[-64:])


def page_decrypt(aes: crypto.CommonCryptoAes256, page: bytes, number: int) -> bytes:
    if len(page) != PAGE:
        raise RuntimeError('数据库页不完整（非 4096 字节）')
    start = 16 if number == 1 else 0
    plain = aes.decrypt(page[4016:4032], page[start:4016])
    return (MAGIC if number == 1 else b'') + plain + bytes(RESERVE)


def stat_signature(path: Path) -> Tuple[int, int]:
    st = path.stat()
    return (st.st_size, st.st_mtime_ns)


class WalIndexChanging(RuntimeError):
    """The two WAL-index header copies disagree (SQLite is mid-update); retry."""


def read_shm_header(path: Path) -> bytes:
    if not path.exists():
        return b''
    with path.open('rb') as stream:
        return stream.read(96)


def checksum(data: bytes, endian: str, state: Tuple[int, int] = (0, 0)) -> Tuple[int, int]:
    values = struct.unpack(endian + str(len(data) // 4) + 'I', data)
    a, b = state
    for index in range(0, len(values), 2):
        a = (a + values[index] + b) & 0xFFFFFFFF
        b = (b + values[index + 1] + a) & 0xFFFFFFFF
    return a, b


def wal_index_state(header: bytes) -> Optional[Dict[str, object]]:
    if not header:
        return None
    if len(header) != 96 or header[:48] != header[48:96]:
        raise WalIndexChanging('WAL-index 正在更新或被截断；重试捕获')
    version, _, _, initialized, _, page_size, frames, _ = struct.unpack_from('<IIIBBHII', header)
    if version != 3007000 or initialized != 1 or not (page_size == PAGE or (page_size == 0 and frames == 0)):
        raise RuntimeError('不支持的 WAL-index 头格式')
    if checksum(header[:40], '<') != struct.unpack_from('<II', header, 40):
        raise RuntimeError('WAL-index 校验和失败')
    return {'frames': frames, 'salt': header[32:40].hex()}


def stable_capture(source: Path, dest: Path) -> Tuple[bytes, Dict[str, object]]:
    wal_path = Path(str(source) + '-wal')
    shm_path = Path(str(source) + '-shm')
    for attempt in range(12):
        before = stat_signature(source)
        try:
            shm_before = read_shm_header(shm_path)
            wal_before = wal_path.read_bytes() if wal_path.exists() else b''
            shutil.copyfile(source, dest)
            wal_after = wal_path.read_bytes() if wal_path.exists() else b''
            shm_after = read_shm_header(shm_path)
        except FileNotFoundError:
            time.sleep(0.15)
            continue
        after = stat_signature(source)
        if before == after and wal_before == wal_after and shm_before == shm_after:
            try:
                wal_index = wal_index_state(shm_before)
            except WalIndexChanging:
                time.sleep(0.15)
                continue
            digest = sha256_file(dest)
            return wal_before, {
                'captured_at': now(),
                'source_bytes': before[0],
                'source_mtime_ns': before[1],
                'wal_bytes': len(wal_before),
                'wal_index_frames': wal_index['frames'] if wal_index else None,
                'wal_index': wal_index,
                'capture_attempts': attempt + 1,
                'encrypted_copy_sha256': digest,
            }
        time.sleep(0.15)
    raise RuntimeError('源数据库持续写入，无法完成稳定快照捕获：' + source.name)


def committed_wal(
    wal: bytes,
    aes: crypto.CommonCryptoAes256,
    mkey: bytes,
    wal_index: Optional[Dict[str, object]] = None,
) -> Tuple[List[Tuple[int, bytes]], Dict[str, object]]:
    expected_frames = wal_index['frames'] if wal_index is not None else None
    metadata: Dict[str, object] = {
        'wal_processed': True,
        'valid_frames': 0,
        'applied_frames': 0,
        'committed_pages': None,
        'tail': 'none',
    }
    if not wal:
        if expected_frames:
            raise RuntimeError('WAL-index 引用了缺失的已提交帧')
        return [], metadata
    if len(wal) < 32:
        raise RuntimeError('非空 WAL 文件头不完整')
    magic, version, page_size = struct.unpack_from('>III', wal)
    if magic not in (0x377F0682, 0x377F0683) or page_size != PAGE or version != 3007000:
        raise RuntimeError('不支持的 WAL 格式')
    endian = '<' if magic == 0x377F0682 else '>'
    state = checksum(wal[:24], endian)
    if state != struct.unpack_from('>II', wal, 24):
        raise RuntimeError('WAL 头校验和失败')
    salt = wal[16:24]
    if wal_index is not None and wal_index['salt'] != salt.hex():
        raise RuntimeError('WAL-index 代次与 WAL 头不一致')
    frames: List[Tuple[int, bytes]] = []
    committed = 0
    mode: Optional[str] = None
    stop = len(wal) - 4119
    if expected_frames is not None:
        if len(wal) < 32 + int(expected_frames) * 4120:
            raise RuntimeError('WAL-index 引用了缺失的已提交帧')
        stop = 32 + int(expected_frames) * 4120
    for offset in range(32, stop, 4120):
        header = wal[offset : offset + 24]
        if header[8:16] != salt:
            if any(wal[later + 8 : later + 16] == salt for later in range(offset + 4120, stop, 4120)):
                raise RuntimeError('WAL 帧 salt 不一致；拒绝可能损坏的 WAL')
            metadata['tail'] = 'stale_generation'
            break
        number, commit_size = struct.unpack_from('>II', header)
        if number == 0 or number > 0xFFFFFFFE:
            raise RuntimeError('无效的 WAL 页号')
        page = wal[offset + 24 : offset + 4120]
        if not page_auth(page, number, mkey):
            raise RuntimeError('WAL 页 HMAC 校验失败')
        plain = page_decrypt(aes, page, number)
        expected = struct.unpack_from('>II', header, 16)
        possibilities = ('encrypted', 'plaintext') if mode is None else (mode,)
        for candidate in possibilities:
            check = checksum(header[:8] + (page if candidate == 'encrypted' else plain), endian, state)
            if check == expected:
                mode, state = candidate, check
                break
        else:
            raise RuntimeError('WAL 帧校验和失败')
        frames.append((number, plain))
        if commit_size:
            committed = len(frames)
            metadata['committed_pages'] = commit_size
    metadata['valid_frames'] = len(frames)
    metadata['applied_frames'] = committed
    metadata['checksum_mode'] = mode
    metadata['uncommitted_frames_ignored'] = len(frames) - committed
    metadata['trailing_bytes'] = max(0, len(wal) - 32) % 4120
    if expected_frames is None and metadata['trailing_bytes']:
        raise RuntimeError('WAL 存在不完整尾帧，且无 WAL-index 可验证提交边界')
    if expected_frames is not None and (len(frames) != expected_frames or committed != expected_frames):
        raise RuntimeError('WAL 提交边界与稳定的 WAL-index 不一致')
    return frames[:committed], metadata


def validate_database(path: Path) -> Dict[str, object]:
    before = stat_signature(path)
    with closing(ro_open(path)) as conn:
        schema = conn.execute(
            "SELECT name, sql, rootpage FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        tables = [{'name': row[0], 'sql': row[1]} for row in schema]
        scope = 'database'
        try:
            check = [row[0] for row in conn.execute('PRAGMA quick_check')]
            if check != ['ok']:
                raise RuntimeError('SQLite quick_check 失败')
        except sqlite3.OperationalError:
            virtual = [
                row for row in schema
                if row[2] == 0 and (row[1] or '').upper().startswith('CREATE VIRTUAL TABLE')
            ]
            if not virtual or not all(
                'USING FTS5' in (row[1] or '').upper() and 'MMFtsTokenizer' in (row[1] or '')
                for row in virtual
            ):
                raise
            physical = ['sqlite_schema'] + [row[0] for row in schema if row[2] > 0]
            for name in physical:
                result = [
                    row[0] for row in conn.execute('PRAGMA quick_check("' + name.replace('"', '""') + '")')
                ]
                if result != ['ok']:
                    raise RuntimeError('物理表 quick_check 失败')
            scope = 'all_physical_tables_and_schema; custom_FTS_tokenizer_semantics_not_checked'
    digest = sha256_file(path)
    if before != stat_signature(path):
        raise RuntimeError('校验期间快照数据库发生变化')
    assert_no_plaintext_wal(path)
    return {
        'quick_check': 'ok',
        'quick_check_scope': scope,
        'tables': tables,
        'snapshot_sha256': digest,
        'bytes': before[0],
    }


def snapshot_one(source: Path, dest: Path, key: bytes, salt: bytes) -> Dict[str, object]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    encrypted_copy = dest.with_suffix('.capture')
    wal, info = stable_capture(source, encrypted_copy)
    mkey = hashlib.pbkdf2_hmac('sha512', key, bytes(v ^ 0x3A for v in salt), 2, dklen=32)
    blank_pages = 0
    authenticated = 0
    with crypto.CommonCryptoAes256(key) as aes:
        try:
            with encrypted_copy.open('rb') as inp, dest.open('xb') as out:
                number = 1
                while True:
                    page = inp.read(PAGE)
                    if not page:
                        break
                    if page == bytes(PAGE) and number != 1:
                        out.write(page)
                        blank_pages += 1
                    else:
                        if not page_auth(page, number, mkey):
                            raise RuntimeError(f'数据库第 {number} 页 HMAC 认证失败')
                        out.write(page_decrypt(aes, page, number))
                        authenticated += 1
                    number += 1
            frames, wal_info = committed_wal(wal, aes, mkey, info['wal_index'])  # type: ignore[arg-type]
            with dest.open('r+b') as out:
                for number, page in frames:
                    out.seek((number - 1) * PAGE)
                    out.write(page)
                if wal_info['committed_pages'] is not None:
                    size = int(wal_info['committed_pages'])
                    out.truncate(size * PAGE)
                    out.seek(28)
                    out.write(struct.pack('>I', size))
            info.update(wal_info)
            info.update(validate_database(dest))
            info.update(authenticated_pages=authenticated, blank_pages=blank_pages)
            return info
        finally:
            encrypted_copy.unlink(missing_ok=True)


def _fix_ownership_if_sudo(root: Path) -> None:
    """When invoked via sudo, hand snapshot ownership back to the invoking user."""
    if os.geteuid() != 0:
        return
    sudo_uid = os.environ.get('SUDO_UID')
    sudo_gid = os.environ.get('SUDO_GID')
    if not (sudo_uid and sudo_uid.isdigit() and sudo_gid and sudo_gid.isdigit()):
        return
    uid, gid = int(sudo_uid), int(sudo_gid)
    try:
        os.chown(root, uid, gid)
        for current, dirs, files in os.walk(root):
            for name in dirs:
                os.chown(os.path.join(current, name), uid, gid)
            for name in files:
                os.chown(os.path.join(current, name), uid, gid)
    except OSError:
        pass


def snapshot(args) -> int:
    source = Path(args.db_dir).expanduser().resolve()
    out = Path(args.out_dir).expanduser().absolute()
    assert_safe_output(source, out)
    if (
        not (source / 'contact/contact.db').is_file()
        or not (source / 'session/session.db').is_file()
        or not (source / 'message').is_dir()
    ):
        raise ValueError('--db-dir 必须指向个人微信 4.x 账号的 db_storage 目录')

    files: Dict[str, Path] = {}
    skipped: List[Dict[str, str]] = []
    for path in sorted(source.rglob('*.db')):
        rel = path.relative_to(source).as_posix()
        if rel.casefold() == 'migrate/unspportmsg.db':
            skipped.append({
                'relative_path': rel,
                'reason': 'reserved_unsupported_message_database_without_in_memory_key',
            })
        else:
            files[rel] = path

    if not files or any(path.stat().st_size < PAGE or path.stat().st_size % PAGE for path in files.values()):
        raise ValueError('存在空数据库或非完整的 4096 字节页')

    crypto.commoncrypto_aes256_self_test()

    if getattr(args, 'keys_stdin', False):
        keys = memory.load_and_verify_keys_from_stdin(files)
    else:
        verbose_cb = emit if args.verbose else None
        keys = memory.recover_keys_from_wechat(files, timeout=args.timeout, verbose_cb=verbose_cb)

    if len(keys) != len(files):
        missing = [name for name in files if name not in keys]
        raise RuntimeError(
            '无法校验全部数据库；请确认当前账号已登录、目录正确，或通过 --keys-stdin 传入校验密钥：'
            + ', '.join(missing)
        )

    manifest = {
        'format': 'wechat-local-snapshot-v1',
        'platform': 'macos',
        'app': 'wechat',
        'source': str(source),
        'output': str(out),
        'started_at': now(),
        'success': False,
        'complete': False,
        'wal_processed': True,
        'third_party_dependencies': 0,
        'keys_persisted': False,
        'cross_database_atomic': False,
        'databases': [],
        'failed': 0,
        'skipped_databases': skipped,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f'.{out.name}.staging-', dir=out.parent))
    try:
        for rel, path in files.items():
            try:
                info = snapshot_one(path, staging / 'db' / rel, *keys[rel])
            except Exception as error:
                raise RuntimeError(f'{rel}: {error}') from error
            info['relative_path'] = rel
            manifest['databases'].append(info)
            if args.verbose:
                emit(event='snapshot_verified', database=rel, wal_frames=info['applied_frames'])
        for required in ('contact', 'session', 'message'):
            (staging / 'db' / required).mkdir(parents=True, exist_ok=True)
        manifest.update(finished_at=now(), success=True, complete=True, wal_processed=True)
        (staging / 'snapshot_manifest.json').write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding='utf-8',
        )
        _fix_ownership_if_sudo(staging)
        staging.rename(out)
    except BaseException as error:
        try:
            shutil.rmtree(staging)
        except OSError as cleanup_error:
            raise RuntimeError(
                f'快照创建失败（{type(error).__name__}: {error}）；'
                f'明文暂存目录清理失败，需要手动处理：{staging}'
            ) from cleanup_error
        raise

    manifest_path = out / 'snapshot_manifest.json'
    emit(
        success=True,
        platform='macos',
        app='wechat',
        complete=True,
        wal_processed=True,
        failed=0,
        database_count=len(files),
        third_party_dependencies=0,
        keys_persisted=False,
        output_dir=str(out),
        manifest=str(manifest_path),
    )
    return 0
