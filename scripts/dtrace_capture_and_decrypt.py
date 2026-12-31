#!/usr/bin/env python3
"""macOS WeChat 4.2.x DTrace PBKDF2 in-memory key capture & verified snapshot creator.

Uses macOS built-in /usr/sbin/dtrace (zero LLDB, zero WeChat.app modification)
to observe CommonCrypto CCKeyDerivationPBKDF entry arguments in memory over a
private pipe, verify every candidate via SQLCipher 4 page-1 HMAC-SHA512, and
immediately publish a verified plaintext snapshot. Keys are never printed or saved.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Set, Tuple

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import macos_crypto as crypto
import macos_memory as memory
import wechat_mac_backend as backend

_DTRACE_SCRIPT = r'''
#pragma D option quiet
#pragma D option switchrate=10hz
#pragma D option bufsize=4m

pid$target::CCKeyDerivationPBKDF:entry
/arg2 >= 16 && arg2 <= 64 && arg4 == 16/
{
    printf("PBKDF_START %u %u\n", (uint32_t)arg2, (uint32_t)arg6);
    tracemem(copyin(arg1, 64), 64);
    printf("SALT_START\n");
    tracemem(copyin(arg3, 16), 16);
    printf("PBKDF_END\n");
}
'''

_HEX_LINE_RE = re.compile(r'^\s*[0-9a-fA-F]+:\s+((?:[0-9a-fA-F]{2}\s+)+)')


def _parse_tracemem_hex(lines: List[str]) -> bytes:
    out = bytearray()
    for line in lines:
        m = _HEX_LINE_RE.match(line)
        if m:
            for tok in m.group(1).split():
                if len(tok) == 2:
                    out.append(int(tok, 16))
        else:
            # Handle raw space-separated hex bytes if tracemem omits address prefix
            tokens = line.strip().split()
            if tokens and all(len(t) == 2 and all(c in '0123456789abcdefABCDEF' for c in t) for t in tokens[:16]):
                for tok in tokens[:16]:
                    out.append(int(tok, 16))
    return bytes(out)


def _core_databases(files: Dict[str, Path]) -> Set[str]:
    core = {'contact/contact.db', 'session/session.db'}
    for rel in files:
        if rel.startswith('message/message_') or rel.startswith('message/biz_message_'):
            core.add(rel)
    return {r for r in core if r in files}


def main() -> int:
    parser = argparse.ArgumentParser(description='DTrace PBKDF2 实时捕获并创建微信 4.2.x 明文快照')
    parser.add_argument('--pid', type=int, required=True, help='WeChat 主进程 PID')
    parser.add_argument('--db-dir', required=True, help='账号 db_storage 目录')
    parser.add_argument('--out-dir', required=True, help='全新的明文快照输出目录')
    parser.add_argument('--timeout', type=int, default=120, help='等待登录并捕获的超时秒数（默认 120）')
    parser.add_argument('--allow-core-only', action='store_true', help='允许仅解密核心聊天库（跳过未打开的可选库）')
    args = parser.parse_args()

    source = Path(args.db_dir).expanduser().resolve()
    out = Path(args.out_dir).expanduser().absolute()
    backend.assert_safe_output(source, out)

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

    pages: Dict[str, bytes] = {}
    salt_to_rels: Dict[bytes, List[str]] = {}
    for rel, path in files.items():
        with path.open('rb') as stream:
            p1 = stream.read(backend.PAGE)
        pages[rel] = p1
        salt_to_rels.setdefault(p1[:16], []).append(rel)

    core_rels = _core_databases(files)
    verified_keys: Dict[str, Tuple[bytes, bytes]] = {}
    tested_raw: Set[bytes] = set()
    tested_pbkdf: Set[bytes] = set()
    hits = 0

    def try_candidate(material: bytes, rounds: int, salt: bytes) -> int:
        newly = 0
        db_salt = bytes(b ^ 0x3A for b in salt) if rounds == 2 else salt
        if len(material) == 32 and material not in tested_raw:
            tested_raw.add(material)
            ordered = list(salt_to_rels.get(db_salt, []))
            ordered += [r for r in pages if r not in verified_keys and r not in ordered]
            for rel in ordered:
                if rel in verified_keys:
                    continue
                if memory.verify_raw_key(material, pages[rel]):
                    verified_keys[rel] = (material, pages[rel][:16])
                    newly += 1
        if rounds != 2 and material and material not in tested_pbkdf:
            tested_pbkdf.add(material)
            targets = list(salt_to_rels.get(db_salt, [])) or [r for r in pages if r not in verified_keys][:3]
            matched = False
            for rel in targets:
                if rel in verified_keys:
                    continue
                s = pages[rel][:16]
                derived = hashlib.pbkdf2_hmac('sha512', material, s, rounds if rounds > 1000 else 256000, dklen=32)
                if memory.verify_raw_key(derived, pages[rel], s):
                    verified_keys[rel] = (derived, s)
                    newly += 1
                    matched = True
            if matched:
                for rel, p1 in pages.items():
                    if rel in verified_keys:
                        continue
                    s = p1[:16]
                    derived = hashlib.pbkdf2_hmac('sha512', material, s, rounds if rounds > 1000 else 256000, dklen=32)
                    if memory.verify_raw_key(derived, p1, s):
                        verified_keys[rel] = (derived, s)
                        newly += 1
        return newly

    backend.emit(
        event='dtrace_starting',
        pid=args.pid,
        total_databases=len(files),
        core_databases=len(core_rels),
        message='DTrace 已无损挂接微信 PBKDF2 探针！请在微信窗口中点击【进入微信】登录，登录加载聊天列表后将自动解密...',
    )

    proc = subprocess.Popen(
        ['/usr/sbin/dtrace', '-q', '-p', str(args.pid), '-n', _DTRACE_SCRIPT],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    deadline = time.monotonic() + args.timeout
    core_ready_since: Optional[float] = None
    section: Optional[str] = None
    pw_len = 32
    rounds = 256000
    pw_lines: List[str] = []
    salt_lines: List[str] = []

    try:
        assert proc.stdout is not None
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
                continue
            stripped = line.strip()
            if stripped.startswith('PBKDF_START '):
                parts = stripped.split()
                pw_len = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 32
                rounds = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 256000
                pw_lines = []
                salt_lines = []
                section = 'pw'
            elif stripped == 'SALT_START':
                section = 'salt'
            elif stripped == 'PBKDF_END':
                section = None
                hits += 1
                pw_bytes = _parse_tracemem_hex(pw_lines)[:pw_len]
                salt_bytes = _parse_tracemem_hex(salt_lines)[:16]
                if pw_bytes and len(salt_bytes) == 16:
                    newly = try_candidate(pw_bytes, rounds, salt_bytes)
                    if newly:
                        backend.emit(
                            event='dtrace_keys_verified',
                            validated_databases=len(verified_keys),
                            total=len(files),
                            core_validated=len(core_rels & set(verified_keys)),
                            core_total=len(core_rels),
                        )
                if len(verified_keys) == len(files):
                    break
                if args.allow_core_only and core_rels.issubset(verified_keys.keys()):
                    if core_ready_since is None:
                        core_ready_since = time.monotonic()
                    elif time.monotonic() - core_ready_since >= 6.0:
                        break
            elif section == 'pw':
                pw_lines.append(line)
            elif section == 'salt':
                salt_lines.append(line)
    except KeyboardInterrupt:
        pass
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    dtrace_err = ''
    if proc.stderr is not None:
        try:
            dtrace_err = proc.stderr.read().strip()
        except Exception:
            pass

    backend.emit(
        event='dtrace_capture_finished',
        validated_databases=len(verified_keys),
        total=len(files),
        hits=hits,
        dtrace_stderr=dtrace_err[:400] if dtrace_err and not verified_keys else '',
    )

    if not verified_keys:
        raise RuntimeError(
            f'DTrace 期间未捕获到有效密钥（hits={hits}）。'
            + (f' dtrace信息：{dtrace_err[:300]}' if dtrace_err else '请确认在微信窗口中完成了登录。')
        )

    crypto.commoncrypto_aes256_self_test()
    selected = {rel: path for rel, path in files.items() if rel in verified_keys}
    missing = [rel for rel in files if rel not in verified_keys]
    if missing:
        missing_core = [rel for rel in missing if rel in core_rels]
        if missing_core or not args.allow_core_only:
            raise RuntimeError(f'已校验 {len(selected)}/{len(files)} 个库，仍缺少：' + ', '.join(missing))
        for rel in missing:
            skipped.append({'relative_path': rel, 'reason': 'not_opened_during_capture'})

    manifest = {
        'format': 'wechat-local-snapshot-v1',
        'platform': 'macos',
        'app': 'wechat',
        'source': str(source),
        'output': str(out),
        'started_at': backend.now(),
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
        for rel, path in selected.items():
            info = backend.snapshot_one(path, staging / 'db' / rel, *verified_keys[rel])
            info['relative_path'] = rel
            manifest['databases'].append(info)
            backend.emit(event='snapshot_verified', database=rel, wal_frames=info['applied_frames'])
        for required in ('contact', 'session', 'message'):
            (staging / 'db' / required).mkdir(parents=True, exist_ok=True)
        manifest.update(
            finished_at=backend.now(),
            success=True,
            complete=(len(missing) == 0),
            wal_processed=True,
        )
        (staging / 'snapshot_manifest.json').write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding='utf-8',
        )
        backend._fix_ownership_if_sudo(staging)
        staging.rename(out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    backend.emit(
        success=True,
        platform='macos',
        app='wechat',
        complete=(len(missing) == 0),
        wal_processed=True,
        failed=0,
        database_count=len(selected),
        skipped_count=len(skipped),
        third_party_dependencies=0,
        keys_persisted=False,
        output_dir=str(out),
        manifest=str(out / 'snapshot_manifest.json'),
    )
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        print(
            json.dumps({'success': False, 'error': f'{type(error).__name__}: {error}'}, ensure_ascii=False, indent=2),
            file=sys.stderr,
        )
        raise SystemExit(1)
