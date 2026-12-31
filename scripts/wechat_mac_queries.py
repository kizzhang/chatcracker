"""macOS Personal WeChat 4.x discovery and immutable snapshot queries."""
from __future__ import annotations

from contextlib import closing
import hashlib
import heapq
import json
import os
from pathlib import Path
import platform
import re
import sqlite3
import struct
from typing import Dict, List, Optional, Set, Tuple

import macos_crypto as crypto
import macos_memory as memory
import wechat_mac_backend as backend

TYPE_NAMES = {
    1: '文本',
    3: '图片',
    34: '语音',
    42: '名片',
    43: '视频',
    47: '表情',
    48: '位置',
    49: '文件/链接/卡片',
    50: '音视频通话',
    10000: '系统消息',
    11000: '表情',
}

_SENSITIVE_CORE = (
    r'(?:cdn[a-z_]{0,30}key|aeskey|authkey|filekey|file_key|session_key|encrykey|'
    r'encryptkey|appsecret|app_secret|secret|access_token|refresh_token|'
    r'pass_ticket|token|ticket|key|password|passwd|pwd)'
)
SENSITIVE = r'(?:[a-z0-9]{1,32}[_-]){0,6}' + _SENSITIVE_CORE
ZSTD_MAX_OUTPUT = 32 * 1024 * 1024


def as_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return '' if value is None else str(value)


def username_key(value: object) -> bytes:
    if isinstance(value, str):
        return value.encode('utf-8')
    if isinstance(value, bytes):
        return value
    return str(value).encode('utf-8')


def redact(text: str) -> str:
    text = re.sub(
        r'(?i)(\b' + SENSITIVE + r'\s*=\s*(["\']))(?:\\.|(?!\2)[^\\])*(\2)',
        r'\1[REDACTED]\3',
        text,
    )
    text = re.sub(
        r'(?i)(["\']' + SENSITIVE + r'["\']\s*:\s*(["\']))(?:\\.|(?!\2)[^\\])*(\2)',
        r'\1[REDACTED]\3',
        text,
    )
    text = re.sub(
        r'(?i)(<' + SENSITIVE + r'>\s*(?:<!\[CDATA\[\s*)?)([^<]+)',
        r'\1[REDACTED]',
        text,
    )
    text = re.sub(
        r'(?i)([?&](?:amp;)?' + SENSITIVE + r'=)[^&\s<>"\']+',
        r'\1[REDACTED]',
        text,
    )
    text = re.sub(
        r'(?i)(["\']' + SENSITIVE + r'["\']\s*:\s*["\']?)([^\s,;{}\[\]"\']+)',
        r'\1[REDACTED]',
        text,
    )
    return re.sub(
        r'(?i)(\b' + SENSITIVE + r'\s*[:=]\s*["\']?)([^\s,;&"\'<>]+)',
        r'\1[REDACTED]',
        text,
    )


def decode_content(value: object) -> Tuple[str, str]:
    if value is None or value == '' or value == b'':
        return '', 'empty'
    if isinstance(value, str):
        return redact(value), 'utf8'
    if not isinstance(value, bytes):
        return '', 'unsupported_value'
    status = 'utf8'
    if value.startswith(b'\x28\xb5\x2f\xfd'):
        decompressed, zstatus = crypto.decompress_zstd(value, max_output=ZSTD_MAX_OUTPUT)
        if decompressed is None:
            if zstatus == 'zstd_unavailable':
                raise RuntimeError('个人微信压缩消息需要 Zstandard 解码后端：pip3 install --user zstandard、brew install zstd，或使用 Python 3.14')
            return '', zstatus
        value = decompressed
        status = zstatus
    try:
        return redact(value.decode('utf-8')), status
    except UnicodeDecodeError:
        return '', 'binary_unresolved'


def quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def is_account_db(path: Path) -> bool:
    try:
        return (
            (path / 'contact/contact.db').is_file()
            and (path / 'session/session.db').is_file()
            and (path / 'message').is_dir()
        )
    except OSError:
        return False


def macos_candidate_roots() -> List[Path]:
    home = memory.target_home_dir()
    container = home / 'Library/Containers/com.tencent.xinWeChat/Data'
    return [
        container / 'Documents/xwechat_files',
        container / 'Library/Application Support/com.tencent.xinWeChat/xwechat_files',
        home / 'Documents/xwechat_files',
    ]


def check_container_access() -> Tuple[str, str]:
    home = memory.target_home_dir()
    target = home / 'Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files'
    try:
        list(target.iterdir())
        return 'ok', str(target)
    except PermissionError:
        return 'permission_denied', str(target)
    except FileNotFoundError:
        # Check container root itself
        container = home / 'Library/Containers/com.tencent.xinWeChat/Data'
        try:
            list(container.iterdir())
            return 'not_found', str(target)
        except PermissionError:
            return 'permission_denied', str(container)
        except FileNotFoundError:
            return 'not_found', str(container)
    except OSError:
        return 'error', str(target)


def detect_legacy_v3() -> bool:
    home = memory.target_home_dir()
    legacy = home / 'Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/2.0b4.0.9'
    try:
        return legacy.is_dir()
    except OSError:
        return False


def discover(data_root: Optional[str] = None) -> Tuple[List[Path], List[str]]:
    found: Set[Path] = set()
    permission_errors: List[str] = []
    roots = [Path(data_root).expanduser()] if data_root else macos_candidate_roots()
    for root in roots:
        for parent in (root, root / 'xwechat_files'):
            try:
                if not parent.is_dir():
                    continue
            except PermissionError:
                permission_errors.append(str(parent))
                continue
            except OSError:
                continue
            if is_account_db(parent):
                found.add(parent.resolve())
            if is_account_db(parent / 'db_storage'):
                found.add((parent / 'db_storage').resolve())
            try:
                children = list(parent.iterdir())
            except PermissionError:
                permission_errors.append(str(parent))
                continue
            except OSError:
                continue
            for account in children:
                try:
                    if account.is_dir() and is_account_db(account / 'db_storage'):
                        found.add((account / 'db_storage').resolve())
                except OSError:
                    continue
    return sorted(found), sorted(set(permission_errors))


def snapshot_status(directory: Path) -> Dict[str, object]:
    path = directory / 'snapshot_manifest.json'
    if not path.is_file():
        raise ValueError('缺少 snapshot_manifest.json；请先创建经过校验的个人微信快照')
    manifest = json.loads(path.read_text('utf-8'))
    if manifest.get('format') != 'wechat-local-snapshot-v1' or not manifest.get('success') or manifest.get('failed'):
        raise ValueError('拒绝查询失败或不匹配的个人微信快照')
    return {
        key: manifest.get(key)
        for key in ('complete', 'wal_processed', 'finished_at', 'cross_database_atomic')
    }


def db_root(directory: Path) -> Path:
    root = directory / 'db'
    if not is_account_db(root):
        raise ValueError('个人微信快照缺少 db/contact、db/session 或 db/message')
    manifest = json.loads((directory / 'snapshot_manifest.json').read_text('utf-8'))
    resolved_root = root.resolve()
    listed: Set[Path] = set()
    for item in manifest.get('databases', []):
        path = (root / item['relative_path']).resolve()
        if resolved_root not in path.parents:
            raise ValueError('快照清单中的数据库路径超出 db 目录')
        listed.add(path)
    present = {path.resolve() for path in root.rglob('*.db')}
    if listed != present:
        rel = lambda paths: sorted(str(p.relative_to(resolved_root)) for p in paths)
        raise RuntimeError(
            '快照与清单记录的数据库集合不一致；缺失='
            + repr(rel(listed - present))
            + '，多余='
            + repr(rel(present - listed))
        )
    return root


def shards(root: Path) -> List[Path]:
    return sorted(
        path
        for path in (root / 'message').glob('*.db')
        if re.fullmatch(r'(?:message|biz_message)_\d+\.db', path.name)
    )


def identities(root: Path) -> Tuple[Dict[str, str], Dict[str, str]]:
    names: Dict[str, str] = {}
    users: Set[object] = set()
    with closing(backend.ro_open(root / 'contact/contact.db')) as conn:
        for user, nick, remark in conn.execute('SELECT username,nick_name,remark FROM contact'):
            if user:
                names[as_text(user)] = as_text(remark) or as_text(nick) or as_text(user)
                users.add(user)
    with closing(backend.ro_open(root / 'session/session.db')) as conn:
        users.update(row[0] for row in conn.execute('SELECT username FROM SessionTable') if row[0])
    for shard in shards(root):
        with closing(backend.ro_open(shard)) as conn:
            users.update(row[0] for row in conn.execute('SELECT user_name FROM Name2Id') if row[0])
    return names, {hashlib.md5(username_key(user)).hexdigest(): as_text(user) for user in users}


def query_sessions(args, directory: Path) -> int:
    status = snapshot_status(directory)
    root = db_root(directory)
    names, hashes = identities(root)
    conversations: Dict[str, Dict[str, object]] = {}
    for shard in shards(root):
        with closing(backend.ro_open(shard)) as conn:
            for (table,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'Msg_*'"
            ).fetchall():
                if not re.fullmatch(r'Msg_[0-9a-f]{32}', table):
                    continue
                count, latest = conn.execute(
                    'SELECT count(*),max(create_time) FROM ' + quote(table)
                ).fetchone()
                user = hashes.get(table[4:], '')
                name = names.get(user, user) or table[4:]
                if args.keyword and args.keyword.casefold() not in (name + ' ' + user).casefold():
                    continue
                record = conversations.setdefault(
                    table[4:],
                    {
                        'conversation_id': user or table[4:],
                        'name': name,
                        'message_count': 0,
                        'last_message_time': 0,
                    },
                )
                record['message_count'] = int(record['message_count']) + int(count or 0)
                record['last_message_time'] = max(int(record['last_message_time']), int(latest or 0))
    records = sorted(conversations.values(), key=lambda r: int(r['last_message_time']), reverse=True)
    backend.emit(
        success=True,
        platform='macos',
        app='wechat',
        **status,
        sessions=records[: args.limit],
        count=min(len(records), args.limit),
    )
    return 0


def query_messages(args, directory: Path) -> int:
    status = snapshot_status(directory)
    root = db_root(directory)
    names, hashes = identities(root)
    conversation = getattr(args, 'conversation_id', None)
    chat_hash = (
        conversation
        if conversation and re.fullmatch(r'[a-f0-9]{32}', conversation)
        else (hashlib.md5(conversation.encode('utf-8')).hexdigest() if conversation else None)
    )
    keyword = getattr(args, 'keyword', None)
    if args.since is not None and args.until is not None and args.since > args.until:
        raise ValueError('--since 不能大于 --until')

    heap: List[Tuple[int, int, int, str, str, int, Dict[str, object]]] = []
    unresolved = 0
    zstd_unavailable_count = 0
    serial = 0

    for shard in shards(root):
        with closing(backend.ro_open(shard)) as conn:
            conn.row_factory = sqlite3.Row
            sender_map = {row[0]: as_text(row[1]) for row in conn.execute('SELECT rowid,user_name FROM Name2Id')}
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'Msg_*'"
                )
                if re.fullmatch(r'Msg_[a-f0-9]{32}', r[0])
            ]
            for table in tables:
                if chat_hash and table[4:] != chat_hash:
                    continue
                filters, parameters = [], []
                lower_bound = args.since
                if len(heap) == args.limit:
                    lower_bound = max(lower_bound or 0, heap[0][0])
                if lower_bound is not None:
                    filters.append('create_time>=?')
                    parameters.append(lower_bound)
                if args.until is not None:
                    filters.append('create_time<=?')
                    parameters.append(args.until)
                sql = (
                    'SELECT * FROM '
                    + quote(table)
                    + (' WHERE ' + ' AND '.join(filters) if filters else '')
                    + ' ORDER BY create_time DESC,sort_seq DESC,local_id DESC'
                )
                for row in conn.execute(sql, parameters):
                    if len(heap) == args.limit and (row['create_time'] or 0) < heap[0][0]:
                        break
                    text, parse_status = decode_content(row['message_content'])
                    if not text and row['compress_content']:
                        fallback, fallback_status = decode_content(row['compress_content'])
                        if fallback or parse_status == 'empty':
                            text, parse_status = fallback, 'compress_content:' + fallback_status
                        else:
                            parse_status += ';compress_content:' + fallback_status
                    if 'unresolved' in parse_status or 'unavailable' in parse_status:
                        unresolved += 1
                    if 'zstd_unavailable' in parse_status:
                        zstd_unavailable_count += 1
                    if keyword and keyword.casefold() not in text.casefold():
                        continue
                    user = hashes.get(table[4:], '')
                    sender = sender_map.get(row['real_sender_id'], '')
                    raw_type = row['local_type']
                    base_type = (raw_type & 0xFFFFFFFF) if isinstance(raw_type, int) else raw_type
                    record = {
                        'message_id': f'{shard.name}:{table}:{row["local_id"]}',
                        'local_id': row['local_id'],
                        'server_id': row['server_id'],
                        'conversation_id': user or table[4:],
                        'conversation_name': names.get(user, user),
                        'sender_id': sender,
                        'sender_name': names.get(sender, sender),
                        'send_time': row['create_time'],
                        'send_time_iso_utc': backend.timestamp_to_utc_iso(row['create_time']),
                        'sequence': row['sort_seq'],
                        'content_type': raw_type,
                        'type_name': TYPE_NAMES.get(base_type, str(raw_type)),
                        'text': text,
                        'parse_status': parse_status,
                        'source_db': shard.name,
                        'source_table': table,
                    }
                    serial += 1
                    heapq.heappush(
                        heap,
                        (
                            row['create_time'] or 0,
                            row['sort_seq'] or 0,
                            row['local_id'] or 0,
                            shard.name,
                            table,
                            serial,
                            record,
                        ),
                    )
                    if len(heap) > args.limit:
                        heapq.heappop(heap)

    records = [item[-1] for item in sorted(heap, reverse=True)]
    payload: Dict[str, object] = {
        'success': True,
        'platform': 'macos',
        'app': 'wechat',
        **status,
        'messages': records,
        'count': len(records),
        'scanned_unresolved_messages': unresolved,
    }
    if zstd_unavailable_count:
        payload['zstd_unavailable_messages'] = zstd_unavailable_count
        payload['zstd_hint'] = '安装 zstandard (pip3 install --user zstandard) 或 brew install zstd 或使用 Python 3.14 可解码压缩消息'
    backend.emit(**payload)
    return 0


def run_inspect(directory: Path) -> int:
    status = snapshot_status(directory)
    root = db_root(directory)
    manifest = json.loads((directory / 'snapshot_manifest.json').read_text('utf-8'))
    records = []
    for item in manifest['databases']:
        relative = item['relative_path']
        path = (root / relative).resolve()
        if root.resolve() not in path.parents:
            raise ValueError('快照清单中的数据库路径超出 db 目录')
        try:
            current = backend.validate_database(path)
            if current['snapshot_sha256'] != item.get('snapshot_sha256'):
                raise RuntimeError('快照 SHA-256 与清单不一致')
        except Exception as error:
            raise RuntimeError(f'{relative}: {error}') from error
        records.append({
            'relative_path': relative,
            'quick_check': current['quick_check'],
            'quick_check_scope': current['quick_check_scope'],
            'bytes': current['bytes'],
            'snapshot_sha256': current['snapshot_sha256'],
            'hash_matches': True,
        })
    backend.emit(success=True, platform='macos', app='wechat', **status, databases=records)
    return 0


def run_doctor(args) -> int:
    crypto.commoncrypto_aes256_self_test()
    accounts, perm_errors = discover(args.data_root)
    sources = [
        {
            'db_dir': str(p),
            'account': p.parent.name,
            'database_count': sum(
                1
                for db in p.rglob('*.db')
                if db.relative_to(p).as_posix().casefold() != 'migrate/unspportmsg.db'
            ),
        }
        for p in accounts
    ]
    zstd_backend = crypto.detect_zstd_backend()
    sip_enabled = memory.check_sip_enabled()
    wechat_app = memory.inspect_wechat_app()
    pids = memory.find_wechat_pids()
    container_status, container_path = check_container_access()

    hints: List[str] = []
    if container_status == 'permission_denied' or perm_errors:
        hints.append(
            'macOS 拦截了对微信容器目录的访问：请到“系统设置 → 隐私与安全性 → 完全磁盘访问权限”'
            '为当前终端（或 Antigravity）开启权限后重试'
        )
    if wechat_app.get('hardened_runtime') and sip_enabled is not False:
        hints.append(
            '官方 /Applications/WeChat.app 启用了 Hardened Runtime 且 SIP 已开启，'
            '直接读取进程内存会被 macOS 内核拒绝；请阅读 references/macos-wechat.md 选择安全提取方案'
        )
    if os.geteuid() != 0:
        hints.append('执行内存扫描 decrypt 时通常需要在本机终端通过 sudo 运行（查询命令无需 sudo）')
    if zstd_backend == 'none':
        hints.append(
            '当前未检测到 Zstandard 解码后端（压缩消息会标记为 zstd_unavailable）；'
            '可选安装：pip3 install --user zstandard 或 brew install zstd 或 Python 3.14'
        )
    if not sources and container_status != 'permission_denied' and detect_legacy_v3():
        hints.append('检测到旧版微信 3.x 目录结构；本工具仅支持微信 4.x (db_storage / SQLCipher 4)')

    backend.emit(
        success=True,
        platform='macos',
        app='wechat',
        macos=platform.platform(),
        arch=platform.machine(),
        python=platform.python_version(),
        python_64_bit=struct.calcsize('P') == 8,
        sqlite=sqlite3.sqlite_version,
        commoncrypto_aes256_self_test='ok',
        zstd_backend=zstd_backend,
        sip_enabled=sip_enabled,
        is_root=os.geteuid() == 0,
        wechat_app=wechat_app,
        wechat_process_count=len(pids),
        container_access=container_status,
        container_path=container_path,
        permission_denied_paths=perm_errors,
        sources=sources,
        readiness_hints=hints,
    )
    return 0


def dispatch(args) -> int:
    if args.command == 'doctor':
        return run_doctor(args)
    if args.command == 'discover':
        accounts, perm_errors = discover(args.data_root)
        sources = [
            {
                'db_dir': str(p),
                'account': p.parent.name,
                'database_count': sum(
                    1
                    for db in p.rglob('*.db')
                    if db.relative_to(p).as_posix().casefold() != 'migrate/unspportmsg.db'
                ),
            }
            for p in accounts
        ]
        payload: Dict[str, object] = {
            'success': True,
            'platform': 'macos',
            'app': 'wechat',
            'count': len(sources),
            'sources': sources,
        }
        if perm_errors:
            payload['permission_denied_paths'] = perm_errors
            payload['hint'] = '请为当前终端授予“完全磁盘访问权限”后重试，或传入 --data-root'
        backend.emit(**payload)
        return 0
    if args.command == 'decrypt':
        return backend.snapshot(args)
    directory = Path(args.decrypted_dir).expanduser().resolve()
    if args.command == 'sessions':
        return query_sessions(args, directory)
    if args.command in ('messages', 'search'):
        return query_messages(args, directory)
    return run_inspect(directory)
