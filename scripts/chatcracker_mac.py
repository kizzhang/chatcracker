#!/usr/bin/env python3
"""ChatCracker for macOS：零第三方依赖的苹果电脑个人微信 4.x 本地聊天快照读取器。

仅使用 Python 标准库（兼容 macOS 自带 Python 3.9+）与系统原生 libSystem
（CommonCrypto AES-256-CBC + Mach VM API）。以只读方式读取当前用户自己的
微信 4.x 本地数据库，校验并合并已提交 WAL，输出经 PRAGMA quick_check 校验
的明文快照；恢复出的密钥仅保留在进程内存中，绝不打印、记录或持久化。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sys

# Ensure sibling scripts are importable regardless of current working directory.
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

if platform.system() != 'Darwin':
    raise SystemExit('此脚本需要在 macOS 上运行。')


def bounded_positive_int(value: str, maximum: int = 10_000) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError('必须是整数') from error
    if parsed < 1 or parsed > maximum:
        raise argparse.ArgumentTypeError(f'必须介于 1 和 {maximum} 之间')
    return parsed


def nonnegative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError('必须是整数') from error
    if parsed < 0:
        raise argparse.ArgumentTypeError('必须大于或等于 0')
    return parsed


def timeout_seconds(value: str) -> int:
    return bounded_positive_int(value, maximum=3600)


class ChineseArgumentParser(argparse.ArgumentParser):
    """将 argparse 的固定帮助标签本地化为中文。"""

    def __init__(self, *args, **kwargs) -> None:
        kwargs['add_help'] = False
        super().__init__(*args, **kwargs)
        self._positionals.title = '位置参数'
        self._optionals.title = '选项'
        self.add_argument('-h', '--help', action='help', help='显示此帮助信息并退出')

    def format_usage(self) -> str:
        return super().format_usage().replace('usage: ', '用法：', 1)

    def format_help(self) -> str:
        return super().format_help().replace('usage: ', '用法：', 1)


def build_parser() -> argparse.ArgumentParser:
    parser = ChineseArgumentParser(
        description=(
            'ChatCracker for macOS：仅使用 Python 标准库和 macOS CommonCrypto 读取'
            '当前用户自己的个人微信 4.x 本地加密记录（SQLCipher 4），只读解密并执行不可变查询。'
        )
    )
    subparsers = parser.add_subparsers(dest='command', required=True)

    doctor_parser = subparsers.add_parser(
        'doctor',
        help='检查 macOS 环境、CommonCrypto、Python、SQLite、Zstd、SIP、微信签名与目录权限',
    )
    doctor_parser.add_argument('--data-root', help='可选：检查指定的微信数据根目录')

    discover_parser = subparsers.add_parser(
        'discover',
        help='定位当前 macOS 用户的个人微信 4.x db_storage 目录',
    )
    discover_parser.add_argument('--data-root', help='可选：检查指定的微信数据根目录或账号目录')

    decrypt_parser = subparsers.add_parser(
        'decrypt',
        help='创建经过 HMAC、WAL 与 quick_check 校验的明文快照',
    )
    decrypt_parser.add_argument('--db-dir', required=True, help='个人微信 4.x 账号的 db_storage 目录')
    decrypt_parser.add_argument('--out-dir', required=True, help='源目录之外且尚不存在的明文快照输出目录')
    decrypt_parser.add_argument(
        '--timeout',
        type=timeout_seconds,
        default=120,
        help='扫描每个 WeChat 进程的超时秒数（默认：120）',
    )
    decrypt_parser.add_argument(
        '--keys-stdin',
        action='store_true',
        help='从标准输入读取内存外提取的密钥（JSON 或逐行 Hex），经每库首字节 HMAC 校验后解密，不写入磁盘',
    )
    decrypt_parser.add_argument('--verbose', action='store_true', help='输出扫描与校验进度事件')

    inspect_parser = subparsers.add_parser(
        'inspect',
        help='以不可变只读方式重新校验明文快照完整性和 SHA-256 清单',
    )
    inspect_parser.add_argument('--decrypted-dir', required=True, help='明文快照目录')

    sessions_parser = subparsers.add_parser(
        'sessions',
        help='列出明文快照中的微信会话',
    )
    sessions_parser.add_argument('--decrypted-dir', required=True, help='明文快照目录')
    sessions_parser.add_argument('--keyword', help='按会话备注、昵称或 username 筛选')
    sessions_parser.add_argument(
        '--limit',
        type=bounded_positive_int,
        default=50,
        help='最多返回的会话数（1-10000；默认：50）',
    )

    messages_parser = subparsers.add_parser(
        'messages',
        help='读取单个微信会话中的消息',
    )
    messages_parser.add_argument('--decrypted-dir', required=True, help='明文快照目录')
    messages_parser.add_argument('--conversation-id', required=True, help='会话 username 或 32 位 MD5 哈希')
    messages_parser.add_argument(
        '--limit',
        type=bounded_positive_int,
        default=50,
        help='最多返回的消息数（1-10000；默认：50）',
    )
    messages_parser.add_argument('--since', type=nonnegative_int, help='起始 Unix 秒时间戳（包含）')
    messages_parser.add_argument('--until', type=nonnegative_int, help='结束 Unix 秒时间戳（包含）')

    search_parser = subparsers.add_parser(
        'search',
        help='在明文快照中全文搜索消息文本',
    )
    search_parser.add_argument('--decrypted-dir', required=True, help='明文快照目录')
    search_parser.add_argument('--keyword', required=True, help='要搜索的关键词')
    search_parser.add_argument('--conversation-id', help='可选：仅搜索指定会话')
    search_parser.add_argument('--since', type=nonnegative_int, help='起始 Unix 秒时间戳（包含）')
    search_parser.add_argument('--until', type=nonnegative_int, help='结束 Unix 秒时间戳（包含）')
    search_parser.add_argument(
        '--limit',
        type=bounded_positive_int,
        default=50,
        help='最多返回的匹配数（1-10000；默认：50）',
    )

    return parser


def _force_utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is not None:
            try:
                reconfigure(encoding='utf-8')
            except (ValueError, OSError):
                pass


def main() -> int:
    _force_utf8_output()
    parser = build_parser()
    args = parser.parse_args()
    try:
        import wechat_mac_queries as queries
        return int(queries.dispatch(args))
    except Exception as error:
        print(
            json.dumps(
                {'success': False, 'error': f'{type(error).__name__}: {error}'},
                ensure_ascii=False,
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
