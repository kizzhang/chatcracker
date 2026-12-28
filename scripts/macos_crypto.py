"""Zero-dependency macOS CommonCrypto AES-256-CBC and multi-backend Zstd helper.

Uses /usr/lib/libSystem.dylib (CommonCrypto CCCrypt) for AES-256-CBC decryption
with no third-party Python dependencies on macOS Python 3.9+.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import shutil
import subprocess
from pathlib import Path
from typing import Optional, Tuple

_LIBSYSTEM = ctypes.CDLL('/usr/lib/libSystem.dylib')

_KCC_ENCRYPT = 0
_KCC_DECRYPT = 1
_KCC_ALGORITHM_AES = 0
_KCC_OPTION_CBC_NO_PADDING = 0
_KCC_SUCCESS = 0

_LIBSYSTEM.CCCrypt.argtypes = [
    ctypes.c_uint32,               # op
    ctypes.c_uint32,               # alg
    ctypes.c_uint32,               # options
    ctypes.c_void_p,               # key
    ctypes.c_size_t,               # keyLength
    ctypes.c_void_p,               # iv
    ctypes.c_void_p,               # dataIn
    ctypes.c_size_t,               # dataInLength
    ctypes.c_void_p,               # dataOut
    ctypes.c_size_t,               # dataOutAvailable
    ctypes.POINTER(ctypes.c_size_t),  # dataOutMoved
]
_LIBSYSTEM.CCCrypt.restype = ctypes.c_int32


class CommonCryptoAes256:
    """Native macOS CommonCrypto AES-256-CBC cipher (no padding)."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError('AES-256 密钥必须正好为 32 字节')
        self._key = ctypes.create_string_buffer(key, 32)

    def decrypt(self, iv: bytes, ciphertext: bytes) -> bytes:
        if len(iv) != 16:
            raise ValueError('CBC IV 必须正好为 16 字节')
        if not ciphertext or len(ciphertext) % 16:
            raise ValueError('CBC 密文长度必须是 16 的非零倍数')
        out = ctypes.create_string_buffer(len(ciphertext))
        moved = ctypes.c_size_t(0)
        status = _LIBSYSTEM.CCCrypt(
            _KCC_DECRYPT,
            _KCC_ALGORITHM_AES,
            _KCC_OPTION_CBC_NO_PADDING,
            self._key,
            32,
            iv,
            ciphertext,
            len(ciphertext),
            out,
            len(ciphertext),
            ctypes.byref(moved),
        )
        if status != _KCC_SUCCESS:
            raise OSError(f'CommonCrypto AES-256-CBC 解密失败，状态码：{status}')
        if moved.value != len(ciphertext):
            raise RuntimeError(f'AES-256-CBC 输出长度异常：{moved.value} != {len(ciphertext)}')
        return out.raw

    def encrypt(self, iv: bytes, plaintext: bytes) -> bytes:
        """Encrypt helper used exclusively by synthetic self-tests."""
        if len(iv) != 16:
            raise ValueError('CBC IV 必须正好为 16 字节')
        if not plaintext or len(plaintext) % 16:
            raise ValueError('CBC 明文长度必须是 16 的非零倍数')
        out = ctypes.create_string_buffer(len(plaintext))
        moved = ctypes.c_size_t(0)
        status = _LIBSYSTEM.CCCrypt(
            _KCC_ENCRYPT,
            _KCC_ALGORITHM_AES,
            _KCC_OPTION_CBC_NO_PADDING,
            self._key,
            32,
            iv,
            plaintext,
            len(plaintext),
            out,
            len(plaintext),
            ctypes.byref(moved),
        )
        if status != _KCC_SUCCESS:
            raise OSError(f'CommonCrypto AES-256-CBC 加密失败，状态码：{status}')
        if moved.value != len(plaintext):
            raise RuntimeError(f'AES-256-CBC 输出长度异常：{moved.value} != {len(plaintext)}')
        return out.raw

    def close(self) -> None:
        # Best-effort zeroing of in-memory key buffer when finished.
        ctypes.memset(self._key, 0, 32)

    def __enter__(self) -> 'CommonCryptoAes256':
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def commoncrypto_aes256_self_test() -> None:
    """Verify CommonCrypto AES-256-CBC against NIST SP 800-38A F.2.6 vector."""
    key = bytes.fromhex(
        '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4'
    )
    iv = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
    ciphertext = bytes.fromhex('f58c4c04d6e5f1ba779eabfb5f7bfbd6')
    expected = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a')
    with CommonCryptoAes256(key) as aes:
        actual = aes.decrypt(iv, ciphertext)
    if actual != expected:
        raise RuntimeError('CommonCrypto AES-256-CBC NIST 测试向量校验失败')


def _find_libzstd() -> Optional[ctypes.CDLL]:
    candidates = [
        '/opt/homebrew/lib/libzstd.dylib',
        '/usr/local/lib/libzstd.dylib',
    ]
    found = ctypes.util.find_library('zstd')
    if found:
        candidates.insert(0, found)
    for path in candidates:
        try:
            if '/' in path and not Path(path).is_file():
                continue
            lib = ctypes.CDLL(path)
            if hasattr(lib, 'ZSTD_createDStream') and hasattr(lib, 'ZSTD_decompressStream'):
                return lib
        except OSError:
            continue
    return None


def detect_zstd_backend() -> str:
    """Return available Zstandard decoder backend name, or 'none'."""
    try:
        from compression.zstd import ZstdDecompressor  # type: ignore  # noqa: F401
        return 'stdlib'
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore  # noqa: F401
        return 'zstandard'
    except ImportError:
        pass
    if _find_libzstd() is not None:
        return 'libzstd'
    if shutil.which('zstd'):
        return 'cli'
    return 'none'


class _ZstdInBuffer(ctypes.Structure):
    _fields_ = [
        ('src', ctypes.c_void_p),
        ('size', ctypes.c_size_t),
        ('pos', ctypes.c_size_t),
    ]


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = [
        ('dst', ctypes.c_void_p),
        ('size', ctypes.c_size_t),
        ('pos', ctypes.c_size_t),
    ]


def _decompress_with_libzstd(lib: ctypes.CDLL, data: bytes, max_output: int) -> bytes:
    lib.ZSTD_createDStream.argtypes = []
    lib.ZSTD_createDStream.restype = ctypes.c_void_p
    lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_freeDStream.restype = ctypes.c_size_t
    lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_initDStream.restype = ctypes.c_size_t
    lib.ZSTD_decompressStream.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ZstdOutBuffer),
        ctypes.POINTER(_ZstdInBuffer),
    ]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_isError.restype = ctypes.c_uint

    dstream = lib.ZSTD_createDStream()
    if not dstream:
        raise RuntimeError('ZSTD_createDStream failed')
    try:
        ret = lib.ZSTD_initDStream(dstream)
        if lib.ZSTD_isError(ret):
            raise RuntimeError('ZSTD_initDStream failed')
        src_buf = ctypes.create_string_buffer(data, len(data))
        in_buf = _ZstdInBuffer(ctypes.addressof(src_buf), len(data), 0)
        chunk_size = 65536
        dst_buf = ctypes.create_string_buffer(chunk_size)
        chunks = []
        total = 0
        last_ret = 1
        while in_buf.pos < in_buf.size:
            out_buf = _ZstdOutBuffer(ctypes.addressof(dst_buf), chunk_size, 0)
            last_ret = lib.ZSTD_decompressStream(dstream, ctypes.byref(out_buf), ctypes.byref(in_buf))
            if lib.ZSTD_isError(last_ret):
                raise RuntimeError('ZSTD_decompressStream error')
            if out_buf.pos:
                total += out_buf.pos
                if total > max_output:
                    raise ValueError('Zstd output exceeded safety cap')
                chunks.append(dst_buf.raw[:out_buf.pos])
        if last_ret != 0:
            raise RuntimeError('Truncated Zstd frame')
        return b''.join(chunks)
    finally:
        lib.ZSTD_freeDStream(dstream)


def decompress_zstd(data: bytes, max_output: int = 32 * 1024 * 1024) -> Tuple[Optional[bytes], str]:
    """Decompress Zstandard bytes safely within max_output.

    Returns (decompressed_bytes, status) where status is 'zstd', 'zstd_unavailable',
    or 'zstd_unresolved'.
    """
    # 1. Python 3.14+ stdlib compression.zstd
    try:
        from compression.zstd import ZstdDecompressor  # type: ignore
    except ImportError:
        ZstdDecompressor = None
    if ZstdDecompressor is not None:
        try:
            chunks, total, remaining = [], 0, data
            while remaining:
                decompressor = ZstdDecompressor()
                chunk = decompressor.decompress(remaining, max_length=max_output - total + 1)
                chunks.append(chunk)
                total += len(chunk)
                if total > max_output or not decompressor.eof:
                    return None, 'zstd_unresolved'
                remaining = decompressor.unused_data
            return b''.join(chunks), 'zstd'
        except Exception:
            return None, 'zstd_unresolved'

    # 2. Optional zstandard Python package
    try:
        import zstandard  # type: ignore
    except ImportError:
        zstandard = None
    if zstandard is not None:
        try:
            dctx = zstandard.ZstdDecompressor()
            chunks, total, remaining = [], 0, data
            while remaining:
                obj = dctx.decompressobj(write_size=65536)
                chunk = obj.decompress(remaining)
                chunks.append(chunk)
                total += len(chunk)
                if total > max_output or not obj.eof:
                    return None, 'zstd_unresolved'
                remaining = obj.unused_data
            return b''.join(chunks), 'zstd'
        except Exception:
            return None, 'zstd_unresolved'

    # 3. libzstd shared library via ctypes
    lib = _find_libzstd()
    if lib is not None:
        try:
            return _decompress_with_libzstd(lib, data, max_output), 'zstd'
        except Exception:
            return None, 'zstd_unresolved'

    # 4. zstd CLI fallback
    zstd_bin = shutil.which('zstd')
    if zstd_bin:
        try:
            proc = subprocess.run(
                [zstd_bin, '-d', '--stdout', '--quiet'],
                input=data,
                capture_output=True,
                timeout=10,
            )
            if proc.returncode == 0 and len(proc.stdout) <= max_output:
                return proc.stdout, 'zstd'
            return None, 'zstd_unresolved'
        except Exception:
            return None, 'zstd_unresolved'

    return None, 'zstd_unavailable'
