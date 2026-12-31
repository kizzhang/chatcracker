"""On-demand WeChat 4.x image decryption (standard library + Windows CNG).

Decrypts local WeChat ``.dat`` image attachments (V2, V1, legacy 3.x XOR, or
plain) strictly on demand into an isolated output directory. Derived image keys
and UIN candidates stay in process memory only and are never printed, logged,
or persisted. Optional ``ffmpeg`` in PATH transcodes WeChat ``wxgf`` (HEVC)
containers to PNG unless ``--raw-wxgf`` is requested.
"""
from __future__ import annotations

from contextlib import closing
import ctypes
from datetime import datetime, timedelta, timezone
import hashlib
import heapq
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import tempfile
import threading
import time
from xml.parsers import expat
import zlib

import wechat_backend as backend
import wechat_queries as queries
import wecomcracker as wc

DAT_V1_MAGIC = b"\x07\x08V1\x08\x07"
DAT_V2_MAGIC = b"\x07\x08V2\x08\x07"
DAT_V1_KEY = b"cfcd208495d565ef"

MAX_DAT_BYTES = 128 * 1024 * 1024
MAX_OUTPUT_IMAGE_BYTES = 128 * 1024 * 1024
MAX_FFMPEG_STDERR_BYTES = 16 * 1024
FFMPEG_TIMEOUT_SECONDS = 30.0
MAX_WXGF_VPS_MARKERS = 64
MAX_WXGF_SEGMENTS = 8
MIN_WXGF_SEGMENT_BYTES = 16
MAX_IMAGE_XML_CHARS = 500_000
MAX_IMAGE_ZSTD_FRAMES = 64
MAX_XML_INT_DIGITS = 18
MAX_XML_ELEMENTS = 4096
MAX_XML_ATTRS = 4096
MAX_CONTAINER_CHUNKS = 65_536
MAX_BMP_RLE_OPS = 1_000_000
TIMESTAMP_FALLBACK_WINDOW_SECONDS = 900
EXACT_SIZE_MAX_SKEW_SECONDS = 7 * 86400
MAX_ATTACH_SCAN_ENTRIES = 10_000
MAX_CANDIDATE_DECRYPTS_PER_MESSAGE = 64
MAX_KVCOMM_SCAN_ENTRIES = 1024
MAX_KVCOMM_STAT_FILES = 64

CREATE_SUSPENDED = 0x00000004
TH32CS_SNAPTHREAD = 0x00000004
THREAD_SUSPEND_RESUME = 0x0002
JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_XML_INT_FIELDS = (
    ("length", "length"),
    ("hd_length", "hdlength"),
    ("thumb_length", "cdnthumblength"),
    ("hevc_mid_size", "hevc_mid_size"),
    ("thumb_width", "cdnthumbwidth"),
    ("thumb_height", "cdnthumbheight"),
    ("mid_width", "cdnmidwidth"),
    ("mid_height", "cdnmidheight"),
    ("hd_width", "cdnhdwidth"),
    ("hd_height", "cdnhdheight"),
)
_XML_FALLBACK_KEYS = ("md5",) + tuple(src for _, src in _XML_INT_FIELDS)
_XML_IDENT_KEYS = frozenset({"md5", "length", "hdlength", "hevc_mid_size", "cdnthumblength"})
_XML_ATTR_NAME_RE = re.compile(r"[A-Za-z_:][A-Za-z0-9_.:-]*")
_MESSAGE_ID_RE = re.compile(r"^(?:message|biz_message)_[0-9]+\.db:Msg_[0-9a-f]{32}:[0-9]+$")

_WIN_PROC_API_READY = False


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wc.wt.DWORD),
        ("cntUsage", wc.wt.DWORD),
        ("th32ThreadID", wc.wt.DWORD),
        ("th32OwnerProcessID", wc.wt.DWORD),
        ("tpBasePri", wc.wt.LONG),
        ("tpDeltaPri", wc.wt.LONG),
        ("dwFlags", wc.wt.DWORD),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wc.wt.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wc.wt.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wc.wt.DWORD),
        ("SchedulingClass", wc.wt.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _ensure_win_proc_api() -> None:
    global _WIN_PROC_API_READY
    if _WIN_PROC_API_READY or os.name != "nt":
        return
    wc.kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wc.wt.LPCWSTR]
    wc.kernel32.CreateJobObjectW.restype = wc.wt.HANDLE
    wc.kernel32.SetInformationJobObject.argtypes = [
        wc.wt.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wc.wt.DWORD,
    ]
    wc.kernel32.SetInformationJobObject.restype = wc.wt.BOOL
    wc.kernel32.AssignProcessToJobObject.argtypes = [wc.wt.HANDLE, wc.wt.HANDLE]
    wc.kernel32.AssignProcessToJobObject.restype = wc.wt.BOOL
    wc.kernel32.TerminateJobObject.argtypes = [wc.wt.HANDLE, wc.wt.UINT]
    wc.kernel32.TerminateJobObject.restype = wc.wt.BOOL
    wc.kernel32.Thread32First.argtypes = [wc.wt.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    wc.kernel32.Thread32First.restype = wc.wt.BOOL
    wc.kernel32.Thread32Next.argtypes = [wc.wt.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    wc.kernel32.Thread32Next.restype = wc.wt.BOOL
    wc.kernel32.OpenThread.argtypes = [wc.wt.DWORD, wc.wt.BOOL, wc.wt.DWORD]
    wc.kernel32.OpenThread.restype = wc.wt.HANDLE
    wc.kernel32.ResumeThread.argtypes = [wc.wt.HANDLE]
    wc.kernel32.ResumeThread.restype = wc.wt.DWORD
    _WIN_PROC_API_READY = True


def _xor_bytes(data: bytes, xor_b: int) -> bytes:
    if not data or xor_b == 0:
        return data
    table = bytes(i ^ xor_b for i in range(256))
    return data.translate(table)


class WindowsAesEcb:
    """Windows CNG (``bcrypt.dll``) AES-128-ECB wrapper."""

    def __init__(self) -> None:
        self._algorithm = ctypes.c_void_p()
        status = wc.bcrypt.BCryptOpenAlgorithmProvider(
            ctypes.byref(self._algorithm), "AES", None, 0
        )
        wc._check_ntstatus(status, "BCryptOpenAlgorithmProvider")
        try:
            mode = "ChainingModeECB\x00".encode("utf-16-le")
            mode_buffer = ctypes.create_string_buffer(mode)
            status = wc.bcrypt.BCryptSetProperty(
                self._algorithm,
                "ChainingMode",
                mode_buffer,
                len(mode),
                0,
            )
            wc._check_ntstatus(status, "BCryptSetProperty(ChainingModeECB)")
            self._key_object_length = self._get_ulong_property("ObjectLength")
            block_length = self._get_ulong_property("BlockLength")
            if block_length != 16:
                raise OSError(f"AES 块长度异常：{block_length}")
        except Exception:
            wc.bcrypt.BCryptCloseAlgorithmProvider(self._algorithm, 0)
            self._algorithm = ctypes.c_void_p()
            raise

    def _get_ulong_property(self, name: str) -> int:
        value = wc.wt.ULONG()
        written = wc.wt.ULONG()
        status = wc.bcrypt.BCryptGetProperty(
            self._algorithm,
            name,
            ctypes.byref(value),
            ctypes.sizeof(value),
            ctypes.byref(written),
            0,
        )
        wc._check_ntstatus(status, f"BCryptGetProperty({name})")
        return int(value.value)

    def decrypt(self, key: bytes, ciphertext: bytes) -> bytes:
        if len(key) != 16:
            raise ValueError("AES-128 密钥必须正好为 16 字节")
        if not ciphertext or len(ciphertext) % 16:
            raise ValueError("ECB 密文长度必须是 16 的非零倍数")

        key_handle = ctypes.c_void_p()
        key_object = ctypes.create_string_buffer(self._key_object_length)
        key_material = ctypes.create_string_buffer(key, len(key))
        status = wc.bcrypt.BCryptGenerateSymmetricKey(
            self._algorithm,
            ctypes.byref(key_handle),
            key_object,
            self._key_object_length,
            key_material,
            len(key),
            0,
        )
        wc._check_ntstatus(status, "BCryptGenerateSymmetricKey")
        try:
            source = ctypes.create_string_buffer(ciphertext, len(ciphertext))
            output = ctypes.create_string_buffer(len(ciphertext))
            written = wc.wt.ULONG()
            status = wc.bcrypt.BCryptDecrypt(
                key_handle,
                source,
                len(ciphertext),
                None,
                None,
                0,
                output,
                len(ciphertext),
                ctypes.byref(written),
                0,
            )
            wc._check_ntstatus(status, "BCryptDecrypt")
            if written.value != len(ciphertext):
                raise OSError(
                    f"BCryptDecrypt 返回了 {written.value} 字节，"
                    f"预期为 {len(ciphertext)} 字节"
                )
            return output.raw[: written.value]
        finally:
            wc.bcrypt.BCryptDestroyKey(key_handle)

    def close(self) -> None:
        if self._algorithm:
            wc.bcrypt.BCryptCloseAlgorithmProvider(self._algorithm, 0)
            self._algorithm = ctypes.c_void_p()

    def __enter__(self) -> "WindowsAesEcb":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def cng_ecb_self_test(aes: WindowsAesEcb) -> None:
    """Verify Windows CNG AES-128-ECB against NIST SP 800-38A F.1.2."""
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    ciphertext = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")
    expected = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    actual = aes.decrypt(key, ciphertext)
    if actual != expected:
        raise RuntimeError("Windows CNG AES-128-ECB 自检失败")


def detect_image_format(data: bytes) -> str | None:
    """Identify supported image container magic bytes without false positives."""
    if len(data) >= 8 and data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if len(data) >= 4 and data.startswith(b"\xff\xd8\xff") and data[3] >= 0xC0:
        return "jpg"
    if len(data) >= 6 and data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if len(data) >= 4 and data.startswith(b"wxgf"):
        return "wxgf"
    if len(data) >= 14 and data.startswith(b"BM") and data[6:10] == b"\x00\x00\x00\x00":
        return "bmp"
    return None


def _validate_png(data: bytes) -> bool:
    if len(data) < 45 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    view = memoryview(data)
    pos = 8
    chunks = 0
    seen_ihdr = False
    seen_idat = False
    total = len(data)
    while pos + 12 <= total and chunks < MAX_CONTAINER_CHUNKS:
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > total:
            return False
        stored_crc = struct.unpack_from(">I", data, pos + 8 + length)[0]
        if (zlib.crc32(view[pos + 4 : pos + 8 + length]) & 0xFFFFFFFF) != stored_crc:
            return False
        if chunks == 0:
            if ctype != b"IHDR" or length != 13:
                return False
            width, height = struct.unpack_from(">II", data, pos + 8)
            if width == 0 or height == 0:
                return False
            seen_ihdr = True
        elif ctype == b"IDAT":
            if length > 0:
                seen_idat = True
        elif ctype == b"IEND":
            return seen_ihdr and seen_idat and length == 0
        pos = chunk_end
        chunks += 1
    return False


_JPEG_SOF_MARKERS = frozenset({
    0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
    0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
})


def _validate_jpeg(data: bytes) -> bool:
    if len(data) < 16 or not data.startswith(b"\xff\xd8\xff"):
        return False
    pos = 2
    segments = 0
    has_sof = False
    sof_component_ids: set[int] = set()
    has_scan_data = False
    length = len(data)
    while pos < length and segments < MAX_CONTAINER_CHUNKS:
        if data[pos] != 0xFF:
            return False
        while pos < length and data[pos] == 0xFF:
            pos += 1
        if pos >= length:
            return False
        marker = data[pos]
        pos += 1
        segments += 1
        if marker == 0xD9:  # EOI
            return has_sof and has_scan_data
        if marker == 0x00 or marker == 0x01 or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > length:
            return False
        seg_len = struct.unpack_from(">H", data, pos)[0]
        if seg_len < 2 or pos + seg_len > length:
            return False
        if marker in _JPEG_SOF_MARKERS:
            if seg_len < 11:
                return False
            precision = data[pos + 2]
            height, width = struct.unpack_from(">HH", data, pos + 3)
            nf = data[pos + 7]
            if not (2 <= precision <= 16) or width == 0 or height == 0 or nf == 0:
                return False
            if seg_len != 8 + 3 * nf:
                return False
            comp_ids: set[int] = set()
            for idx in range(nf):
                cid = data[pos + 8 + idx * 3]
                hv = data[pos + 9 + idx * 3]
                if cid in comp_ids or (hv >> 4) == 0 or (hv & 0x0F) == 0:
                    return False
                comp_ids.add(cid)
            has_sof = True
            sof_component_ids = comp_ids
        if marker == 0xDA:  # SOS
            if not has_sof or seg_len < 8:
                return False
            ns = data[pos + 2]
            if not (1 <= ns <= 4) or ns > len(sof_component_ids) or seg_len != 6 + 2 * ns:
                return False
            seen_cs: set[int] = set()
            for idx in range(ns):
                cs = data[pos + 3 + idx * 2]
                if cs not in sof_component_ids or cs in seen_cs:
                    return False
                seen_cs.add(cs)
            pos += seg_len
            non_marker_bytes = 0
            while True:
                ff = data.find(b"\xff", pos)
                if ff < 0 or ff + 1 >= length:
                    return False
                if ff > pos:
                    non_marker_bytes += ff - pos
                nxt = data[ff + 1]
                if nxt == 0x00:
                    # Byte-stuffed 0xFF inside entropy-coded scan data
                    non_marker_bytes += 1
                    pos = ff + 2
                    continue
                if 0xD0 <= nxt <= 0xD7:
                    # Restart marker (not entropy-coded image data)
                    pos = ff + 2
                    continue
                if nxt == 0xFF:
                    # Fill byte before marker
                    pos = ff + 1
                    continue
                if non_marker_bytes == 0:
                    return False
                has_scan_data = True
                pos = ff
                break
        else:
            pos += seg_len
    return False


def _validate_gif(data: bytes) -> bool:
    if len(data) < 14 or not data.startswith((b"GIF87a", b"GIF89a")):
        return False
    width, height, packed = struct.unpack_from("<HHB", data, 6)
    if width == 0 or height == 0:
        return False
    pos = 13
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
    length = len(data)
    has_image = False
    blocks = 0
    while pos < length and blocks < MAX_CONTAINER_CHUNKS:
        intro = data[pos]
        pos += 1
        blocks += 1
        if intro == 0x3B:  # Trailer
            if not has_image:
                return False
            return all(b == 0 for b in data[pos:])
        if intro == 0x2C:  # Image Descriptor
            if pos + 9 > length:
                return False
            img_w, img_h, img_packed = struct.unpack_from("<HHB", data, pos + 4)
            if img_w == 0 or img_h == 0:
                return False
            pos += 9
            if img_packed & 0x80:
                pos += 3 * (1 << ((img_packed & 0x07) + 1))
            if pos >= length:
                return False
            pos += 1  # LZW minimum code size
            image_data_bytes = 0
            while True:
                if pos >= length:
                    return False
                sub_len = data[pos]
                pos += 1
                if sub_len == 0:
                    break
                image_data_bytes += sub_len
                pos += sub_len
                if pos > length:
                    return False
            if image_data_bytes == 0:
                return False
            has_image = True
        elif intro == 0x21:  # Extension
            if pos >= length:
                return False
            pos += 1  # Extension label
            while True:
                if pos >= length:
                    return False
                sub_len = data[pos]
                pos += 1
                if sub_len == 0:
                    break
                pos += sub_len
                if pos > length:
                    return False
        else:
            return False
    return False


def _is_valid_vp8_payload(data: bytes, offset: int, size: int) -> bool:
    if size < 11 or offset + size > len(data):
        return False
    # RFC 6386 §9.1 / RFC 9649: WebP VP8 chunks must be keyframes with start code 9d 01 2a
    # and a non-empty first partition that fits inside the chunk payload.
    frame_tag = data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16)
    first_part_size = frame_tag >> 5
    if (frame_tag & 0x01) != 0 or data[offset + 3 : offset + 6] != b"\x9d\x01\x2a":
        return False
    if first_part_size == 0 or 10 + first_part_size > size:
        return False
    w_raw, h_raw = struct.unpack_from("<HH", data, offset + 6)
    return (w_raw & 0x3FFF) > 0 and (h_raw & 0x3FFF) > 0


def _is_valid_vp8l_payload(data: bytes, offset: int, size: int) -> bool:
    if size < 8 or offset + size > len(data):
        return False
    # RFC 9649 §3.4: 0x2F signature followed by 32-bit header with 3-bit version == 0.
    if data[offset] != 0x2F:
        return False
    header_bits = struct.unpack_from("<I", data, offset + 1)[0]
    return (header_bits >> 29) == 0


def _validate_webp(data: bytes) -> bool:
    if len(data) < 20 or not data.startswith(b"RIFF") or data[8:12] != b"WEBP":
        return False
    riff_size = struct.unpack_from("<I", data, 4)[0]
    if riff_size < 12 or 8 + riff_size != len(data):
        return False
    limit = len(data)
    pos = 12
    chunks = 0
    has_image_payload = False
    while pos < limit:
        if chunks >= MAX_CONTAINER_CHUNKS or pos + 8 > limit:
            return False
        fourcc = data[pos : pos + 4]
        csize = struct.unpack_from("<I", data, pos + 4)[0]
        cend = pos + 8 + csize
        padded_end = cend + (csize & 1)
        if padded_end > limit:
            return False
        # VP8X is only an extended metadata header; require valid frame/image data.
        if fourcc == b"VP8 ":
            if not _is_valid_vp8_payload(data, pos + 8, csize):
                return False
            has_image_payload = True
        elif fourcc == b"VP8L":
            if not _is_valid_vp8l_payload(data, pos + 8, csize):
                return False
            has_image_payload = True
        elif fourcc == b"ANMF":
            if csize < 24:
                return False
            # ANMF has a 16-byte frame header followed by nested frame sub-chunks;
            # every ANMF frame must independently contain a valid VP8/VP8L payload
            # and consume the entire frame boundary cleanly.
            sub_pos = pos + 8 + 16
            sub_chunks = 0
            frame_has_payload = False
            while sub_pos < cend:
                if sub_chunks >= 64 or sub_pos + 8 > cend:
                    return False
                sub_fourcc = data[sub_pos : sub_pos + 4]
                sub_size = struct.unpack_from("<I", data, sub_pos + 4)[0]
                sub_end = sub_pos + 8 + sub_size
                sub_padded_end = sub_end + (sub_size & 1)
                if sub_padded_end > cend:
                    return False
                if sub_fourcc == b"VP8 ":
                    if not _is_valid_vp8_payload(data, sub_pos + 8, sub_size):
                        return False
                    frame_has_payload = True
                elif sub_fourcc == b"VP8L":
                    if not _is_valid_vp8l_payload(data, sub_pos + 8, sub_size):
                        return False
                    frame_has_payload = True
                sub_pos = sub_padded_end
                sub_chunks += 1
            if sub_pos != cend or not frame_has_payload:
                return False
            has_image_payload = True
        pos = padded_end
        chunks += 1
    return pos == limit and has_image_payload


def _validate_bmp_rle(
    data: bytes,
    start: int,
    end: int,
    width: int,
    height: int,
    *,
    is_rle4: bool,
) -> bool:
    """Bounded command walker for Windows BMP BI_RLE8 and BI_RLE4 streams."""
    pos = start
    x = 0
    y = 0
    ops = 0
    while pos + 2 <= end:
        if ops >= MAX_BMP_RLE_OPS:
            return False
        first = data[pos]
        second = data[pos + 1]
        pos += 2
        ops += 1
        if first > 0:
            if y >= height or x + first > width:
                return False
            x += first
            continue
        if second == 0:  # End of line (EOL)
            if y >= height:
                return False
            x = 0
            y += 1
        elif second == 1:  # End of bitmap (EOB)
            return all(b == 0 for b in data[pos:end])
        elif second == 2:  # Delta (dx, dy)
            if pos + 2 > end:
                return False
            dx = data[pos]
            dy = data[pos + 1]
            pos += 2
            x += dx
            y += dy
            if y >= height or x > width:
                return False
        else:  # Absolute run (`second` >= 3 literal pixels, 16-bit word aligned)
            count = second
            if y >= height or x + count > width:
                return False
            byte_len = (count + 1) // 2 if is_rle4 else count
            padded_len = byte_len + (byte_len & 1)
            if pos + padded_len > end:
                return False
            x += count
            pos += padded_len
    return False


def _validate_bmp(data: bytes) -> bool:
    if len(data) < 26 or not data.startswith(b"BM") or data[6:10] != b"\x00\x00\x00\x00":
        return False
    bf_size, _, bf_off = struct.unpack_from("<III", data, 2)
    if not (26 <= bf_size <= len(data)):
        return False
    dib_size = struct.unpack_from("<I", data, 14)[0]
    if dib_size == 12 and len(data) >= 26:
        if not (14 + dib_size <= bf_off < bf_size):
            return False
        w, h, planes, bpp = struct.unpack_from("<HHHH", data, 18)
        if w == 0 or h == 0 or planes != 1 or bpp not in (1, 4, 8, 24):
            return False
        row_stride = ((w * bpp + 31) // 32) * 4
        return bf_off + row_stride * h <= bf_size
    if dib_size >= 40 and 14 + dib_size <= len(data):
        if not (14 + dib_size <= bf_off < bf_size):
            return False
        w, h, planes, bpp, compression = struct.unpack_from("<iiHHI", data, 18)
        if w <= 0 or h == 0 or planes != 1 or bpp not in (1, 4, 8, 16, 24, 32):
            return False
        row_stride = ((w * bpp + 31) // 32) * 4
        if compression == 0:  # BI_RGB
            return bf_off + row_stride * abs(h) <= bf_size
        if compression == 3:  # BI_BITFIELDS
            if bpp not in (16, 32):
                return False
            if dib_size < 52 and bf_off < 14 + dib_size + 12:
                return False
            return bf_off + row_stride * abs(h) <= bf_size
        if compression == 6:  # BI_ALPHABITFIELDS
            if bpp not in (16, 32):
                return False
            if dib_size < 56 and bf_off < 14 + dib_size + 16:
                return False
            return bf_off + row_stride * abs(h) <= bf_size
        if compression == 1 and bpp == 8:  # BI_RLE8
            return h > 0 and _validate_bmp_rle(data, bf_off, bf_size, w, h, is_rle4=False)
        if compression == 2 and bpp == 4:  # BI_RLE4
            return h > 0 and _validate_bmp_rle(data, bf_off, bf_size, w, h, is_rle4=True)
        return False
    return False


def validate_image_container(data: bytes, fmt: str) -> bool:
    """Perform bounded structural integrity checks on a decoded image payload."""
    if fmt == "png":
        return _validate_png(data)
    if fmt == "jpg":
        return _validate_jpeg(data)
    if fmt == "gif":
        return _validate_gif(data)
    if fmt == "webp":
        return _validate_webp(data)
    if fmt == "bmp":
        return _validate_bmp(data)
    if fmt == "wxgf":
        if len(data) < 16 or not data.startswith(b"wxgf"):
            return False
        try:
            segs = extract_wxgf_hevc_segments(data)
        except RuntimeError:
            return False
        return any(len(seg) >= MIN_WXGF_SEGMENT_BYTES for seg in segs)
    return False


def _is_malformed_ident_attr(lk: str, raw_value: str) -> bool:
    """Return True if a supplied, nonempty identifying attribute is malformed (including whitespace-only)."""
    if raw_value == "":
        return False
    if lk == "md5":
        return not bool(re.fullmatch(r"[0-9a-f]{32}", raw_value.strip().lower()))
    if lk in _XML_IDENT_KEYS:
        s = raw_value.strip()
        return not (s.isascii() and s.isdigit() and len(s) <= MAX_XML_INT_DIGITS)
    return False


def _record_img_attr(
    attrs: dict[str, str],
    key: str,
    value: str,
    malformed_flag: list[bool] | None = None,
) -> bool:
    """Record a normalized XML attribute; validate every occurrence before deduplication."""
    lk = key.lower()
    if malformed_flag is not None and lk in _XML_IDENT_KEYS and _is_malformed_ident_attr(lk, value):
        malformed_flag[0] = True
    if lk in attrs:
        if lk in _XML_IDENT_KEYS:
            prev = attrs[lk].strip().lower() if lk == "md5" else attrs[lk].strip()
            curr = value.strip().lower() if lk == "md5" else value.strip()
            if prev != curr:
                return False
        return True
    attrs[lk] = value
    return True


def _parse_img_tag_attrs_fallback(body: str) -> tuple[dict[str, str], bool, bool]:
    """Context- and quote-aware linear XML scanner for malformed ``<img ...>`` tags.

    Returns ``(attrs, conflict_or_invalid, incomplete)``. Tracks comments,
    CDATA sections, processing instructions, closing tags, parent-element nesting,
    and surrounding tag attributes so fake ``<img ...>`` substrings inside comments,
    CDATA, or quoted parent attributes are never mistaken for real markup. Fails
    closed on malformed/truncated XML yielding zero ``<img>`` tags, truncated tags
    lacking a valid 32-hex MD5, conflicting identifying attributes, or scan limits.
    """
    attrs: dict[str, str] = {}
    malformed_ident = [False]
    i = 0
    n = len(body)
    tags_seen = 0
    elements_seen = 0
    attrs_seen = 0
    open_tags: list[str] = []
    root_started = False
    root_completed = False
    had_truncated_img = False

    while i < n:
        lt = body.find("<", i)
        if not root_started or root_completed:
            between = body[i : lt if lt >= 0 else n]
            if between.strip():
                return {}, True, False
        if lt < 0:
            break
        i = lt
        if body.startswith("<!--", i):
            end_c = body.find("-->", i + 4)
            if end_c < 0:
                return {}, True, False
            i = end_c + 3
            continue
        if body.startswith("<![CDATA[", i):
            if not root_started or root_completed:
                return {}, True, False
            end_cd = body.find("]]>", i + 9)
            if end_cd < 0:
                return {}, True, False
            i = end_cd + 3
            continue
        if body.startswith("<?", i):
            end_pi = body.find("?>", i + 2)
            if end_pi < 0:
                return {}, True, False
            i = end_pi + 2
            continue
        if body.startswith("</", i):
            if root_completed:
                return {}, True, False
            close_m = _XML_ATTR_NAME_RE.match(body, i + 2)
            if not close_m:
                return {}, True, False
            close_name = close_m.group(0)
            j = close_m.end()
            while j < n and body[j].isspace():
                j += 1
            if j >= n or body[j] != ">":
                return {}, True, False
            if not open_tags or open_tags[-1] != close_name:
                return {}, True, False
            open_tags.pop()
            if not open_tags:
                root_completed = True
            i = j + 1
            continue
        if body.startswith("<!", i):
            return {}, True, False
        if root_completed:
            return {}, True, False
        root_started = True

        name_m = _XML_ATTR_NAME_RE.match(body, i + 1)
        if not name_m:
            return {}, True, False
        raw_tag_name = name_m.group(0)
        tag_name = raw_tag_name.lower()
        i = name_m.end()
        if i < n and not (body[i].isspace() or body[i] in (">", "/")):
            return {}, True, False

        elements_seen += 1
        if elements_seen > MAX_XML_ELEMENTS:
            return {}, True, False

        is_img = tag_name == "img"
        if is_img:
            if open_tags and [t.lower() for t in open_tags] != ["msg"]:
                return {}, True, False
            tags_seen += 1
            if tags_seen > 1:
                return {}, True, False

        tag_start = i
        tag_closed = False
        self_closing = False
        tag_attrs: dict[str, str] = {}
        while i < n:
            while i < n and body[i].isspace():
                i += 1
                if i - tag_start > 16384:
                    return {}, True, False
            if i - tag_start > 16384:
                return {}, True, False
            if i >= n:
                break
            if body[i] == ">":
                i += 1
                if i - tag_start > 16384:
                    return {}, True, False
                tag_closed = True
                break
            if body[i] == "/":
                if i + 1 < n and body[i + 1] == ">":
                    i += 2
                    if i - tag_start > 16384:
                        return {}, True, False
                    tag_closed = True
                    self_closing = True
                    break
                return {}, True, False
            attr_m = _XML_ATTR_NAME_RE.match(body, i)
            if not attr_m:
                return {}, True, False
            attrs_seen += 1
            if attrs_seen > MAX_XML_ATTRS:
                return {}, True, False
            attr_name = attr_m.group(0).lower()
            i = attr_m.end()
            if i - tag_start > 16384:
                return {}, True, False
            while i < n and body[i].isspace():
                i += 1
                if i - tag_start > 16384:
                    return {}, True, False
            if i >= n or body[i] != "=":
                return {}, True, False
            i += 1
            if i - tag_start > 16384:
                return {}, True, False
            while i < n and body[i].isspace():
                i += 1
                if i - tag_start > 16384:
                    return {}, True, False
            if i >= n or body[i] not in ('"', "'"):
                return {}, True, False
            quote = body[i]
            i += 1
            end_q = body.find(quote, i)
            if end_q < 0 or (end_q + 1) - tag_start > 16384:
                return {}, True, False
            val = body[i:end_q]
            i = end_q + 1
            if is_img:
                if not _record_img_attr(tag_attrs, attr_name, val, malformed_ident):
                    return {}, True, False
        if not tag_closed:
            if not is_img:
                return {}, True, False
            tag_md5 = (tag_attrs.get("md5") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{32}", tag_md5):
                return {}, True, False
            had_truncated_img = True
        elif not self_closing:
            open_tags.append(raw_tag_name)
        elif not open_tags:
            root_completed = True
        if is_img:
            for k, v in tag_attrs.items():
                if not _record_img_attr(attrs, k, v, malformed_ident):
                    return {}, True, False

    if tags_seen == 0:
        # Malformed/truncated XML with no recoverable <img> markup must fail closed.
        return {}, True, False
    if open_tags:
        had_truncated_img = True
    return attrs, False, (had_truncated_img or malformed_ident[0])


class _XmlAbort(Exception):
    pass


def _parse_xml_img_attrs_expat(xml_body: str) -> tuple[dict[str, str], bool, bool]:
    """Bounded streaming XML attribute extractor using Expat without namespace expansion.

    Never constructs a DOM tree and disables namespace URI expansion so crafted
    ``xmlns`` declarations cannot cause memory amplification. Raises
    ``expat.ExpatError`` on malformed XML for the fallback lexical scanner.
    Returns ``(attrs, rejected, malformed_ident)``.
    """
    attrs: dict[str, str] = {}
    malformed_ident = [False]
    elem_stack: list[str] = []
    state = {"elements": 0, "attrs": 0, "imgs": 0, "rejected": False}

    def _reject(*_args: object) -> None:
        state["rejected"] = True
        raise _XmlAbort()

    def _start_elem(name: str, elem_attrs: dict[str, str]) -> None:
        state["elements"] += 1
        state["attrs"] += len(elem_attrs)
        if state["elements"] > MAX_XML_ELEMENTS or state["attrs"] > MAX_XML_ATTRS:
            _reject()
        tag_lower = name.lower()
        if tag_lower == "img":
            if elem_stack and elem_stack != ["msg"]:
                _reject()
            state["imgs"] += 1
            if state["imgs"] > 1:
                _reject()
            for k, v in elem_attrs.items():
                if not _record_img_attr(attrs, k, v, malformed_ident):
                    _reject()
        elem_stack.append(tag_lower)

    def _end_elem(_name: str) -> None:
        if elem_stack:
            elem_stack.pop()

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _reject
    parser.EntityDeclHandler = _reject
    parser.UnparsedEntityDeclHandler = _reject
    parser.NotationDeclHandler = _reject
    parser.StartElementHandler = _start_elem
    parser.EndElementHandler = _end_elem
    try:
        parser.Parse(xml_body, True)
    except _XmlAbort:
        return {}, True, True
    return attrs, state["rejected"], malformed_ident[0]


def _decode_image_content(value: object) -> tuple[str, str, bool]:
    """Decode raw message/compress content strictly in memory for allowlisted XML parsing.

    Returns ``(raw_text, parse_status, oversized)``. Never emits ``raw_text``; callers
    extract only allowlisted non-sensitive fields (32-hex ``md5`` and positive integer
    dimensions/lengths). Bounds compressed input size, Zstandard frame count, and
    incremental chunk copies so concatenated empty frames cannot cause quadratic work.
    """
    if value is None or value == "" or value == b"":
        return "", "empty", False
    if isinstance(value, str):
        if len(value) > MAX_IMAGE_XML_CHARS:
            return "", "oversized_unresolved", True
        return value, "utf8", False
    if not isinstance(value, bytes):
        return "", "unsupported_value", False
    status = "utf8"
    max_bytes = min(queries.ZSTD_MAX_OUTPUT, MAX_IMAGE_XML_CHARS * 4)
    if len(value) > max_bytes:
        return "", "oversized_unresolved", True
    if value.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            from compression.zstd import ZstdDecompressor
        except ImportError as error:
            raise RuntimeError("个人微信压缩消息需要 Python 3.14 的 compression.zstd") from error
        try:
            chunks: list[bytes] = []
            total = 0
            mv = memoryview(value)
            pos = 0
            frames = 0
            in_chunk = 65536
            while pos < len(mv):
                frames += 1
                if frames > MAX_IMAGE_ZSTD_FRAMES:
                    return "", "zstd_unresolved", False
                decompressor = ZstdDecompressor()
                while not decompressor.eof:
                    if pos >= len(mv):
                        return "", "zstd_unresolved", False
                    end = min(pos + in_chunk, len(mv))
                    chunk = decompressor.decompress(mv[pos:end], max_length=max_bytes - total + 1)
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > max_bytes:
                        return "", "oversized_unresolved", True
                    if decompressor.eof:
                        pos = end - len(decompressor.unused_data)
                    else:
                        pos = end
            value = b"".join(chunks)
            status = "zstd"
        except Exception:
            return "", "zstd_unresolved", False
    try:
        decoded = value.decode("utf-8")
    except UnicodeDecodeError:
        return "", "binary_unresolved", False
    if len(decoded) > MAX_IMAGE_XML_CHARS:
        return "", "oversized_unresolved", True
    return decoded, status, False


_BENIGN_IMAGE_PLACEHOLDER_RE = re.compile(r"^\[[^<>\[\]\x00-\x1f\x7f=\"':/\\]{1,32}\]$")


def _extract_image_meta_with_status(raw_text: str) -> tuple[dict[str, object] | None, bool, bool]:
    """Extract allowlisted image metadata directly from bounded in-memory XML.

    Never emits ``raw_text`` and does not run credential redaction prior to XML
    parsing (so comments like ``<!-- key=" --><img .../>`` cannot erase real
    markup); only validated 32-hex ``md5`` and positive integer fields are kept.
    Non-empty non-XML text (including whitespace/BOM-only strings) other than
    short bracketed placeholders (e.g. ``[image]`` / ``[图片]``) fails closed as
    unresolved so truncated or garbled image metadata can never authorize weak
    timestamp matching.
    Returns ``(meta, conflict_or_rejected, incomplete)``.
    """
    if not raw_text:
        return None, False, False
    if len(raw_text) > MAX_IMAGE_XML_CHARS:
        return None, True, True
    body = raw_text.lstrip("\ufeff \t\r\n")
    if not body:
        return None, True, True
    upper_raw = body.upper()
    if "<!DOCTYPE" in upper_raw or "<!ENTITY" in upper_raw:
        return None, True, True
    if not body.startswith("<"):
        prefix_m = re.match(r"^[^\s<>\"'=:]+:\r?\n", body)
        if prefix_m:
            tail_clean = body[prefix_m.end() :].lstrip("\ufeff \t\r\n")
            if tail_clean.startswith("<") or _BENIGN_IMAGE_PLACEHOLDER_RE.fullmatch(tail_clean.strip()):
                body = tail_clean
    looks_like_xml = body.startswith("<")
    if not looks_like_xml:
        if _BENIGN_IMAGE_PLACEHOLDER_RE.fullmatch(body.strip()):
            return None, False, False
        return None, True, True

    attrs: dict[str, str] = {}
    conflict = False
    incomplete = False
    try:
        attrs, conflict, incomplete = _parse_xml_img_attrs_expat(body)
    except expat.ExpatError:
        attrs, conflict, incomplete = _parse_img_tag_attrs_fallback(body)
    if conflict:
        return None, True, True
    if not attrs:
        # Non-empty XML with no recognized primary <img> attributes (e.g. namespaced
        # <m:img/>, CDATA/escaped <img>, or unknown elements) fails closed as unresolved.
        return None, True, True

    meta: dict[str, object] = {}
    md5_raw = attrs.get("md5")
    if md5_raw is not None:
        md5_val = md5_raw.strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}", md5_val):
            meta["md5"] = md5_val
        elif md5_raw != "":
            incomplete = True
    for dst, src in _XML_INT_FIELDS:
        raw_orig = attrs.get(src)
        if raw_orig is None:
            continue
        raw_num = raw_orig.strip()
        if raw_num.isascii() and raw_num.isdigit() and len(raw_num) <= MAX_XML_INT_DIGITS:
            parsed = int(raw_num)
            if parsed > 0:
                meta[dst] = parsed
        elif raw_orig != "" and src in _XML_IDENT_KEYS:
            incomplete = True
    return (meta or None), False, incomplete


def extract_image_meta(raw_text: str) -> dict[str, object] | None:
    """Extract allowlisted non-sensitive image metadata from message XML."""
    meta, _, _ = _extract_image_meta_with_status(raw_text)
    return meta


def _has_reparse_or_unverifiable(path: Path) -> bool:
    """Optional-discovery wrapper: treat unreadable/unverifiable ancestors as unsafe instead of crashing."""
    try:
        return wc._has_reparse_component(path)
    except ValueError:
        return True


def resolve_ffmpeg() -> str | None:
    """Locate ``ffmpeg.exe`` strictly from local absolute ``PATH`` directories.

    Rejects implicit/explicit CWD entries, relative directories, UNC/network
    drives, and unsafe/unverifiable reparse-point redirections (while still
    supporting valid local package-manager links such as WinGet shims targeting
    local drives).
    """
    raw_path = os.environ.get("PATH", "")
    if not raw_path:
        return None
    try:
        cwd = Path.cwd().resolve()
    except OSError:
        cwd = None
    seen: set[str] = set()
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned or cleaned in (".", "..") or not os.path.isabs(cleaned):
            continue
        entry_path = Path(cleaned)
        if (
            not entry_path.drive
            or wc._is_unsupported_output_namespace(entry_path)
            or not wc._is_local_drive_path(entry_path)
            or _has_reparse_or_unverifiable(entry_path)
        ):
            continue
        if cwd is not None and wc._same_existing_path(entry_path, cwd):
            continue
        norm_key = os.path.normcase(cleaned)
        if norm_key in seen:
            continue
        seen.add(norm_key)
        candidate = entry_path / "ffmpeg.exe"
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if wc._is_reparse_path(candidate):
            # Allow single-hop local package-manager symlinks (e.g. WinGet/Scoop),
            # rejecting UNC/remote targets and chained redirects BEFORE resolving.
            try:
                raw_target = os.readlink(candidate)
            except OSError:
                continue
            target_path = Path(raw_target)
            if not target_path.is_absolute():
                target_path = entry_path / target_path
            canon_target = wc._canonical_local_path(target_path)
            if (
                not canon_target.drive
                or wc._is_unsupported_output_namespace(canon_target)
                or not wc._is_local_drive_path(canon_target)
                or _has_reparse_or_unverifiable(canon_target)
            ):
                continue
            resolved_exe = Path(os.path.normpath(str(canon_target.absolute())))
        else:
            if not stat.S_ISREG(st.st_mode):
                continue
            resolved_exe = candidate
        if (
            wc._is_unsupported_output_namespace(resolved_exe)
            or not wc._is_local_drive_path(resolved_exe)
            or _has_reparse_or_unverifiable(resolved_exe)
            or resolved_exe.suffix.lower() != ".exe"
        ):
            continue
        if cwd is not None and wc._same_existing_path(resolved_exe.parent, cwd):
            continue
        try:
            if resolved_exe.is_file():
                return str(resolved_exe)
        except OSError:
            continue
    return None


def _is_safe_local_dir(path: Path, *, require_abs: bool = True) -> bool:
    if wc._is_unsupported_output_namespace(path) or not wc._is_local_drive_path(path):
        return False
    if require_abs and not os.path.isabs(str(path)):
        return False
    if _has_reparse_or_unverifiable(path):
        return False
    try:
        return path.is_dir()
    except OSError:
        return False


def _scan_kvcomm_dir(
    folder: Path,
    allowed_root: Path,
    seen: set[Path],
    out: list[Path],
    budget: list[int],
) -> None:
    if budget[0] <= 0 or len(out) >= MAX_KVCOMM_STAT_FILES or wc._is_reparse_path(folder):
        return
    try:
        with os.scandir(folder) as it:
            for entry in it:
                if budget[0] <= 0 or len(out) >= MAX_KVCOMM_STAT_FILES:
                    return
                budget[0] -= 1
                name = entry.name
                if not (name.startswith("key_") and name.endswith(".statistic")):
                    continue
                item = Path(entry.path)
                if wc._is_reparse_path(item):
                    continue
                try:
                    st = os.lstat(item)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    resolved = item.resolve()
                except OSError:
                    continue
                if (
                    not wc._is_local_drive_path(resolved)
                    or (resolved != allowed_root and allowed_root not in resolved.parents)
                    or resolved in seen
                ):
                    continue
                seen.add(resolved)
                out.append(resolved)
    except OSError:
        return


def kvcomm_stat_files(kvcomm_dir: Path | None = None) -> list[Path]:
    """Bounded discovery of local WeChat 4.x kvcomm ``key_*.statistic`` files."""
    candidates: list[Path] = []
    roots: list[tuple[Path, bool]] = []
    if kvcomm_dir is not None:
        roots.append((Path(kvcomm_dir), False))
    else:
        for env_name in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env_name)
            if base:
                roots.append((Path(base) / "Tencent" / "xwechat", True))

    seen: set[Path] = set()
    budget = [MAX_KVCOMM_SCAN_ENTRIES]
    for root, require_abs in roots:
        if budget[0] <= 0 or len(candidates) >= MAX_KVCOMM_STAT_FILES:
            break
        if not _is_safe_local_dir(root, require_abs=require_abs):
            continue
        try:
            resolved_root = root.resolve()
        except OSError:
            continue
        if kvcomm_dir is not None:
            _scan_kvcomm_dir(resolved_root, resolved_root, seen, candidates, budget)
        try:
            direct_kv = resolved_root / "kvcomm"
            if budget[0] > 0 and len(candidates) < MAX_KVCOMM_STAT_FILES and not wc._is_reparse_path(direct_kv) and direct_kv.is_dir():
                _scan_kvcomm_dir(direct_kv, resolved_root, seen, candidates, budget)
        except OSError:
            pass
        try:
            with os.scandir(resolved_root) as it:
                for entry in it:
                    if budget[0] <= 0 or len(candidates) >= MAX_KVCOMM_STAT_FILES:
                        break
                    budget[0] -= 1
                    if not entry.name.lower().startswith("net"):
                        continue
                    net_dir = Path(entry.path)
                    try:
                        if wc._is_reparse_path(net_dir) or not net_dir.is_dir():
                            continue
                        kv_sub = net_dir / "kvcomm"
                        if not wc._is_reparse_path(kv_sub) and kv_sub.is_dir():
                            _scan_kvcomm_dir(kv_sub, resolved_root, seen, candidates, budget)
                    except OSError:
                        continue
        except OSError:
            continue
        if kvcomm_dir is None and budget[0] > 0 and len(candidates) < MAX_KVCOMM_STAT_FILES:
            _scan_kvcomm_dir(resolved_root, resolved_root, seen, candidates, budget)

    def _safe_mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    candidates.sort(key=_safe_mtime, reverse=True)
    return candidates


def _extract_kvcomm_uins(kvcomm_dir: Path | None = None) -> list[str]:
    uins: list[str] = []
    seen_uins: set[str] = set()
    for stat_file in kvcomm_stat_files(kvcomm_dir):
        match = re.match(r"key_(\d+)[_.]", stat_file.name)
        if match and match.group(1) not in seen_uins:
            seen_uins.add(match.group(1))
            uins.append(match.group(1))
    return uins


def _account_root_lexical(path: Path) -> Path:
    """Derive the account directory lexically without probing ``msg`` first."""
    norm = Path(os.path.normpath(str(wc._canonical_local_path(path).absolute())))
    if norm.name.casefold() == "db_storage" and norm.parent != norm:
        return norm.parent
    return norm


def _resolve_verified_local_root(path: Path, error_message: str) -> Path:
    """Strictly resolve an existing directory to a verified local non-reparse drive path."""
    try:
        resolved = wc._canonical_local_path(path.resolve(strict=True))
    except OSError as exc:
        raise ValueError(error_message) from exc
    if (
        not os.path.isabs(str(resolved))
        or wc._is_unsupported_output_namespace(resolved)
        or not wc._is_local_drive_path(resolved)
        or wc._has_reparse_component(resolved)
    ):
        raise ValueError(error_message)
    try:
        if not resolved.is_dir():
            raise ValueError(error_message)
    except OSError as exc:
        raise ValueError(error_message) from exc
    return resolved


def _assert_no_non_dir_component(
    path: Path,
    error_message: str,
    *,
    stop_at_reparse: bool = False,
) -> None:
    """Verify no existing component along ``path`` (walking ``..`` lexically) is a non-directory.

    When ``stop_at_reparse`` is ``True``, returns once a reparse component is reached
    (so the caller can strictly resolve and validate the reparse target) while still
    rejecting any regular-file component encountered before it (such as ``file\\..\\junc``).
    """
    abs_path = wc._canonical_local_path(path).absolute()
    parts = abs_path.parts
    if not parts:
        raise ValueError(error_message)

    def _check_dir_or_missing(comp: Path) -> str:
        try:
            st = os.lstat(comp)
        except FileNotFoundError:
            return "missing"
        except OSError as exc:
            raise ValueError(error_message) from exc
        attrs = getattr(st, "st_file_attributes", 0)
        if stat.S_ISLNK(st.st_mode) or bool(attrs & 0x400):
            if stop_at_reparse:
                return "reparse"
            raise ValueError(error_message)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(error_message)
        return "dir"

    stack: list[str] = [parts[0]]
    first_state = _check_dir_or_missing(Path(parts[0]))
    if first_state == "reparse":
        return
    missing_depth: int | None = None if first_state == "dir" else 1
    for part in parts[1:]:
        if part == ".":
            continue
        if part == "..":
            if len(stack) > 1:
                stack.pop()
                if missing_depth is not None and len(stack) < missing_depth:
                    missing_depth = None
            continue
        stack.append(part)
        if missing_depth is not None:
            continue
        comp = Path(stack[0]).joinpath(*stack[1:])
        state = _check_dir_or_missing(comp)
        if state == "reparse":
            return
        if state == "missing":
            missing_depth = len(stack)


def _manifest_account_roots_for_protection(decrypted_dir: Path) -> list[Path]:
    """Derive local account/source root(s) from manifest ``source`` for output isolation.

    Requires a readable regular ``snapshot_manifest.json`` with a nonempty,
    verifiable local ``source`` before plaintext export. Rejects regular files
    and non-directory ancestors, protects lexical account roots as well as
    resolved local targets of junctioned account roots and junctioned
    ``db_storage`` leaves, and preserves support for a genuinely deleted
    ``db_storage`` directory.
    """
    manifest = queries.load_snapshot_manifest(decrypted_dir, reject_reparse=True)
    source = manifest.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("快照清单缺少有效的源目录字段，无法确认源账号隔离边界，已拒绝输出明文")
    canon = wc._canonical_local_path(Path(source))
    if (
        not canon.drive
        or not os.path.isabs(str(canon))
        or wc._is_unsupported_output_namespace(canon)
        or not wc._is_local_drive_path(canon)
    ):
        raise ValueError("快照清单中的源目录路径不受支持或无法验证，已拒绝输出明文")

    _assert_no_non_dir_component(
        canon,
        "快照清单中的源数据库路径指向非目录对象或不可验证，已拒绝输出明文",
        stop_at_reparse=True,
    )
    account_root = _account_root_lexical(canon)
    roots: list[Path] = [account_root]
    resolved_account: Path | None = None
    _assert_no_non_dir_component(
        account_root,
        "快照清单中的原账号路径指向非目录对象或不可验证，已拒绝输出明文",
        stop_at_reparse=True,
    )
    if wc._has_reparse_component(account_root):
        resolved_account = _resolve_verified_local_root(
            account_root,
            "快照清单中的原账号目录重定向目标不可访问或不受支持，已拒绝输出明文",
        )
        roots.append(resolved_account)

    if wc._has_reparse_component(canon):
        canon_norm = Path(os.path.normpath(str(canon.absolute())))
        base_account = resolved_account if resolved_account is not None else account_root
        is_deleted_direct_leaf = False
        if ".." not in canon.parts and canon_norm.parent == account_root:
            leaf_state, _ = _lstat_path_state(base_account / canon_norm.name)
            is_deleted_direct_leaf = leaf_state == "missing"
        if not is_deleted_direct_leaf:
            resolved_source = _resolve_verified_local_root(
                canon,
                "快照清单中的源数据库目录重定向目标不可访问或不受支持，已拒绝输出明文",
            )
            roots.append(resolved_source)
            if (
                resolved_source.name.casefold() == "db_storage"
                and resolved_source.parent != resolved_source
                and resolved_source.parent != Path(resolved_source.anchor)
            ):
                roots.append(resolved_source.parent)

    deduped: list[Path] = []
    seen_norm: set[str] = set()
    for item in roots:
        key = os.path.normcase(str(item))
        if key not in seen_norm:
            seen_norm.add(key)
            deduped.append(item)
    return deduped


def _infer_account_dir_from_snapshot(decrypted_dir: Path, *, manifest: dict[str, object] | None = None) -> Path | None:
    """Return the manifest-derived local account dir when present and safe for reading."""
    if manifest is None:
        try:
            manifest = queries.load_snapshot_manifest(decrypted_dir)
        except ValueError:
            return None
    source = manifest.get("source")
    if not isinstance(source, str) or not source:
        return None
    canon = wc._canonical_local_path(Path(source))
    if not canon.drive or not _is_safe_local_dir(canon, require_abs=True):
        return None
    account_root = _account_root_lexical(canon)
    return account_root if _is_safe_local_dir(account_root, require_abs=True) else None


def _infer_account_dir_from_dat(dat_path: Path) -> Path | None:
    resolved = dat_path.resolve()
    for parent in resolved.parents:
        if parent.name.casefold() == "msg" and not wc._is_reparse_path(parent):
            attach = parent / "attach"
            if not wc._is_reparse_path(attach) and attach.is_dir():
                return parent.parent
    return None


def wxid_candidates(account_dir: Path | None, explicit_wxid: str | None = None) -> list[str]:
    """Build ordered wxid candidates for in-memory V2 image key derivation."""
    result: list[str] = []
    if explicit_wxid and explicit_wxid.strip():
        result.append(explicit_wxid.strip())
    if account_dir is not None:
        norm = _account_root_lexical(account_dir)
        folder = norm.name
        stripped = re.sub(r"_[0-9a-fA-F]{4}$", "", folder)
        for item in (stripped, folder):
            if item and item not in result:
                result.append(item)
    return result


def derive_v2_key_in_memory(
    aes: WindowsAesEcb,
    first_ct16: bytes,
    account_dir: Path | None = None,
    explicit_wxid: str | None = None,
    kvcomm_dir: Path | None = None,
    last_ct16: bytes | None = None,
    expected_pad: int = 0,
) -> tuple[bytes, int]:
    """Derive V2 AES-128-ECB key + XOR byte purely in memory.

    Never logs, returns to callers outside decryption, or includes key/UIN
    material in exceptions.
    """
    uins = _extract_kvcomm_uins(kvcomm_dir)
    wx_list = wxid_candidates(account_dir, explicit_wxid)
    for uin in uins:
        for wx in wx_list:
            for key_candidate in (
                hashlib.md5((uin + wx).encode("utf-8")).hexdigest()[:16].encode("ascii"),
                hashlib.md5((uin + wx).encode("utf-8")).digest(),
                hashlib.md5((wx + uin).encode("utf-8")).hexdigest()[:16].encode("ascii"),
            ):
                head = aes.decrypt(key_candidate, first_ct16)
                if detect_image_format(head) is None:
                    continue
                if last_ct16 is not None and 1 <= expected_pad <= 16:
                    tail_block = aes.decrypt(key_candidate, last_ct16)
                    if tail_block[-expected_pad:] != bytes([expected_pad]) * expected_pad:
                        continue
                return key_candidate, int(uin) & 0xFF

    raise RuntimeError(
        "无法从本地 kvcomm 统计文件离线派生个人微信 4.x V2 图片密钥；"
        "请确认当前 Windows 用户已登录过该微信账号，或显式提供 --account-dir / --kvcomm-dir / --wxid。"
    )


def infer_xor_tail_byte(
    img_fmt: str | None, xor_tail: bytes, default_xor: int | None
) -> int:
    """Resolve the single-byte XOR key for the tail section of V1/V2 ``.dat`` files."""
    if not xor_tail:
        return 0
    if img_fmt == "jpg" and len(xor_tail) >= 2:
        if (
            default_xor is not None
            and (xor_tail[-2] ^ default_xor) == 0xFF
            and (xor_tail[-1] ^ default_xor) == 0xD9
        ):
            return default_xor
        inferred = xor_tail[-1] ^ 0xD9
        if (xor_tail[-2] ^ inferred) == 0xFF:
            return inferred
    if img_fmt == "png" and len(xor_tail) >= 8:
        if (
            default_xor is not None
            and _xor_bytes(xor_tail[-8:], default_xor) == b"IEND\xaeB`\x82"
        ):
            return default_xor
        inferred = xor_tail[-1] ^ 0x82
        if _xor_bytes(xor_tail[-8:], inferred) == b"IEND\xaeB`\x82":
            return inferred
    if img_fmt == "gif" and len(xor_tail) >= 1:
        if default_xor is not None and _xor_bytes(xor_tail, default_xor).rstrip(b"\x00").endswith(b"\x3b"):
            return default_xor
        return xor_tail[-1] ^ 0x3B
    if default_xor is not None:
        return default_xor
    raise RuntimeError("无法推断图片尾部 XOR 参数")


def extract_wxgf_hevc_segments(wxgf_bytes: bytes) -> list[bytes]:
    """Extract bounded candidate HEVC Annex-B streams from a ``wxgf`` container.

    Dual-stream ``wxgf`` files (e.g. PNGs with alpha) place a tiny alpha plane
    before a larger RGB plane; keeping only the top ``MAX_WXGF_SEGMENTS`` spans
    ordered by length descending heuristically prioritizes the primary stream
    while preventing memory amplification on crafted inputs.
    """
    top_spans: list[tuple[int, int, int]] = []
    prev_off: int | None = None
    markers = 0
    pos = 0
    while True:
        idx = wxgf_bytes.find(b"\x00\x00\x00\x01\x40\x01", pos)
        if idx < 0:
            break
        markers += 1
        if markers > MAX_WXGF_VPS_MARKERS:
            raise RuntimeError(
                f"WXGF 容器包含过多 HEVC 分段标记（超过 {MAX_WXGF_VPS_MARKERS} 个），拒绝解析"
            )
        if prev_off is not None:
            span = (idx - prev_off, prev_off, idx)
            if len(top_spans) < MAX_WXGF_SEGMENTS:
                heapq.heappush(top_spans, span)
            elif span[0] > top_spans[0][0]:
                heapq.heapreplace(top_spans, span)
        prev_off = idx
        pos = idx + 6

    if prev_off is not None:
        final_span = (len(wxgf_bytes) - prev_off, prev_off, len(wxgf_bytes))
        if len(top_spans) < MAX_WXGF_SEGMENTS:
            heapq.heappush(top_spans, final_span)
        elif final_span[0] > top_spans[0][0]:
            heapq.heapreplace(top_spans, final_span)
        top_spans.sort(key=lambda item: item[0], reverse=True)
        return [wxgf_bytes[start:end] for _, start, end in top_spans]

    sps = wxgf_bytes.find(b"\x00\x00\x00\x01\x42\x01")
    if sps >= 0:
        return [wxgf_bytes[sps:]]
    return []


def _attach_process_job(proc: subprocess.Popen) -> int | None:
    if os.name != "nt":
        return None
    proc_handle = getattr(proc, "_handle", None)
    if proc_handle is None:
        return None
    try:
        raw_handle = int(proc_handle)
    except (TypeError, ValueError):
        return None
    _ensure_win_proc_api()
    job = wc.kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not wc.kernel32.SetInformationJobObject(
        job,
        JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        wc.kernel32.CloseHandle(job)
        return None
    if not wc.kernel32.AssignProcessToJobObject(job, raw_handle):
        wc.kernel32.CloseHandle(job)
        return None
    return int(job)


def _resume_process_threads(pid: int) -> bool:
    if os.name != "nt" or pid <= 0:
        return False
    _ensure_win_proc_api()
    snap = wc.kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return False
    resumed = False
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(_THREADENTRY32)
        ok = wc.kernel32.Thread32First(snap, ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID == pid:
                hthread = wc.kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                if hthread:
                    try:
                        prev = wc.kernel32.ResumeThread(hthread)
                        if prev != 0xFFFFFFFF:
                            resumed = True
                    finally:
                        wc.kernel32.CloseHandle(hthread)
            ok = wc.kernel32.Thread32Next(snap, ctypes.byref(entry))
    finally:
        wc.kernel32.CloseHandle(snap)
    return resumed


def _run_ffmpeg_bounded(
    ffmpeg: str,
    hevc_stream: bytes,
    *,
    max_output_bytes: int = MAX_OUTPUT_IMAGE_BYTES,
    timeout: float = FFMPEG_TIMEOUT_SECONDS,
) -> tuple[int | None, bytes, bytes, bool, bool]:
    """Run ``ffmpeg`` with exception-safe fail-closed job containment and unified deadline."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    use_suspended = os.name == "nt"
    if use_suspended:
        creationflags |= CREATE_SUSPENDED
    deadline = time.monotonic() + max(0.05, timeout)

    proc = subprocess.Popen(
        [
            ffmpeg,
            "-v",
            "error",
            "-f",
            "hevc",
            "-i",
            "pipe:0",
            "-vframes",
            "1",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "pipe:1",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=creationflags,
    )

    real_win_proc = os.name == "nt" and getattr(proc, "_handle", None) is not None
    job: int | None = None
    job_lock = threading.Lock()
    job_closed = False
    timed_out = False
    oversized = False
    stderr_chunks: list[bytes] = []
    stdout_chunks: list[bytes] = []
    stdout_total = 0
    aborted = False
    timer: threading.Timer | None = None
    writer: threading.Thread | None = None
    err_reader: threading.Thread | None = None
    timer_started = False
    writer_started = False
    err_reader_started = False

    def _terminate_tree() -> None:
        with job_lock:
            if job and not job_closed:
                try:
                    wc.kernel32.TerminateJobObject(job, 1)
                except OSError:
                    pass
        try:
            proc.kill()
        except OSError:
            pass

    def _close_job() -> None:
        nonlocal job_closed
        with job_lock:
            if job and not job_closed:
                job_closed = True
                try:
                    wc.kernel32.CloseHandle(job)
                except OSError:
                    pass

    def _on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        _terminate_tree()

    def _write_stdin() -> None:
        assert proc.stdin is not None
        try:
            view = memoryview(hevc_stream)
            for offset in range(0, len(view), 65536):
                proc.stdin.write(view[offset : offset + 65536])
            proc.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def _read_stderr() -> None:
        assert proc.stderr is not None
        captured = 0
        try:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                if captured < MAX_FFMPEG_STDERR_BYTES:
                    keep = chunk[: MAX_FFMPEG_STDERR_BYTES - captured]
                    stderr_chunks.append(keep)
                    captured += len(keep)
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stderr.close()
            except OSError:
                pass

    try:
        if real_win_proc:
            job = _attach_process_job(proc)
            if not job:
                raise RuntimeError("无法为 ffmpeg 建立 Windows 进程树隔离（Job Object），拒绝执行转码")
            if use_suspended and not _resume_process_threads(proc.pid):
                raise RuntimeError("无法恢复挂起的 ffmpeg 进程线程，已中止转码")

        timer = threading.Timer(max(0.05, deadline - time.monotonic()), _on_timeout)
        timer.daemon = True
        writer = threading.Thread(target=_write_stdin, daemon=True)
        err_reader = threading.Thread(target=_read_stderr, daemon=True)

        timer.start()
        timer_started = True
        writer.start()
        writer_started = True
        err_reader.start()
        err_reader_started = True

        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            if stdout_total + len(chunk) > max_output_bytes:
                oversized = True
                aborted = True
                _terminate_tree()
                break
            stdout_chunks.append(chunk)
            stdout_total += len(chunk)

        if not aborted and not timed_out:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                aborted = True
                _terminate_tree()

        if not aborted and not timed_out:
            remaining = max(0.0, deadline - time.monotonic())
            err_reader.join(timeout=remaining)
            if err_reader.is_alive():
                timed_out = True
                aborted = True
                _terminate_tree()
    except BaseException:
        aborted = True
        _terminate_tree()
        raise
    finally:
        _terminate_tree()
        if timer is not None and timer_started:
            timer.cancel()
        for pipe in (proc.stdout, proc.stderr, proc.stdin):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            _terminate_tree()
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass
        if writer is not None and writer_started:
            writer.join(timeout=0.5)
        if err_reader is not None and err_reader_started:
            err_reader.join(timeout=0.5)
        _close_job()

    return proc.returncode, b"".join(stdout_chunks), b"".join(stderr_chunks), oversized, timed_out


def convert_wxgf_to_png(wxgf_bytes: bytes) -> bytes:
    """Transcode a WeChat ``wxgf`` (HEVC) payload to PNG via ``ffmpeg``."""
    ffmpeg = resolve_ffmpeg()
    if not ffmpeg:
        raise RuntimeError(
            "解码微信 WXGF（HEVC）图片需要 ffmpeg，但当前 PATH 中未找到；"
            "请安装 ffmpeg，或添加 --raw-wxgf 输出原始 .wxgf 文件。"
        )
    segments = [seg for seg in extract_wxgf_hevc_segments(wxgf_bytes) if len(seg) >= MIN_WXGF_SEGMENT_BYTES]
    if not segments:
        raise RuntimeError("WXGF 容器中未找到有效的 HEVC 帧")

    overall_deadline = time.monotonic() + FFMPEG_TIMEOUT_SECONDS
    last_error = ""
    for hevc_stream in segments:
        remaining = overall_deadline - time.monotonic()
        if remaining <= 0:
            last_error = f"ffmpeg 转码超时（超过 {int(FFMPEG_TIMEOUT_SECONDS)} 秒）"
            break
        rc, stdout, stderr, oversized, timed_out = _run_ffmpeg_bounded(
            ffmpeg, hevc_stream, timeout=remaining
        )
        if timed_out:
            last_error = f"ffmpeg 转码超时（超过 {int(FFMPEG_TIMEOUT_SECONDS)} 秒）"
            continue
        if oversized:
            last_error = f"ffmpeg 输出超过上限（{MAX_OUTPUT_IMAGE_BYTES} 字节）"
            continue
        if rc == 0 and validate_image_container(stdout, "png"):
            return stdout
        last_error = stderr.decode("utf-8", errors="replace").strip()

    raise RuntimeError(f"WXGF（HEVC）转码 PNG 失败：{last_error or '解码输出无效'}")


def peek_dat_payload_sizes(dat_path: Path, *, error_flag: list[bool] | None = None) -> set[int]:
    """O(1) header inspection returning candidate decrypted payload sizes."""
    state, st = _lstat_path_state(dat_path)
    if state != "file" or st is None:
        if state in ("reparse", "error") and error_flag is not None:
            error_flag[0] = True
        return set()
    try:
        file_size = st.st_size
        with dat_path.open("rb") as stream:
            hdr = stream.read(15)
    except OSError:
        if error_flag is not None:
            error_flag[0] = True
        return set()
    if len(hdr) >= 15 and hdr[:6] in (DAT_V1_MAGIC, DAT_V2_MAGIC):
        _, aes_size, xor_size = struct.unpack_from("<6sII", hdr, 0)
        sizes: set[int] = set()
        if aes_size == 0:
            if 15 + xor_size <= file_size:
                sizes.add(file_size - 15)
        else:
            padded = ((aes_size // 16) + 1) * 16
            if 15 + padded + xor_size <= file_size:
                raw_mid = file_size - 15 - padded - xor_size
                sizes.add(aes_size + raw_mid + xor_size)
            if aes_size % 16 == 0 and 15 + aes_size + xor_size <= file_size:
                raw_mid = file_size - 15 - aes_size - xor_size
                sizes.add(aes_size + raw_mid + xor_size)
        if sizes:
            return sizes
    return {file_size}


def peek_dat_payload_size(dat_path: Path) -> int | None:
    """Backward-compatible single-size peek helper (prefers padded V1/V2 size)."""
    sizes = peek_dat_payload_sizes(dat_path)
    return min(sizes) if sizes else None


def _infer_xor_from_magic(
    data: bytes, default_xor: int | None = None, *, allow_wxgf: bool = False
) -> tuple[int, str] | None:
    head = data[:16]
    if default_xor is not None:
        decoded_head = _xor_bytes(head, default_xor)
        fmt = detect_image_format(decoded_head)
        if fmt is not None and (allow_wxgf or fmt != "wxgf"):
            return default_xor, fmt
    first_candidates = (0xFF, 0x89, 0x47, 0x52, 0x42, 0x77) if allow_wxgf else (0xFF, 0x89, 0x47, 0x52, 0x42)
    tried: set[int] = set()
    if default_xor is not None:
        tried.add(default_xor)
    for expected_b0 in first_candidates:
        key_byte = head[0] ^ expected_b0
        if key_byte in tried:
            continue
        tried.add(key_byte)
        decoded_head = _xor_bytes(head, key_byte)
        fmt = detect_image_format(decoded_head)
        if fmt is not None and (allow_wxgf or fmt != "wxgf"):
            return key_byte, fmt
    return None


def _decrypt_legacy_xor(dat: bytes) -> tuple[bytes, str] | None:
    """Attempt legacy WeChat 3.x single-byte XOR decryption with strict magic check."""
    found = _infer_xor_from_magic(dat, allow_wxgf=False)
    if found is None:
        return None
    key_byte, fmt = found
    return _xor_bytes(dat, key_byte), fmt


def decrypt_dat_bytes(
    dat: bytes,
    aes: WindowsAesEcb,
    v2_key_box: list[tuple[bytes, int] | None],
    *,
    account_dir: Path | None = None,
    explicit_wxid: str | None = None,
    kvcomm_dir: Path | None = None,
    transcode_wxgf: bool = True,
) -> dict[str, object]:
    """Decrypt raw bytes of a WeChat ``.dat`` image file purely in memory."""
    if len(dat) < 16:
        raise ValueError("图片文件过小，无法解析")
    if len(dat) > MAX_DAT_BYTES:
        raise ValueError(f"图片文件超过上限（{MAX_DAT_BYTES} 字节）")

    plain_fmt = detect_image_format(dat)
    if plain_fmt is not None:
        raw_bytes = dat
        enc_mode = "plain"
    elif dat.startswith((DAT_V2_MAGIC, DAT_V1_MAGIC)):
        is_v2 = dat.startswith(DAT_V2_MAGIC)
        enc_mode = "v2" if is_v2 else "v1"
        _, aes_size, xor_size = struct.unpack_from("<6sII", dat, 0)

        default_xor: int | None = None
        if aes_size > 0:
            aligned_enc = ((aes_size + 15) // 16) * 16
            padded_enc = ((aes_size // 16) + 1) * 16
            if aes_size % 16 != 0:
                if 15 + padded_enc + xor_size > len(dat):
                    raise ValueError("V1/V2 .dat 头部长度与文件大小不匹配")
                min_aes_enc = padded_enc
                mandatory_pad = padded_enc - aes_size
            else:
                if 15 + aligned_enc + xor_size > len(dat):
                    raise ValueError("V1/V2 .dat 头部长度与文件大小不匹配")
                min_aes_enc = aligned_enc
                mandatory_pad = 0

            first_ct16 = dat[15:31]
            if is_v2:
                key_pair = v2_key_box[0]
                if key_pair is not None:
                    if detect_image_format(aes.decrypt(key_pair[0], first_ct16)) is None:
                        key_pair = None
                if key_pair is None:
                    key_pair = derive_v2_key_in_memory(
                        aes,
                        first_ct16,
                        account_dir=account_dir,
                        explicit_wxid=explicit_wxid,
                        kvcomm_dir=kvcomm_dir,
                        last_ct16=dat[15 + padded_enc - 16 : 15 + padded_enc] if mandatory_pad else None,
                        expected_pad=mandatory_pad,
                    )
                    v2_key_box[0] = key_pair
                key16, default_xor = key_pair
            else:
                key16 = DAT_V1_KEY

            if aes_size % 16 != 0:
                aes_enc = padded_enc
            elif (
                15 + padded_enc + xor_size <= len(dat)
                and aes.decrypt(key16, dat[15 + aes_size : 15 + aes_size + 16]) == b"\x10" * 16
            ):
                aes_enc = padded_enc
            else:
                aes_enc = min_aes_enc

            aes_pt = aes.decrypt(key16, dat[15 : 15 + aes_enc])
            if aes_enc > aes_size:
                pad_len = aes_enc - aes_size
                if not (1 <= pad_len <= 16 and aes_pt[-pad_len:] == bytes([pad_len]) * pad_len):
                    raise RuntimeError("V1/V2 .dat AES 填充校验失败，文件可能已损坏")
                aes_pt = aes_pt[:-pad_len]
        else:
            if 15 + xor_size > len(dat):
                raise ValueError("V1/V2 .dat 头部长度与文件大小不匹配")
            aes_enc = 0
            aes_pt = b""
            # With aes_size == 0 there is no AES block authenticating an account key
            # for this file; leave default_xor unset so partial-tail XOR requires
            # independent format-footer or magic validation.

        raw_mid = dat[15 + aes_enc : len(dat) - xor_size] if xor_size > 0 else dat[15 + aes_enc :]
        xor_ct = dat[len(dat) - xor_size :] if xor_size > 0 else b""
        head_sample = (aes_pt + raw_mid[:16])[:16]
        head_fmt = detect_image_format(head_sample) if head_sample else None

        if xor_ct:
            if not head_sample:
                found = _infer_xor_from_magic(xor_ct, default_xor=default_xor, allow_wxgf=True)
                if found is None:
                    raise RuntimeError("无法推断图片尾部 XOR 参数")
                xor_b = found[0]
                xor_pt = _xor_bytes(xor_ct, xor_b)
            elif head_fmt == "gif":
                gif_candidates: list[int] = []
                for cand in (
                    default_xor,
                    xor_ct[-1] ^ 0x3B,
                    xor_ct[-1],
                ):
                    if cand is not None and cand not in gif_candidates:
                        gif_candidates.append(cand)
                prefix = aes_pt + raw_mid
                valid_tails: list[tuple[int, bytes]] = []
                for cand in gif_candidates:
                    trial_tail = _xor_bytes(xor_ct, cand)
                    if _validate_gif(prefix + trial_tail):
                        valid_tails.append((cand, trial_tail))
                        if default_xor is not None and cand == default_xor:
                            break
                if len(valid_tails) == 1:
                    xor_pt = valid_tails[0][1]
                elif len(valid_tails) > 1:
                    raise RuntimeError("GIF 尾部 XOR 参数存在歧义，拒绝输出可能损坏的图片")
                else:
                    raise RuntimeError("无法验证 GIF 尾部 XOR 参数或图像结构损坏")
            else:
                xor_b = infer_xor_tail_byte(head_fmt, xor_ct, default_xor)
                xor_pt = _xor_bytes(xor_ct, xor_b)
        else:
            xor_pt = b""

        raw_bytes = aes_pt + raw_mid + xor_pt
        plain_fmt = detect_image_format(raw_bytes)
        if plain_fmt is None:
            raise RuntimeError("解密后未能识别受支持的图片格式")
    else:
        legacy = _decrypt_legacy_xor(dat)
        if legacy is None:
            raise RuntimeError("无法识别的 .dat 图片加密格式")
        raw_bytes, plain_fmt = legacy
        enc_mode = "legacy_xor"

    if not validate_image_container(raw_bytes, plain_fmt):
        raise RuntimeError(f"图片数据不完整或结构损坏（识别为 {plain_fmt}）")

    orig_md5 = hashlib.md5(raw_bytes).hexdigest()
    orig_size = len(raw_bytes)
    out_bytes = raw_bytes
    out_fmt = plain_fmt
    if plain_fmt == "wxgf" and transcode_wxgf:
        out_bytes = convert_wxgf_to_png(raw_bytes)
        out_fmt = "png"

    return {
        "bytes": out_bytes,
        "output_format": out_fmt,
        "orig_format": plain_fmt,
        "orig_size": orig_size,
        "orig_md5": orig_md5,
        "encryption": enc_mode,
    }


class _DatReparseError(ValueError):
    """Raised when a candidate ``.dat`` path resolves to a reparse point at open time."""


def decrypt_dat_file(
    dat_path: Path,
    aes: WindowsAesEcb,
    v2_key_box: list[tuple[bytes, int] | None],
    *,
    account_dir: Path | None = None,
    explicit_wxid: str | None = None,
    kvcomm_dir: Path | None = None,
    transcode_wxgf: bool = True,
) -> dict[str, object]:
    state, _ = _lstat_path_state(dat_path)
    if state == "reparse":
        raise _DatReparseError(f"拒绝读取重解析点图片文件：{dat_path.name}")
    if state == "error":
        raise PermissionError(f"无法校验图片文件访问状态：{dat_path.name}")
    with dat_path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"不是普通图片文件：{dat_path.name}")
        if st.st_size > MAX_DAT_BYTES:
            raise ValueError(f"图片文件超过上限（{MAX_DAT_BYTES} 字节）：{dat_path.name}")
        raw = stream.read(MAX_DAT_BYTES + 1)
        file_id = (st.st_dev, st.st_ino)
    if len(raw) > MAX_DAT_BYTES:
        raise ValueError(f"图片文件超过上限（{MAX_DAT_BYTES} 字节）：{dat_path.name}")
    if len(raw) < 16:
        raise ValueError(f"图片文件过小：{dat_path.name}")
    result = decrypt_dat_bytes(
        raw,
        aes,
        v2_key_box,
        account_dir=account_dir,
        explicit_wxid=explicit_wxid,
        kvcomm_dir=kvcomm_dir,
        transcode_wxgf=transcode_wxgf,
    )
    result["file_id"] = file_id
    return result


def _assert_safe_image_out_dir(protected_roots: list[Path], out_dir: Path) -> None:
    if not protected_roots:
        raise ValueError("缺少受保护的源目录上下文")
    for root in protected_roots:
        wc.assert_safe_output(root, out_dir)


def _month_candidates(send_time: int) -> list[str]:
    """Return local YYYY-MM folders covering ±8 days around ``send_time``."""
    try:
        dt = datetime.fromtimestamp(send_time, timezone.utc).astimezone()
    except (OSError, OverflowError, ValueError):
        return []
    months: list[str] = []
    for delta in (0, -8, 8):
        tag = (dt + timedelta(days=delta)).strftime("%Y-%m")
        if tag not in months:
            months.append(tag)
    return months


def _dat_variant_kind(name: str) -> str:
    low = name.lower()
    if low.endswith("_h.dat"):
        return "hd"
    if low.endswith("_t.dat"):
        return "thumb"
    if low.endswith("_b.dat"):
        return "big"
    if low.endswith("_c.dat"):
        return "compressed"
    return "mid"


def _dat_variant_rank(name: str, prefer: str) -> tuple[int, str]:
    kind = _dat_variant_kind(name)
    order_map = {
        "best": {"hd": 0, "big": 1, "mid": 2, "compressed": 3, "thumb": 4},
        "hd": {"hd": 0, "big": 1, "mid": 2, "compressed": 3, "thumb": 4},
        "mid": {"mid": 0, "compressed": 1, "hd": 2, "big": 3, "thumb": 4},
        "thumb": {"thumb": 0, "compressed": 1, "mid": 2, "hd": 3, "big": 4},
    }
    return order_map.get(prefer, order_map["best"]).get(kind, 9), kind


def _dat_stem(name: str) -> str:
    return re.sub(r"(_[htbc])?\.dat$", "", name, flags=re.IGNORECASE)


def _lstat_path_state(path: Path) -> tuple[str, os.stat_result | None]:
    """Classify a path via ``os.lstat()`` without swallowing permission or I/O errors."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return "missing", None
    except OSError:
        return "error", None
    attrs = getattr(st, "st_file_attributes", 0)
    if stat.S_ISLNK(st.st_mode) or bool(attrs & 0x400):
        return "reparse", st
    if stat.S_ISDIR(st.st_mode):
        return "dir", st
    if stat.S_ISREG(st.st_mode):
        return "file", st
    return "other", st


def _is_usable_dat_file(
    path: Path,
    allowed_root: Path,
    *,
    error_flag: list[bool] | None = None,
) -> bool:
    state, st = _lstat_path_state(path)
    if state != "file" or st is None:
        if state in ("reparse", "error") and error_flag is not None:
            error_flag[0] = True
        return False
    if st.st_size < 16:
        return False
    try:
        resolved = path.resolve()
        if allowed_root in resolved.parents:
            return True
        if error_flag is not None:
            error_flag[0] = True
        return False
    except OSError:
        if error_flag is not None:
            error_flag[0] = True
        return False


def _sql_byte_len_expr(col: str) -> str:
    """Return a SQLite expression measuring exact byte length even with embedded NULs."""
    if sqlite3.sqlite_version_info >= (3, 43, 0):
        return f"octet_length({col})"
    return f"length(CAST({col} AS BLOB))"


def _sql_bounded_id_expr(col: str, max_chars: int = 512, max_bytes: int = 1024) -> str:
    """SQLite projection checking exact byte length BEFORE character counting or materialization."""
    bexpr = _sql_byte_len_expr(col)
    return (
        f"CASE WHEN typeof({col})='text' THEN "
        f"(CASE WHEN {bexpr}<={max_bytes} THEN "
        f"(CASE WHEN length({col})<={max_chars} THEN {col} ELSE NULL END) "
        "ELSE NULL END) "
        f"WHEN typeof({col})='blob' THEN "
        f"(CASE WHEN length({col})<={max_bytes} THEN {col} ELSE NULL END) "
        "ELSE NULL END"
    )


def _sql_content_over_expr(col: str) -> str:
    """SQLite nested CASE checking exact byte length BEFORE character length for content columns."""
    bexpr = _sql_byte_len_expr(col)
    return (
        f"(CASE WHEN typeof({col})='text' THEN "
        f"(CASE WHEN {bexpr}>? THEN 1 WHEN length({col})>? THEN 1 ELSE 0 END) "
        f"WHEN typeof({col})='blob' THEN "
        f"(CASE WHEN length({col})>? THEN 1 ELSE 0 END) "
        "ELSE 0 END)"
    )


def _resolve_username_by_hash_bounded(root: Path, chat_hash: str) -> str:
    """Locate the username matching ``chat_hash`` without materializing oversized DB cells."""
    user_expr = _sql_bounded_id_expr("username")
    with closing(backend.ro_open(root / "contact/contact.db")) as conn:
        for (raw_u,) in conn.execute(f"SELECT {user_expr} FROM contact"):
            if raw_u and hashlib.md5(queries.username_key(raw_u)).hexdigest() == chat_hash:
                return queries.as_text(raw_u)
    with closing(backend.ro_open(root / "session/session.db")) as conn:
        for (raw_u,) in conn.execute(f"SELECT {user_expr} FROM SessionTable"):
            if raw_u and hashlib.md5(queries.username_key(raw_u)).hexdigest() == chat_hash:
                return queries.as_text(raw_u)
    n2i_expr = _sql_bounded_id_expr("user_name")
    for shard in queries.shards(root):
        with closing(backend.ro_open(shard)) as conn:
            for (raw_u,) in conn.execute(f"SELECT {n2i_expr} FROM Name2Id"):
                if raw_u and hashlib.md5(queries.username_key(raw_u)).hexdigest() == chat_hash:
                    return queries.as_text(raw_u)
    return ""


def _lookup_contact_names_bounded(root: Path, usernames: set[str]) -> dict[str, str]:
    """Fetch bounded display names ONLY for the selected conversation and sender usernames."""
    targets = sorted(u for u in usernames if u)
    if not targets:
        return {}
    names: dict[str, str] = {}
    u_expr = _sql_bounded_id_expr("username")
    n_expr = _sql_bounded_id_expr("nick_name")
    r_expr = _sql_bounded_id_expr("remark")
    u_bytes = _sql_byte_len_expr("username")
    with closing(backend.ro_open(root / "contact/contact.db")) as conn:
        for offset in range(0, len(targets), 200):
            batch = targets[offset : offset + 200]
            batch_blobs = [u.encode("utf-8") for u in batch]
            ph = ",".join("?" for _ in batch)
            # Nested CASE checks byte length BEFORE evaluating IN (...) so multi-megabyte
            # TEXT/BLOB usernames never load overflow pages into SQLite native memory.
            sql = (
                f"SELECT {u_expr},{n_expr},{r_expr} FROM contact "
                f"WHERE CASE "
                f"WHEN typeof(username)='text' THEN "
                f"(CASE WHEN {u_bytes}<=1024 THEN username IN ({ph}) ELSE 0 END) "
                f"WHEN typeof(username)='blob' THEN "
                f"(CASE WHEN length(username)<=1024 THEN username IN ({ph}) ELSE 0 END) "
                f"ELSE 0 END"
            )
            for raw_u, raw_nick, raw_remark in conn.execute(sql, batch + batch_blobs):
                if raw_u:
                    u_text = queries.as_text(raw_u)
                    names[u_text] = (
                        (queries.as_text(raw_remark) if raw_remark else "")
                        or (queries.as_text(raw_nick) if raw_nick else "")
                        or u_text
                    )
    return names


def _check_exact_id_uniqueness(
    root: Path,
    target_table: str,
    *,
    local_id: int | None = None,
    message_id: str | None = None,
) -> None:
    """Establish exact-ID uniqueness across ALL rows in ``target_table`` before type/time filters.

    Matches externally represented message identity (``<shard>:<table_name>:<local_id>``)
    across both INTEGER and TEXT storage classes (e.g. ``5`` vs ``'5'``) and across all
    message types using a bounded ``LIMIT 2`` query.
    """
    target_shard: str | None = None
    target_lid: int | None = local_id
    if message_id is not None:
        parts = message_id.split(":")
        if len(parts) != 3 or parts[1] != target_table:
            return
        target_shard = parts[0]
        mid_lid = int(parts[2])
        if target_lid is not None and target_lid != mid_lid:
            return
        target_lid = mid_lid
    if target_lid is None:
        return

    lid_str = str(target_lid)
    lid_bytes = _sql_byte_len_expr("local_id")
    sql = (
        f"SELECT rowid FROM {queries.quote(target_table)} WHERE "
        "CASE WHEN typeof(local_id)='integer' THEN (local_id=?) "
        f"WHEN typeof(local_id)='text' THEN (CASE WHEN {lid_bytes}<=64 THEN (local_id=?) ELSE 0 END) "
        "ELSE 0 END LIMIT 2"
    )
    hits = 0
    matched_mids: list[str] = []
    for shard in queries.shards(root):
        if target_shard is not None and shard.name != target_shard:
            continue
        with closing(backend.ro_open(shard)) as conn:
            has_table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
                (target_table,),
            ).fetchone()
            if not has_table:
                continue
            for _ in conn.execute(sql, (target_lid, lid_str)).fetchall():
                hits += 1
                matched_mids.append(f"{shard.name}:{target_table}:{target_lid}")
                if hits > 1:
                    if message_id is not None:
                        raise ValueError(
                            f"快照中存在多条相同的 message_id={message_id} 记录，无法安全消歧，拒绝导出；请检查快照或改用 --dat 直接指定文件"
                        )
                    ids = ", ".join(matched_mids[:5])
                    raise ValueError(
                        f"local_id={target_lid} 在快照中存在多条匹配记录，请改用 --message-id 精确指定（同分片或跨消息类型重复时请改用 --dat）：{ids}"
                    )


def _collect_conversation_images(
    directory: Path,
    conversation: str,
    *,
    local_id: int | None = None,
    message_id: str | None = None,
    since: int | None = None,
    until: int | None = None,
    limit: int = 20,
    manifest: dict[str, object] | None = None,
    require_unique_id: bool = False,
) -> tuple[dict[str, object], str, str, str, list[dict[str, object]]]:
    if manifest is None:
        manifest = queries.load_snapshot_manifest(directory)
    status = queries.snapshot_status(directory, manifest=manifest)
    root = queries.db_root(directory, manifest=manifest)
    if since is not None and until is not None and since > until:
        raise ValueError("--since 不能大于 --until")

    is_raw_hash = bool(re.fullmatch(r"[a-f0-9]{32}", conversation))
    chat_hash = conversation if is_raw_hash else hashlib.md5(conversation.encode("utf-8")).hexdigest()
    resolved_user = _resolve_username_by_hash_bounded(root, chat_hash) if is_raw_hash else conversation
    resolved_cid = resolved_user or chat_hash
    target_table = "Msg_" + chat_hash
    if require_unique_id:
        _check_exact_id_uniqueness(root, target_table, local_id=local_id, message_id=message_id)

    heap: list[tuple] = []
    for shard in queries.shards(root):
        with closing(backend.ro_open(shard)) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name = ?",
                    (target_table,),
                )
            }
            if target_table not in tables:
                continue
            filters: list[str] = [
                "(typeof(local_type)='integer' AND (local_type & 4294967295)=3)",
                "typeof(local_id)='integer'",
            ]
            params: list[object] = []
            if local_id is not None:
                filters.append("local_id=?")
                params.append(local_id)
            if since is not None or until is not None:
                filters.append("typeof(create_time)='integer'")
            if since is not None:
                filters.append("create_time>=?")
                params.append(since)
            if until is not None:
                filters.append("create_time<=?")
                params.append(until)
            # Stream lightweight, SQLite-type-and-size-bounded identity/ordering columns only
            # (zero ORDER BY temp B-tree and zero multi-megabyte BLOB/TEXT materialization).
            srv_bytes = _sql_byte_len_expr("server_id")
            sql = (
                "SELECT rowid,local_id,"
                "CASE WHEN typeof(server_id)='integer' THEN server_id "
                f"WHEN typeof(server_id)='text' THEN "
                f"(CASE WHEN {srv_bytes}<=256 THEN "
                "(CASE WHEN length(server_id)<=128 THEN server_id ELSE NULL END) "
                "ELSE NULL END) "
                "ELSE NULL END,"
                "CASE WHEN typeof(real_sender_id)='integer' THEN real_sender_id ELSE NULL END,"
                "CASE WHEN typeof(create_time)='integer' THEN create_time ELSE NULL END,"
                "CASE WHEN typeof(sort_seq)='integer' THEN sort_seq ELSE NULL END "
                "FROM "
                + queries.quote(target_table)
                + " WHERE "
                + " AND ".join(filters)
            )
            for rowid, row_local_id, server_id, real_sender_id, create_time, sort_seq in conn.execute(sql, params):
                if not isinstance(row_local_id, int) or isinstance(row_local_id, bool):
                    continue
                mid = f"{shard.name}:{target_table}:{row_local_id}"
                if message_id is not None and mid != message_id:
                    continue
                ct_valid = isinstance(create_time, int) and not isinstance(create_time, bool)
                ss_valid = isinstance(sort_seq, int) and not isinstance(sort_seq, bool)
                ct_key = (1, create_time) if ct_valid else (0, 0)
                ss_key = (1, sort_seq) if ss_valid else (0, 0)
                norm_ct = create_time if ct_valid else None
                item = (
                    ct_key,
                    ss_key,
                    row_local_id,
                    shard.name,
                    target_table,
                    rowid,
                    (shard, rowid, mid, row_local_id, server_id, real_sender_id, norm_ct),
                )
                if len(heap) < limit:
                    heapq.heappush(heap, item)
                elif item[:6] > heap[0][:6]:
                    heapq.heapreplace(heap, item)

    selected_winners = [item[-1] for item in sorted(heap, reverse=True)]
    winners_by_shard: dict[Path, list[tuple]] = {}
    for entry in selected_winners:
        winners_by_shard.setdefault(entry[0], []).append(entry)

    max_blob_bytes = min(queries.ZSTD_MAX_OUTPUT, MAX_IMAGE_XML_CHARS * 4)
    n2i_expr = _sql_bounded_id_expr("user_name")
    msg_over_expr = _sql_content_over_expr("message_content")
    comp_over_expr = _sql_content_over_expr("compress_content")
    record_by_key: dict[tuple[str, int], dict[str, object]] = {}
    selected_senders: set[str] = set()
    for shard, entries in winners_by_shard.items():
        with closing(backend.ro_open(shard)) as conn:
            sender_map: dict[int, str] = {}
            needed_rids = sorted({e[5] for e in entries if isinstance(e[5], int)})
            for offset in range(0, len(needed_rids), 400):
                batch_rids = needed_rids[offset : offset + 400]
                placeholders = ",".join("?" for _ in batch_rids)
                for rid_val, raw_uname in conn.execute(
                    f"SELECT rowid,{n2i_expr} FROM Name2Id WHERE rowid IN ({placeholders})",
                    batch_rids,
                ):
                    if raw_uname:
                        uname_txt = queries.as_text(raw_uname)
                        sender_map[rid_val] = uname_txt
                        selected_senders.add(uname_txt)
            # Enforce exact byte length BEFORE char length inside SQLite so oversized
            # TEXT/BLOB values never load overflow pages into SQLite or Python memory.
            body_sql = (
                f"SELECT {msg_over_expr}, "
                f"CASE WHEN {msg_over_expr}=1 THEN NULL ELSE message_content END, "
                f"{comp_over_expr}, "
                f"CASE WHEN {comp_over_expr}=1 THEN NULL ELSE compress_content END "
                "FROM " + queries.quote(target_table) + " WHERE rowid=?"
            )
            for _, rowid, mid, row_local_id, server_id, real_sender_id, create_time in entries:
                body_row = conn.execute(
                    body_sql,
                    (
                        max_blob_bytes, MAX_IMAGE_XML_CHARS, max_blob_bytes,
                        max_blob_bytes, MAX_IMAGE_XML_CHARS, max_blob_bytes,
                        max_blob_bytes, MAX_IMAGE_XML_CHARS, max_blob_bytes,
                        max_blob_bytes, MAX_IMAGE_XML_CHARS, max_blob_bytes,
                        rowid,
                    ),
                ).fetchone()
                msg_over_sql = bool(body_row[0]) if body_row is not None else False
                msg_raw = body_row[1] if body_row is not None else None
                comp_over_sql = bool(body_row[2]) if body_row is not None else False
                comp_raw = body_row[3] if body_row is not None else None
                if msg_over_sql:
                    text, primary_status, primary_oversized = "", "oversized_unresolved", True
                else:
                    text, primary_status, primary_oversized = _decode_image_content(msg_raw)
                primary_meta, primary_conflict, primary_incomplete = _extract_image_meta_with_status(text)
                if primary_oversized:
                    primary_conflict = True
                    primary_incomplete = True
                fallback_text = ""
                fallback_status = "empty"
                fallback_meta: dict[str, object] | None = None
                fallback_conflict = False
                fallback_incomplete = False
                has_fallback_raw = comp_over_sql or (comp_raw is not None and comp_raw not in ("", b""))
                if comp_over_sql:
                    fallback_text, fallback_status, fallback_oversized = "", "oversized_unresolved", True
                    fallback_conflict = True
                    fallback_incomplete = True
                elif has_fallback_raw:
                    fallback_text, fallback_status, fallback_oversized = _decode_image_content(comp_raw)
                    if fallback_text:
                        fallback_meta, fallback_conflict, fallback_incomplete = _extract_image_meta_with_status(fallback_text)
                    if fallback_oversized:
                        fallback_conflict = True
                        fallback_incomplete = True

                primary_unresolved = primary_status not in ("empty", "utf8", "zstd")
                fallback_unresolved = fallback_status not in ("empty", "utf8", "zstd")
                if not text and has_fallback_raw:
                    if primary_unresolved:
                        parse_status = primary_status + ";compress_content:" + fallback_status
                    elif fallback_text or primary_status == "empty":
                        parse_status = "compress_content:" + fallback_status
                    else:
                        parse_status = primary_status + ";compress_content:" + fallback_status
                elif fallback_unresolved:
                    parse_status = primary_status + ";compress_content:" + fallback_status
                else:
                    parse_status = primary_status

                meta_conflict = primary_conflict or fallback_conflict
                if meta_conflict:
                    image_meta: dict[str, object] | None = None
                elif primary_meta and fallback_meta:
                    merged: dict[str, object] = dict(primary_meta)
                    for k, v in fallback_meta.items():
                        if k in merged and merged[k] != v:
                            if k in ("md5", "length", "hd_length", "hevc_mid_size", "thumb_length"):
                                meta_conflict = True
                                break
                        else:
                            merged[k] = v
                    image_meta = None if meta_conflict else merged
                else:
                    image_meta = primary_meta or fallback_meta

                has_ident = bool(
                    image_meta
                    and any(k in image_meta for k in ("md5", "length", "hd_length", "hevc_mid_size", "thumb_length"))
                )
                meta_unresolved = bool(
                    meta_conflict
                    or primary_unresolved
                    or fallback_unresolved
                    or primary_incomplete
                    or fallback_incomplete
                    or (
                        not has_ident
                        and (
                            bool(image_meta)
                            or ("<img" in text.lower())
                            or ("<img" in fallback_text.lower())
                        )
                    )
                )
                sender = sender_map.get(real_sender_id, "")
                record_by_key[(shard.name, rowid)] = {
                    "message_id": mid,
                    "local_id": row_local_id,
                    "server_id": server_id,
                    "conversation_id": resolved_cid,
                    "conversation_name": resolved_cid,
                    "sender_id": sender,
                    "sender_name": sender,
                    "send_time": create_time,
                    "send_time_iso_utc": wc._timestamp_to_utc_iso(create_time),
                    "parse_status": parse_status,
                    "image_meta": image_meta,
                    "meta_unresolved": meta_unresolved,
                    "source_db": shard.name,
                    "source_table": target_table,
                }

    needed_names = set(selected_senders)
    if resolved_user:
        needed_names.add(resolved_user)
    names = _lookup_contact_names_bounded(root, needed_names)
    resolved_name = names.get(resolved_user, resolved_cid)
    records: list[dict[str, object]] = []
    for entry in selected_winners:
        rec = record_by_key[(entry[0].name, entry[1])]
        rec["conversation_name"] = resolved_name
        s_id = str(rec["sender_id"])
        rec["sender_name"] = names.get(s_id, s_id)
        records.append(rec)
    return status, chat_hash, resolved_cid, resolved_name, records


def _ym_sort_key(name: str, target_ym_index: int | None) -> tuple[int, int, str]:
    if target_ym_index is not None:
        m = re.fullmatch(r"(\d{4})-(\d{2})", name)
        if m:
            ym_idx = int(m.group(1)) * 12 + int(m.group(2))
            return (0, abs(ym_idx - target_ym_index), name)
        return (1, 0, name)
    return (0, 0, name)


def _gather_dat_files(
    chat_attach_dir: Path,
    months: list[str],
    *,
    all_months: bool = False,
    budget_left: list[int] | None = None,
    truncated_flag: list[bool] | None = None,
    exclude_months: set[str] | None = None,
    target_send_time: int | None = None,
    short_files: list[Path] | None = None,
) -> list[Path]:
    """Streaming, budget-bounded enumeration of usable ``.dat`` files via ``os.scandir``."""
    budget = budget_left if budget_left is not None else [MAX_ATTACH_SCAN_ENTRIES]
    truncated = truncated_flag if truncated_flag is not None else [False]
    if not _is_safe_local_dir(chat_attach_dir):
        attach_state, _ = _lstat_path_state(chat_attach_dir)
        if attach_state != "missing":
            truncated[0] = True
        return []
    try:
        resolved_root = chat_attach_dir.resolve()
    except OSError:
        truncated[0] = True
        return []
    files: list[Path] = []
    ym_dirs: list[Path] = []

    if all_months:
        target_ym_index: int | None = None
        if target_send_time is not None:
            try:
                dt = datetime.fromtimestamp(target_send_time, timezone.utc).astimezone()
                target_ym_index = dt.year * 12 + dt.month
            except (OSError, OverflowError, ValueError):
                target_ym_index = None
        try:
            with os.scandir(chat_attach_dir) as it:
                for entry in it:
                    if budget[0] <= 0:
                        truncated[0] = True
                        return files
                    budget[0] -= 1
                    if exclude_months and entry.name in exclude_months:
                        continue
                    d = Path(entry.path)
                    d_state, _ = _lstat_path_state(d)
                    if d_state == "dir":
                        ym_dirs.append(d)
                    elif d_state in ("reparse", "error"):
                        truncated[0] = True
        except OSError:
            truncated[0] = True
        ym_dirs.sort(key=lambda p: _ym_sort_key(p.name, target_ym_index))
    else:
        ym_dirs = [chat_attach_dir / ym for ym in months]

    for ym_dir in ym_dirs:
        if budget[0] <= 0:
            truncated[0] = True
            return files
        ym_state, _ = _lstat_path_state(ym_dir)
        if ym_state == "missing":
            continue
        if ym_state != "dir":
            if ym_state in ("reparse", "error"):
                truncated[0] = True
            continue
        img_dir = ym_dir / "Img"
        img_state, _ = _lstat_path_state(img_dir)
        if img_state == "missing":
            continue
        if img_state != "dir":
            if img_state in ("reparse", "error"):
                truncated[0] = True
            continue
        try:
            with os.scandir(img_dir) as it:
                for entry in it:
                    if budget[0] <= 0:
                        truncated[0] = True
                        return files
                    budget[0] -= 1
                    if not entry.name.lower().endswith(".dat"):
                        continue
                    item = Path(entry.path)
                    item_state, st = _lstat_path_state(item)
                    if item_state == "missing":
                        continue
                    if item_state != "file" or st is None:
                        if item_state in ("reparse", "error"):
                            truncated[0] = True
                        continue
                    try:
                        resolved_item = item.resolve()
                    except OSError:
                        truncated[0] = True
                        continue
                    if resolved_root in resolved_item.parents:
                        if st.st_size < 16:
                            if short_files is not None:
                                short_files.append(item)
                        else:
                            files.append(item)
                    else:
                        truncated[0] = True
        except OSError:
            truncated[0] = True
            continue
    return files


def _locate_and_decrypt_message(
    msg: dict[str, object],
    chat_hash: str,
    account_dir: Path,
    aes: WindowsAesEcb,
    v2_key_box: list[tuple[bytes, int] | None],
    *,
    prefer: str = "best",
    explicit_wxid: str | None = None,
    kvcomm_dir: Path | None = None,
    transcode_wxgf: bool = True,
) -> dict[str, object]:
    raw_send_time = msg.get("send_time")
    has_valid_send_time = isinstance(raw_send_time, int) and not isinstance(raw_send_time, bool) and raw_send_time > 0
    send_time = int(raw_send_time) if has_valid_send_time else 0
    local_id = int(msg["local_id"])
    img_meta = msg.get("image_meta") if isinstance(msg.get("image_meta"), dict) else None

    chat_attach_dir = account_dir / "msg" / "attach" / chat_hash
    scan_budget = [MAX_ATTACH_SCAN_ENTRIES]
    scan_truncated = [False]
    msg_calendar_ym: str | None = None
    if has_valid_send_time:
        try:
            msg_calendar_ym = datetime.fromtimestamp(send_time, timezone.utc).astimezone().strftime("%Y-%m")
        except (OSError, OverflowError, ValueError):
            msg_calendar_ym = None
    initial_months = _month_candidates(send_time) if has_valid_send_time else []
    month_short_files: list[Path] = []
    other_short_files: list[Path] = []
    month_files = (
        _gather_dat_files(
            chat_attach_dir,
            initial_months,
            all_months=False,
            budget_left=scan_budget,
            truncated_flag=scan_truncated,
            short_files=month_short_files,
        )
        if initial_months
        else []
    )
    other_months_cache: list[Path] | None = None

    def _get_other_months() -> list[Path]:
        nonlocal other_months_cache
        if other_months_cache is None:
            other_months_cache = _gather_dat_files(
                chat_attach_dir,
                [],
                all_months=True,
                budget_left=scan_budget,
                truncated_flag=scan_truncated,
                exclude_months=set(initial_months),
                target_send_time=send_time if has_valid_send_time else None,
                short_files=other_short_files,
            )
        return other_months_cache

    target_md5 = img_meta.get("md5") if img_meta else None
    mid_len = img_meta.get("length") if img_meta and isinstance(img_meta.get("length"), int) else None
    hd_len = img_meta.get("hd_length") if img_meta and isinstance(img_meta.get("hd_length"), int) else None
    hevc_mid_len = img_meta.get("hevc_mid_size") if img_meta and isinstance(img_meta.get("hevc_mid_size"), int) else None
    thumb_len = img_meta.get("thumb_length") if img_meta and isinstance(img_meta.get("thumb_length"), int) else None

    def _expected_sizes(name: str, orig_format: str | None = None) -> set[int]:
        kind = _dat_variant_kind(name)
        if kind == "thumb":
            return {thumb_len} if thumb_len is not None else set()
        if kind == "hd":
            return {hd_len} if hd_len is not None else set()
        if kind == "big":
            return {v for v in (hd_len, mid_len, hevc_mid_len) if v is not None}
        if kind == "compressed":
            return set()
        if orig_format == "wxgf":
            return {v for v in (hevc_mid_len, mid_len) if v is not None}
        if orig_format is not None:
            return {mid_len} if mid_len is not None else set()
        return {v for v in (mid_len, hevc_mid_len) if v is not None}

    def _has_any_size_meta() -> bool:
        return any(v is not None for v in (mid_len, hd_len, hevc_mid_len, thumb_len))

    # Case-insensitive stem key on Windows so Abc.dat and abc_t.dat map to one stem.
    def _stem_key(path: Path) -> tuple[str, str]:
        return (os.path.normcase(str(path.parent.resolve())), _dat_stem(path.name).casefold())

    Evidence = tuple[str, str, int, tuple[int, int], str]
    evidence_by_path: dict[Path, Evidence | None] = {}
    evidence_by_resolved: dict[Path, Evidence | None] = {}
    decrypt_budget_used = 0
    budget_exhausted = False
    contradicted_stems: set[tuple[str, str]] = set()

    def _safe_diff(path: Path, *, track_error: bool = True) -> float:
        try:
            return abs(path.stat().st_mtime - send_time)
        except OSError:
            if track_error:
                scan_truncated[0] = True
            return float("inf")

    def _inspect_candidate(candidate: Path) -> tuple[Evidence | None, bool]:
        """Return ``(evidence, exhausted_now)`` without conflating budget hits with invalid files."""
        nonlocal decrypt_budget_used, budget_exhausted
        if candidate in evidence_by_path:
            return evidence_by_path[candidate], False
        c_state, _ = _lstat_path_state(candidate)
        if c_state in ("reparse", "error"):
            scan_truncated[0] = True
            evidence_by_path[candidate] = None
            return None, False
        try:
            resolved = candidate.resolve()
        except OSError:
            scan_truncated[0] = True
            evidence_by_path[candidate] = None
            return None, False
        if resolved in evidence_by_resolved:
            ev = evidence_by_resolved[resolved]
            evidence_by_path[candidate] = ev
            return ev, False
        if decrypt_budget_used >= MAX_CANDIDATE_DECRYPTS_PER_MESSAGE:
            budget_exhausted = True
            return None, True
        decrypt_budget_used += 1
        try:
            dec = decrypt_dat_file(
                candidate,
                aes,
                v2_key_box,
                account_dir=account_dir,
                explicit_wxid=explicit_wxid,
                kvcomm_dir=kvcomm_dir,
                transcode_wxgf=False,
            )
            ev = (
                str(dec["orig_md5"]),
                str(dec["orig_format"]),
                int(dec["orig_size"]),
                tuple(dec["file_id"]),  # type: ignore[arg-type]
                str(resolved),
            )
        except (OSError, _DatReparseError):
            scan_truncated[0] = True
            ev = None
        except Exception:
            ev = None
        evidence_by_path[candidate] = ev
        evidence_by_resolved[resolved] = ev
        if ev is not None and target_md5 and ev[0] != target_md5:
            if _dat_variant_kind(candidate.name) == "mid":
                possible_distinct_hevc = (
                    ev[1] == "wxgf"
                    and mid_len is not None
                    and hevc_mid_len is not None
                    and hevc_mid_len != mid_len
                    and ev[2] == hevc_mid_len
                )
                if not possible_distinct_hevc:
                    contradicted_stems.add(_stem_key(candidate))
        return ev, False

    def _stem_mid_contradicted(path: Path) -> tuple[bool, Path | None]:
        """Fail-closed check of whether ``path``'s stem has a contradicting mid sibling."""
        stem_id = _stem_key(path)
        if stem_id in contradicted_stems:
            return True, None
        raw_stem = _dat_stem(path.name)
        mid_name = f"{raw_stem}.dat"
        if mid_name.casefold() == path.name.casefold():
            return False, None
        mid_sibling = path.parent / mid_name
        mid_state, mid_st = _lstat_path_state(mid_sibling)
        if mid_state == "missing":
            return False, None
        if mid_state in ("reparse", "error"):
            scan_truncated[0] = True
            return True, None
        if mid_state != "file" or mid_st is None:
            return False, None
        try:
            if chat_attach_dir.resolve() not in mid_sibling.resolve().parents:
                scan_truncated[0] = True
                return True, None
        except OSError:
            scan_truncated[0] = True
            return True, None
        if mid_st.st_size < 16:
            return bool(target_md5), None
        if target_md5 or mid_len is not None or hevc_mid_len is not None:
            ev, hit_budget = _inspect_candidate(mid_sibling)
            if hit_budget or scan_truncated[0]:
                return True, None
            if ev is None:
                if target_md5:
                    return True, None
                return False, None
            if target_md5 and ev[0] == target_md5:
                return False, mid_sibling
            if stem_id in contradicted_stems:
                return True, None
            exp = _expected_sizes(mid_sibling.name, ev[1])
            if exp and ev[2] not in exp:
                contradicted_stems.add(stem_id)
                return True, None
        return False, None

    def _find_exact_md5_by_size(pool: list[Path]) -> Path | None:
        if not pool or not target_md5 or not _has_any_size_meta():
            return None
        shortlist: list[tuple[int, float, str, Path]] = []
        for p in pool:
            is_thumb = 1 if _dat_variant_kind(p.name) == "thumb" else 0
            exp = _expected_sizes(p.name)
            if exp and (peek_dat_payload_sizes(p, error_flag=scan_truncated) & exp):
                shortlist.append((is_thumb, _safe_diff(p), p.name.casefold(), p))
        shortlist.sort(key=lambda item: (item[0], item[1], item[2]))
        for _, _, _, candidate in shortlist:
            ev, hit_budget = _inspect_candidate(candidate)
            if hit_budget:
                return None
            if ev is not None and ev[0] == target_md5:
                return candidate
        return None

    def _find_exact_md5_near(pool: list[Path]) -> Path | None:
        if not pool or not target_md5:
            return None
        non_thumbs = sorted(
            (p for p in pool if _dat_variant_kind(p.name) != "thumb"),
            key=lambda p: (_safe_diff(p), p.name.casefold()),
        )[:20]
        thumbs = sorted(
            (p for p in pool if _dat_variant_kind(p.name) == "thumb"),
            key=lambda p: (_safe_diff(p), p.name.casefold()),
        )[:20]
        for candidate in non_thumbs + thumbs:
            ev, hit_budget = _inspect_candidate(candidate)
            if hit_budget:
                return None
            if ev is not None and ev[0] == target_md5:
                return candidate
        return None

    def _find_exact_size_fallback(month_pool: list[Path], other_pool: list[Path]) -> tuple[Path | None, str]:
        if not _has_any_size_meta() or meta_unresolved or budget_exhausted or scan_truncated[0]:
            return None, ""
        # Evaluate eligible size candidates across both month and cross-month pools
        # together (including temporally eligible cross-month thumbnails for ambiguity
        # detection/veto) so equal-timestamp ties across months are never hidden, while
        # requiring bounded temporal proximity (<= 7d) and checking the candidate's
        # actual YYYY-MM folder against the message's local calendar month to prohibit
        # standalone cross-month thumbnail selection even near month boundaries.
        shortlist: list[tuple[float, str, bool, Path]] = []
        for pool in (month_pool, other_pool):
            for p in pool:
                diff = _safe_diff(p)
                if diff > EXACT_SIZE_MAX_SKEW_SECONDS:
                    continue
                exp = _expected_sizes(p.name)
                if exp and (peek_dat_payload_sizes(p, error_flag=scan_truncated) & exp):
                    is_same_month = bool(msg_calendar_ym is not None and p.parent.parent.name == msg_calendar_ym)
                    shortlist.append((diff, p.name.casefold(), is_same_month, p))
        if scan_truncated[0]:
            return None, ""
        shortlist.sort(key=lambda item: (item[0], item[1]))

        eligible: list[tuple[float, tuple[str, str], bool, Path]] = []
        failed_shortlist: list[tuple[float, tuple[str, str]]] = []
        best_diff: float | None = None
        for diff, _, is_month, candidate in shortlist:
            if best_diff is not None and diff > best_diff:
                break
            kind = _dat_variant_kind(candidate.name)
            ev, hit_budget = _inspect_candidate(candidate)
            if hit_budget or scan_truncated[0]:
                return None, ""
            if ev is None:
                failed_shortlist.append((diff, _stem_key(candidate)))
                continue
            orig_md5, orig_fmt, orig_size, _, _ = ev
            verified_exp = _expected_sizes(candidate.name, orig_fmt)
            if orig_size not in verified_exp:
                continue

            contradicted, exact_mid = _stem_mid_contradicted(candidate)
            if budget_exhausted or scan_truncated[0]:
                return None, ""
            if exact_mid is not None:
                return exact_mid, "exact_md5"
            if contradicted:
                if _stem_key(candidate) not in contradicted_stems:
                    failed_shortlist.append((diff, _stem_key(candidate)))
                continue

            if target_md5:
                if orig_md5 == target_md5:
                    return candidate, "exact_md5"
                distinct_hd = (
                    kind == "hd"
                    and mid_len is not None
                    and hd_len is not None
                    and hd_len != mid_len
                    and orig_size == hd_len
                )
                distinct_hevc = (
                    kind == "mid"
                    and orig_fmt == "wxgf"
                    and mid_len is not None
                    and hevc_mid_len is not None
                    and hevc_mid_len != mid_len
                    and orig_size == hevc_mid_len
                )
                distinct_thumb = (
                    kind == "thumb"
                    and mid_len is not None
                    and thumb_len is not None
                    and thumb_len != mid_len
                    and orig_size == thumb_len
                )
                if not (distinct_hd or distinct_hevc or distinct_thumb):
                    continue

            eligible.append((diff, _stem_key(candidate), is_month, candidate))
            if best_diff is None:
                best_diff = diff

        if not eligible:
            return None, ""
        distinct_stems = {item[1] for item in eligible}
        if len(distinct_stems) > 1:
            raise RuntimeError(
                f"消息 #{local_id} 存在多个同尺寸且时间戳并列的本地图片候选，无法安全消歧；请使用 --dat 直接指定文件。"
            )
        winner_diff = eligible[0][0]
        winner_stem = eligible[0][1]
        short_conflict = False
        for sp in month_short_files + other_short_files:
            if _stem_key(sp) == winner_stem:
                continue
            sdiff = _safe_diff(sp)
            if scan_truncated[0] or sdiff <= winner_diff:
                short_conflict = True
                break
        if short_conflict or any(fdiff <= winner_diff and fstem != winner_stem for fdiff, fstem in failed_shortlist):
            raise RuntimeError(
                f"消息 #{local_id} 存在时间更近或并列但已截断或解密校验失败的本地图片候选，拒绝降级匹配更远候选；请使用 --dat 直接指定文件。"
            )
        winner_is_month = eligible[0][2]
        winner = eligible[0][3]
        if not winner_is_month and _dat_variant_kind(winner.name) == "thumb":
            return None, ""
        return winner, "exact_size"

    meta_unresolved = bool(msg.get("meta_unresolved"))
    matched_file: Path | None = None
    match_method = ""

    # Tier 1: exact_md5 via variant-specific size shortlist (message month -> other months)
    if target_md5 and _has_any_size_meta():
        matched_file = _find_exact_md5_by_size(month_files)
        if matched_file is None and not budget_exhausted:
            matched_file = _find_exact_md5_by_size(_get_other_months())
        if matched_file is not None:
            match_method = "exact_md5"

    # Tier 2: exact_md5 via closest-mtime scan (message month -> other months)
    if matched_file is None and target_md5 and not budget_exhausted:
        matched_file = _find_exact_md5_near(month_files)
        if matched_file is None and not budget_exhausted:
            matched_file = _find_exact_md5_near(_get_other_months())
        if matched_file is not None:
            match_method = "exact_md5"

    # Tier 3: verified decrypted exact_size fallback across full eligible scope
    if (
        matched_file is None
        and has_valid_send_time
        and _has_any_size_meta()
        and not meta_unresolved
        and not budget_exhausted
        and not scan_truncated[0]
    ):
        other_pool = _get_other_months()
        if not scan_truncated[0]:
            matched_file, match_method = _find_exact_size_fallback(month_files, other_pool)

    # Tier 4: timestamp proximity fallback ONLY when message genuinely has no metadata
    if matched_file is None:
        if budget_exhausted or scan_truncated[0]:
            raise RuntimeError(
                f"消息 #{local_id} 的本地图片候选扫描不完整或解密次数达到预算上限，无法安全定位目标图片；"
                "请缩小范围或使用 --dat 直接指定文件。"
            )
        if meta_unresolved:
            raise RuntimeError(
                f"消息 #{local_id} 的图片元数据未完整解析，拒绝仅凭尺寸或时间戳猜测匹配；请使用 --dat 直接指定文件。"
            )
        if not has_valid_send_time:
            raise RuntimeError(
                f"消息 #{local_id} 缺少有效时间戳且未找到 MD5 精确匹配，拒绝弱匹配；请使用 --dat 直接指定文件。"
            )
        if not month_files:
            raise RuntimeError(
                f"本地未找到该会话当月图片目录或缓存文件（msg/attach/{chat_hash}），可能尚未在电脑微信中下载该图。"
            )
        has_identifying_meta = bool(target_md5 or _has_any_size_meta() or meta_unresolved)
        if not has_identifying_meta:
            proximity_candidates = sorted(
                ((_safe_diff(p), p.name.casefold(), p) for p in month_files),
                key=lambda item: (item[0], item[1]),
            )
            if scan_truncated[0]:
                raise RuntimeError(
                    f"消息 #{local_id} 的本地图片候选扫描不完整或存在访问失败，拒绝仅凭时间戳猜测匹配；"
                    "请缩小范围或使用 --dat 直接指定文件。"
                )
            best_prox_diff: float | None = None
            prox_hits: list[tuple[float, tuple[str, str], Path]] = []
            prox_failed: list[tuple[float, tuple[str, str]]] = []
            for diff, _, candidate in proximity_candidates:
                if diff > TIMESTAMP_FALLBACK_WINDOW_SECONDS:
                    break
                if best_prox_diff is not None and diff > best_prox_diff:
                    break
                ev, hit_budget = _inspect_candidate(candidate)
                if hit_budget or scan_truncated[0]:
                    break
                if ev is None:
                    prox_failed.append((diff, _stem_key(candidate)))
                    continue
                prox_hits.append((diff, _stem_key(candidate), candidate))
                if best_prox_diff is None:
                    best_prox_diff = diff
            if budget_exhausted or scan_truncated[0]:
                raise RuntimeError(
                    f"消息 #{local_id} 的本地图片候选扫描不完整或解密次数达到预算上限，拒绝盲目猜测。"
                )
            if prox_hits:
                if len({item[1] for item in prox_hits}) > 1:
                    raise RuntimeError(
                        f"消息 #{local_id} 存在多个相同时间戳的本地图片候选且缺少元数据，无法安全消歧。"
                    )
                prox_diff = prox_hits[0][0]
                prox_stem = prox_hits[0][1]
                short_conflict = False
                for sp in month_short_files:
                    if _stem_key(sp) == prox_stem:
                        continue
                    sdiff = _safe_diff(sp)
                    if scan_truncated[0] or sdiff <= prox_diff:
                        short_conflict = True
                        break
                if short_conflict or any(fdiff <= prox_diff and fstem != prox_stem for fdiff, fstem in prox_failed):
                    raise RuntimeError(
                        f"消息 #{local_id} 存在时间更近或并列但已截断或解密校验失败的本地图片候选，拒绝降级匹配更远候选；请使用 --dat 直接指定文件。"
                    )
                prox_winner = prox_hits[0][2]
                prox_same_month = bool(msg_calendar_ym is not None and prox_winner.parent.parent.name == msg_calendar_ym)
                if not (not prox_same_month and _dat_variant_kind(prox_winner.name) == "thumb"):
                    matched_file = prox_winner
                    match_method = f"timestamp_proximity_{int(prox_hits[0][0])}s"
        if matched_file is None:
            closest_val = min(_safe_diff(p, track_error=False) for p in month_files)
            if math.isfinite(closest_val):
                raise RuntimeError(
                    f"未找到与消息 #{local_id} 精确匹配的本地 .dat 图片（当月最近文件时间差 {int(closest_val)} 秒）。"
                )
            raise RuntimeError(f"未找到与消息 #{local_id} 精确匹配的本地 .dat 图片（文件状态已变化）。")

    # O(1) direct sibling lookup seeded by matched_file (never drops verified matched_file)
    resolved_root = chat_attach_dir.resolve()
    stem = _dat_stem(matched_file.name)
    raw_siblings: list[Path] = []
    seen_sib_names: set[str] = set()
    sibling_probes = [matched_file] + [
        matched_file.parent / f"{stem}{suffix}.dat"
        for suffix in ("", "_h", "_b", "_t", "_c")
    ]
    for sib in sibling_probes:
        name_key = sib.name.casefold()
        if name_key in seen_sib_names:
            continue
        if _is_usable_dat_file(sib, resolved_root, error_flag=scan_truncated):
            seen_sib_names.add(name_key)
            raw_siblings.append(sib)

    matched_ev, _ = _inspect_candidate(matched_file)
    if matched_ev is None:
        raise RuntimeError(f"已选中的图片文件 {matched_file.name} 无法重新校验，已拒绝输出")
    matched_md5, _, matched_size, _, _ = matched_ev
    matched_resolved = Path(matched_ev[4])

    def _has_distinct_variant_evidence(sib_name: str, sib_kind: str, sib_fmt: str, sib_size: int) -> bool:
        if sib_kind in ("hd", "big"):
            return (
                hd_len is not None
                and sib_size == hd_len
                and hd_len != matched_size
                and (mid_len is None or hd_len != mid_len)
            )
        if sib_kind == "mid":
            if target_md5:
                return (
                    sib_fmt == "wxgf"
                    and mid_len is not None
                    and hevc_mid_len is not None
                    and sib_size == hevc_mid_len
                    and hevc_mid_len != matched_size
                    and hevc_mid_len != mid_len
                )
            exp = _expected_sizes(sib_name, sib_fmt)
            return bool(exp and sib_size in exp and sib_size != matched_size)
        if sib_kind == "thumb":
            return (
                thumb_len is not None
                and sib_size == thumb_len
                and thumb_len != matched_size
                and (mid_len is None or thumb_len != mid_len)
            )
        return False

    eligible_siblings: list[Path] = []
    for sib in raw_siblings:
        ev, hit_budget = _inspect_candidate(sib)
        if hit_budget or ev is None:
            continue
        sib_md5, sib_fmt, sib_size, _, sib_res_str = ev
        if Path(sib_res_str) == matched_resolved:
            eligible_siblings.append(sib)
            continue
        sib_is_exact_md5 = bool(target_md5 and sib_md5 == target_md5)
        if sib_is_exact_md5:
            eligible_siblings.append(sib)
            continue
        sib_kind = _dat_variant_kind(sib.name)
        sib_exp = _expected_sizes(sib.name, sib_fmt)
        sib_same_month = bool(msg_calendar_ym is not None and sib.parent.parent.name == msg_calendar_ym)
        if match_method == "exact_md5":
            # Different-digest sibling over an exact_md5 match requires complete metadata,
            # an uncontradicted stem mid image, and explicit distinct variant evidence.
            if meta_unresolved or not _has_distinct_variant_evidence(sib.name, sib_kind, sib_fmt, sib_size):
                continue
            contradicted, _ = _stem_mid_contradicted(sib)
            if contradicted or budget_exhausted or scan_truncated[0]:
                continue
            eligible_siblings.append(sib)
            continue
        if match_method == "exact_size":
            # Size-only promotion requires same calendar month for thumbnails,
            # independent matching variant metadata, and bounded temporal proximity (<= 7d).
            if sib_kind == "thumb" and not sib_same_month:
                continue
            if _stem_key(sib) in contradicted_stems:
                continue
            if _safe_diff(sib) > EXACT_SIZE_MAX_SKEW_SECONDS:
                continue
            if not sib_exp or sib_size not in sib_exp:
                continue
            if sib_md5 != matched_md5 and not _has_distinct_variant_evidence(sib.name, sib_kind, sib_fmt, sib_size):
                continue
            eligible_siblings.append(sib)
            continue
        # Tier 4 (timestamp_proximity_*): no metadata exists; require same calendar month
        # for thumbnails and same bounded temporal window
        if sib_kind == "thumb" and not sib_same_month:
            continue
        if _safe_diff(sib) > TIMESTAMP_FALLBACK_WINDOW_SECONDS:
            continue
        eligible_siblings.append(sib)

    # Final completeness check after sibling probing & inspection:
    # if any sibling hit an access/reparse error or budget limit, keep ONLY verified exact-MD5
    # matches (no different-digest promotion), and fail closed on weak size/timestamp matches.
    if scan_truncated[0] or budget_exhausted:
        if match_method == "exact_md5":
            eligible_siblings = [
                sib
                for sib in eligible_siblings
                if (sib_ev := evidence_by_path.get(sib)) is not None and target_md5 and sib_ev[0] == target_md5
            ]
        else:
            raise RuntimeError(
                f"消息 #{local_id} 在复验同干图片变体时遇到访问失败或预算上限，拒绝弱匹配输出；请使用 --dat 直接指定文件。"
            )

    if not eligible_siblings:
        raise RuntimeError(f"消息 #{local_id} 的已匹配图片候选均未通过复验，已拒绝输出")

    eligible_siblings.sort(key=lambda p: (_dat_variant_rank(p.name, prefer)[0], p.name.casefold()))
    chosen = eligible_siblings[0]
    expected_ev = evidence_by_path.get(chosen)
    if expected_ev is None:
        raise RuntimeError(f"图片文件 {chosen.name} 缺少前置校验证据，已拒绝输出")

    # Verify target path has not shifted before reopening
    if wc._is_reparse_path(chosen):
        raise RuntimeError(f"图片文件 {chosen.name} 已被替换为重解析点，已拒绝输出")
    try:
        current_resolved_str = str(chosen.resolve())
    except OSError as exc:
        raise RuntimeError(f"图片文件 {chosen.name} 不可访问，已拒绝输出") from exc
    if current_resolved_str != expected_ev[4]:
        raise RuntimeError(f"图片文件 {chosen.name} 的实际路径在校验期间发生变化，已拒绝输出")

    # When promoting a sibling, independently revalidate the original matched_file too
    if current_resolved_str != matched_ev[4]:
        if wc._is_reparse_path(matched_file):
            raise RuntimeError(f"原匹配文件 {matched_file.name} 已被替换为重解析点，拒绝提升变体")
        try:
            matched_cur_resolved = str(matched_file.resolve())
            recheck = decrypt_dat_file(
                matched_file,
                aes,
                v2_key_box,
                account_dir=account_dir,
                explicit_wxid=explicit_wxid,
                kvcomm_dir=kvcomm_dir,
                transcode_wxgf=False,
            )
        except Exception as exc:
            raise RuntimeError(f"原匹配文件 {matched_file.name} 在变体提升前复验失败，已拒绝输出") from exc
        recheck_tuple = (
            str(recheck["orig_md5"]),
            str(recheck["orig_format"]),
            int(recheck["orig_size"]),
            tuple(recheck["file_id"]),  # type: ignore[arg-type]
            matched_cur_resolved,
        )
        if recheck_tuple != matched_ev:
            raise RuntimeError(f"原匹配文件 {matched_file.name} 在变体提升期间发生变化，已拒绝输出")

    _, variant = _dat_variant_rank(chosen.name, prefer)
    dec = decrypt_dat_file(
        chosen,
        aes,
        v2_key_box,
        account_dir=account_dir,
        explicit_wxid=explicit_wxid,
        kvcomm_dir=kvcomm_dir,
        transcode_wxgf=transcode_wxgf,
    )

    # Strict TOCTOU revalidation on file identity, digest, format, and size
    final_tuple = (
        str(dec["orig_md5"]),
        str(dec["orig_format"]),
        int(dec["orig_size"]),
        tuple(dec["file_id"]),  # type: ignore[arg-type]
        current_resolved_str,
    )
    if final_tuple != expected_ev:
        raise RuntimeError(f"图片文件 {chosen.name} 在校验与输出之间发生变化，已拒绝输出")

    is_direct_md5 = bool(target_md5 and dec["orig_md5"] == target_md5)
    if current_resolved_str == matched_ev[4] and match_method == "exact_md5" and target_md5 and not is_direct_md5:
        raise RuntimeError(f"图片文件 {chosen.name} 复验 MD5 不一致，已拒绝输出")
    if not is_direct_md5 and match_method in ("exact_md5", "exact_size"):
        final_exp = _expected_sizes(chosen.name, str(dec["orig_format"]))
        if not final_exp or int(dec["orig_size"]) not in final_exp:
            raise RuntimeError(f"图片文件 {chosen.name} 复验尺寸与消息元数据不一致，已拒绝输出")

    reported_method = match_method
    if current_resolved_str != matched_ev[4]:
        if is_direct_md5:
            reported_method = "exact_md5"
        elif match_method == "exact_md5":
            reported_method = "exact_md5_sibling"
        elif match_method == "exact_size":
            reported_method = "exact_size_sibling"

    result: dict[str, object] = {
        "message_id": msg["message_id"],
        "local_id": local_id,
        "conversation_id": msg["conversation_id"],
        "conversation_name": msg["conversation_name"],
        "sender_id": msg["sender_id"],
        "sender_name": msg["sender_name"],
        "send_time": raw_send_time if has_valid_send_time else None,
        "send_time_iso_utc": msg["send_time_iso_utc"],
        "match_method": reported_method,
        "variant": variant,
        "available_variants": [_dat_variant_rank(p.name, prefer)[1] for p in eligible_siblings],
        "source_dat": str(chosen),
        "orig_format": dec["orig_format"],
        "output_format": dec["output_format"],
        "orig_size": dec["orig_size"],
        "orig_md5": dec["orig_md5"],
        "encryption": dec["encryption"],
        "bytes": dec["bytes"],
    }
    if current_resolved_str != matched_ev[4]:
        result["matched_source_dat"] = str(matched_file)
    return result


def _safe_dat_filename(src: Path, output_format: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", src.stem)[:64].strip("._") or "image"
    candidate = f"{stem}.{output_format}"
    is_reserved = getattr(os.path, "isreserved", None)
    if callable(is_reserved) and is_reserved(candidate):
        candidate = f"img_{candidate}"
    return candidate


def _publish_staging(staging: Path, out_dir: Path, prior_error: BaseException | None = None) -> None:
    if prior_error is None:
        staging.rename(out_dir)
        return
    try:
        shutil.rmtree(staging)
    except OSError as cleanup_error:
        raise RuntimeError(
            f"图片解密失败（{type(prior_error).__name__}: {prior_error}）；"
            f"明文暂存目录清理失败，需要处理：{staging}"
        ) from cleanup_error


def dispatch(args) -> int:
    dat_arg = getattr(args, "dat", None)
    decrypted_dir_arg = getattr(args, "decrypted_dir", None)
    list_only = bool(getattr(args, "list_only", False))
    out_dir_arg = getattr(args, "out_dir", None)
    account_dir_arg = getattr(args, "account_dir", None)
    kvcomm_dir_arg = getattr(args, "kvcomm_dir", None)
    explicit_wxid = getattr(args, "wxid", None)
    prefer = getattr(args, "prefer", "best")
    raw_wxgf = bool(getattr(args, "raw_wxgf", False))
    kvcomm_dir = Path(kvcomm_dir_arg) if kvcomm_dir_arg else None
    if kvcomm_dir is not None:
        if not _is_safe_local_dir(kvcomm_dir, require_abs=False):
            raise ValueError("--kvcomm-dir 必须指向安全的本地目录（不支持网络路径或重解析点）")
        kvcomm_dir = kvcomm_dir.resolve()

    if bool(dat_arg) == bool(decrypted_dir_arg):
        raise ValueError("必须在 --decrypted-dir（快照模式）与 --dat（单文件模式）中二选一")

    # Mode A: Direct single .dat file decryption
    if dat_arg:
        if list_only:
            raise ValueError("--dat 单文件模式不支持 --list")
        disallowed = [
            flag
            for flag, attr in (
                ("--conversation-id", "conversation_id"),
                ("--local-id", "local_id"),
                ("--message-id", "message_id"),
                ("--since", "since"),
                ("--until", "until"),
                ("--limit", "limit"),
            )
            if getattr(args, attr, None) is not None
        ]
        if disallowed:
            raise ValueError(f"--dat 单文件模式不支持快照筛选参数：{', '.join(disallowed)}")
        if not out_dir_arg:
            raise ValueError("解密模式必须指定全新的 --out-dir 输出目录")
        raw_dat = Path(dat_arg)
        if wc._is_unsupported_output_namespace(raw_dat) or not wc._is_local_drive_path(raw_dat) or wc._has_reparse_component(raw_dat):
            raise ValueError("--dat 必须指向安全的本地图片文件（不支持网络路径或重解析点）")
        src = raw_dat.resolve()
        if not src.is_file():
            raise FileNotFoundError(src)
        inferred_account = _infer_account_dir_from_dat(src)
        explicit_account: Path | None = None
        if account_dir_arg:
            raw_acc = Path(account_dir_arg)
            if not _is_safe_local_dir(raw_acc, require_abs=False):
                raise ValueError("--account-dir 必须指向安全的本地目录（不支持网络路径或重解析点）")
            explicit_account = _account_root_lexical(raw_acc)
        account_dir = explicit_account or inferred_account

        out_dir = Path(out_dir_arg)
        protected: list[Path] = [src.parent]
        for root in (inferred_account, explicit_account):
            if root is not None:
                protected.append(root)
        _assert_safe_image_out_dir(protected, out_dir)
        out_dir_abs = Path(os.path.normpath(str(out_dir.absolute())))

        out_dir_abs.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".{out_dir_abs.name}.staging-", dir=out_dir_abs.parent))
        v2_key_box: list[tuple[bytes, int] | None] = [None]
        try:
            with WindowsAesEcb() as aes:
                cng_ecb_self_test(aes)
                dec = decrypt_dat_file(
                    src,
                    aes,
                    v2_key_box,
                    account_dir=account_dir,
                    explicit_wxid=explicit_wxid,
                    kvcomm_dir=kvcomm_dir,
                    transcode_wxgf=not raw_wxgf,
                )
            filename = _safe_dat_filename(src, str(dec["output_format"]))
            payload = dec.pop("bytes")
            assert isinstance(payload, bytes)
            with (staging / filename).open("xb") as stream:
                stream.write(payload)
            _publish_staging(staging, out_dir_abs)
        except BaseException as error:
            _publish_staging(staging, out_dir_abs, error)
            raise
        finally:
            v2_key_box[0] = None

        final_path = out_dir_abs / filename
        item = {
            "success": True,
            "source_dat": str(src),
            "output_path": str(final_path),
            "output_bytes": final_path.stat().st_size,
            "orig_format": dec["orig_format"],
            "output_format": dec["output_format"],
            "orig_size": dec["orig_size"],
            "orig_md5": dec["orig_md5"],
            "encryption": dec["encryption"],
        }
        backend.emit(
            success=True,
            app="wechat",
            complete=True,
            decrypted=1,
            failed=0,
            third_party_dependencies=0,
            keys_persisted=False,
            output_dir=str(out_dir_abs),
            images=[item],
        )
        return 0

    # Mode B: Snapshot-based listing or on-demand decryption
    raw_conv = getattr(args, "conversation_id", None)
    conversation = raw_conv.strip() if isinstance(raw_conv, str) else ""
    if not conversation:
        raise ValueError("快照模式必须指定有效的 --conversation-id")

    raw_message_id = getattr(args, "message_id", None)
    if raw_message_id is not None:
        if not isinstance(raw_message_id, str) or not _MESSAGE_ID_RE.fullmatch(raw_message_id.strip()):
            raise ValueError("--message-id 格式无效，应为 '<分片库>:Msg_<32位哈希>:<local_id>'")
        message_id: str | None = raw_message_id.strip()
    else:
        message_id = None

    directory = Path(decrypted_dir_arg).resolve()
    local_id = getattr(args, "local_id", None)
    since = getattr(args, "since", None)
    until = getattr(args, "until", None)
    req_limit = getattr(args, "limit", None)
    if req_limit is None:
        limit = 20 if list_only else 1
    else:
        limit = req_limit

    exact_export = bool(not list_only and (local_id is not None or message_id is not None))
    fetch_limit = max(limit, 2) if exact_export else limit
    if since is not None and until is not None and since > until:
        raise ValueError("--since 不能大于 --until")

    snap_db_dir = directory / "db"
    initial_snap_db_resolved: Path | None = None
    if not list_only:
        initial_snap_db_resolved = _resolve_verified_local_root(
            snap_db_dir,
            "无法验证快照 db 目录的本地路径，已拒绝输出明文",
        )

    # Establish exact-message/local-id uniqueness independently of type/time filters
    # before applying --since/--until to the unique record.
    initial_manifest = queries.load_snapshot_manifest(directory)
    status, chat_hash, resolved_cid, resolved_name, records = _collect_conversation_images(
        directory,
        conversation,
        local_id=local_id,
        message_id=message_id,
        since=None if exact_export else since,
        until=None if exact_export else until,
        limit=fetch_limit,
        manifest=initial_manifest,
        require_unique_id=exact_export,
    )

    inferred_account = _infer_account_dir_from_snapshot(directory, manifest=initial_manifest)
    explicit_account = None
    if account_dir_arg:
        raw_acc = Path(account_dir_arg)
        if not _is_safe_local_dir(raw_acc, require_abs=False):
            raise ValueError("--account-dir 必须指向安全的本地目录（不支持网络路径或重解析点）")
        explicit_account = _account_root_lexical(raw_acc)
    account_dir = explicit_account or inferred_account

    if list_only:
        attach_present = bool(
            account_dir is not None
            and _is_safe_local_dir(account_dir / "msg")
            and _is_safe_local_dir(account_dir / "msg" / "attach")
            and _is_safe_local_dir(account_dir / "msg" / "attach" / chat_hash)
        )
        backend.emit(
            success=True,
            app="wechat",
            **status,
            conversation_id=resolved_cid,
            conversation_name=resolved_name,
            local_attach_dir_present=attach_present,
            count=len(records),
            images=records,
        )
        return 0

    if message_id is not None and len(records) > 1:
        raise ValueError(
            f"快照中存在多条相同的 message_id={message_id} 记录，无法安全消歧，拒绝导出；请检查快照或改用 --dat 直接指定文件"
        )
    if local_id is not None and message_id is None and len(records) > 1:
        ids = ", ".join(str(r["message_id"]) for r in records[:5])
        raise ValueError(
            f"local_id={local_id} 在快照中存在多条匹配记录，请改用 --message-id 精确指定（同分片重复时请改用 --dat）：{ids}"
        )
    if exact_export and records and (since is not None or until is not None):
        rec_ct = records[0].get("send_time")
        if (
            not isinstance(rec_ct, int)
            or isinstance(rec_ct, bool)
            or (since is not None and rec_ct < since)
            or (until is not None and rec_ct > until)
        ):
            records = []

    if not out_dir_arg:
        raise ValueError("解密模式必须指定全新的 --out-dir 输出目录（仅列出图片请使用 --list）")
    if (
        account_dir is None
        or not _is_safe_local_dir(account_dir)
        or not _is_safe_local_dir(account_dir / "msg")
        or not _is_safe_local_dir(account_dir / "msg" / "attach")
    ):
        raise ValueError(
            "无法定位安全的本地个人微信账号 msg/attach 目录；请显式传入 --account-dir '<账号目录>'"
        )
    if not records:
        raise RuntimeError(f"会话 {resolved_name} 中未找到匹配的图片消息")

    protected_manifest_accounts = _manifest_account_roots_for_protection(directory)
    current_snap_db_resolved = _resolve_verified_local_root(
        snap_db_dir,
        "快照 db 目录已消失、不可访问或重定向目标不受支持，已拒绝输出明文",
    )
    if (
        initial_snap_db_resolved is None
        or os.path.normcase(str(current_snap_db_resolved))
        != os.path.normcase(str(initial_snap_db_resolved))
    ):
        raise ValueError("快照 db 目录的实际目标在读取期间发生变化，已拒绝输出明文")
    out_dir = Path(out_dir_arg)
    protected_roots: list[Path] = [directory, snap_db_dir, current_snap_db_resolved]
    for root in (*protected_manifest_accounts, inferred_account, explicit_account):
        if root is not None:
            protected_roots.append(root)
    _assert_safe_image_out_dir(protected_roots, out_dir)
    out_dir_abs = Path(os.path.normpath(str(out_dir.absolute())))

    out_dir_abs.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{out_dir_abs.name}.staging-", dir=out_dir_abs.parent))
    v2_key_box = [None]
    results: list[dict[str, object]] = []
    decrypted_count = 0
    failed_count = 0
    used_names: set[str] = set()

    try:
        with WindowsAesEcb() as aes:
            cng_ecb_self_test(aes)
            for msg in records:
                written_file: Path | None = None
                try:
                    res = _locate_and_decrypt_message(
                        msg,
                        chat_hash,
                        account_dir,
                        aes,
                        v2_key_box,
                        prefer=prefer,
                        explicit_wxid=explicit_wxid,
                        kvcomm_dir=kvcomm_dir,
                        transcode_wxgf=not raw_wxgf,
                    )
                    base_name = f"{chat_hash[:12]}_{res['local_id']}_{res['variant']}"
                    ext = str(res["output_format"])
                    filename = f"{base_name}.{ext}"
                    if filename in used_names:
                        shard_tag = re.sub(r"[^A-Za-z0-9_-]", "_", Path(str(msg["source_db"])).stem)
                        filename = f"{base_name}_{shard_tag}.{ext}"
                    counter = 2
                    while filename in used_names:
                        filename = f"{base_name}_{counter}.{ext}"
                        counter += 1

                    payload = res.pop("bytes")
                    assert isinstance(payload, bytes)
                    target_file = staging / filename
                    tmp_file = staging / f".{filename}.part"
                    written_file = tmp_file
                    with tmp_file.open("xb") as stream:
                        stream.write(payload)
                    os.replace(tmp_file, target_file)
                    written_file = None
                    used_names.add(filename)
                    res["output_path"] = str(out_dir_abs / filename)
                    res["output_bytes"] = len(payload)
                    res["success"] = True
                    results.append(res)
                    decrypted_count += 1
                except Exception as exc:
                    if written_file is not None:
                        try:
                            written_file.unlink()
                        except FileNotFoundError:
                            pass
                        except OSError as cleanup_exc:
                            raise RuntimeError(
                                f"写入失败后的临时文件清理失败，已中止发布输出目录：{cleanup_exc}"
                            ) from exc
                    failed_count += 1
                    results.append(
                        {
                            "success": False,
                            "message_id": msg["message_id"],
                            "local_id": msg["local_id"],
                            "send_time_iso_utc": msg["send_time_iso_utc"],
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )

        if decrypted_count == 0:
            first_err = results[0].get("error", "图片解密失败") if results else "图片解密失败"
            raise RuntimeError(str(first_err))

        _publish_staging(staging, out_dir_abs)
    except BaseException as error:
        _publish_staging(staging, out_dir_abs, error)
        raise
    finally:
        v2_key_box[0] = None

    all_ok = failed_count == 0
    backend.emit(
        success=all_ok,
        app="wechat",
        **{**status, "complete": bool(status.get("complete")) and all_ok},
        decrypted=decrypted_count,
        failed=failed_count,
        third_party_dependencies=0,
        keys_persisted=False,
        output_dir=str(out_dir_abs),
        images=results,
    )
    return 0 if all_ok else 1
