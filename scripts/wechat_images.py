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
import xml.etree.ElementTree as ET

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
MAX_IMAGE_XML_CHARS = 500_000
MAX_XML_INT_DIGITS = 18
TIMESTAMP_FALLBACK_WINDOW_SECONDS = 900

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

_JOB_API_READY = False


def _ensure_job_api() -> None:
    global _JOB_API_READY
    if _JOB_API_READY or os.name != "nt":
        return
    wc.kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wc.wt.LPCWSTR]
    wc.kernel32.CreateJobObjectW.restype = wc.wt.HANDLE
    wc.kernel32.AssignProcessToJobObject.argtypes = [wc.wt.HANDLE, wc.wt.HANDLE]
    wc.kernel32.AssignProcessToJobObject.restype = wc.wt.BOOL
    wc.kernel32.TerminateJobObject.argtypes = [wc.wt.HANDLE, wc.wt.UINT]
    wc.kernel32.TerminateJobObject.restype = wc.wt.BOOL
    _JOB_API_READY = True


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


def validate_image_container(data: bytes, fmt: str) -> bool:
    """Perform bounded structural integrity checks on a decoded image payload."""
    if fmt == "png":
        return (
            len(data) >= 33
            and data.startswith(b"\x89PNG\r\n\x1a\n")
            and data[12:16] == b"IHDR"
            and data.rfind(b"IEND\xaeB`\x82", max(0, len(data) - 32)) >= 0
        )
    if fmt == "jpg":
        return (
            len(data) >= 6
            and data.startswith(b"\xff\xd8\xff")
            and data[3] >= 0xC0
            and data.rfind(b"\xff\xd9", max(0, len(data) - 64)) >= 0
        )
    if fmt == "gif":
        return (
            len(data) >= 14
            and data.startswith((b"GIF87a", b"GIF89a"))
            and data.rstrip(b"\x00").endswith(b"\x3b")
        )
    if fmt == "webp":
        if len(data) < 20 or not data.startswith(b"RIFF") or data[8:12] != b"WEBP":
            return False
        riff_size = struct.unpack_from("<I", data, 4)[0]
        return riff_size >= 12 and 8 + riff_size <= len(data) + 1
    if fmt == "bmp":
        if len(data) < 26 or not data.startswith(b"BM") or data[6:10] != b"\x00\x00\x00\x00":
            return False
        bf_size, _, bf_off = struct.unpack_from("<III", data, 2)
        return 26 <= bf_size <= len(data) and 14 <= bf_off < len(data)
    if fmt == "wxgf":
        return (
            len(data) >= 16
            and data.startswith(b"wxgf")
            and (b"\x00\x00\x00\x01\x40\x01" in data or b"\x00\x00\x00\x01\x42\x01" in data)
        )
    return False


def extract_image_meta(raw_text: str) -> dict[str, object] | None:
    """Extract allowlisted non-sensitive image metadata from message XML."""
    if not raw_text or len(raw_text) > MAX_IMAGE_XML_CHARS or "<img" not in raw_text:
        return None
    body = queries.redact(raw_text)
    if not body.lstrip().startswith("<") and ":\n" in body:
        head, tail = body.split(":\n", 1)
        if head.strip() and "<" in tail:
            body = tail
    start = body.find("<")
    if start < 0 or len(body) > MAX_IMAGE_XML_CHARS:
        return None
    upper = body.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return None

    attrs: dict[str, str] = {}
    try:
        doc = ET.fromstring(body[start:])
        img = doc if doc.tag == "img" else doc.find(".//img")
        if img is not None:
            attrs = dict(img.attrib)
    except ET.ParseError:
        for key in _XML_FALLBACK_KEYS:
            match = re.search(rf'\b{key}="([^"]+)"', body)
            if match:
                attrs[key] = match.group(1)
    if not attrs:
        return None

    meta: dict[str, object] = {}
    md5_val = (attrs.get("md5") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{32}", md5_val):
        meta["md5"] = md5_val
    for dst, src in _XML_INT_FIELDS:
        raw_num = (attrs.get(src) or "").strip()
        if raw_num.isascii() and raw_num.isdigit() and len(raw_num) <= MAX_XML_INT_DIGITS:
            parsed = int(raw_num)
            if parsed > 0:
                meta[dst] = parsed
    return meta or None


def resolve_ffmpeg() -> str | None:
    """Locate ``ffmpeg.exe`` strictly from absolute local ``PATH`` directories.

    Unlike ``shutil.which`` on Windows, never searches the current working
    directory or relative/network ``PATH`` entries.
    """
    raw_path = os.environ.get("PATH", "")
    if not raw_path:
        return None
    seen: set[str] = set()
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned or cleaned in (".", ".."):
            continue
        if cleaned.startswith("\\\\") or cleaned.startswith("//"):
            continue
        if not os.path.isabs(cleaned):
            continue
        norm_key = os.path.normcase(cleaned)
        if norm_key in seen:
            continue
        seen.add(norm_key)
        candidate = Path(cleaned) / "ffmpeg.exe"
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return None


def kvcomm_stat_files(kvcomm_dir: Path | None = None) -> list[Path]:
    """Locate local WeChat 4.x kvcomm ``key_*.statistic`` files safely."""
    candidates: list[Path] = []
    roots: list[Path] = []
    if kvcomm_dir is not None:
        roots.append(Path(kvcomm_dir))
    else:
        for env_name in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env_name)
            if base:
                roots.append(Path(base) / "Tencent" / "xwechat")

    patterns = ("key_*.statistic", "kvcomm/key_*.statistic", "net*/kvcomm/key_*.statistic")
    seen: set[Path] = set()
    for root in roots:
        if not root.is_dir():
            continue
        for pattern in patterns:
            try:
                matches = list(root.glob(pattern))
            except OSError:
                continue
            for item in matches:
                try:
                    resolved = item.resolve()
                    if not resolved.is_file() or resolved in seen:
                        continue
                    seen.add(resolved)
                    candidates.append(resolved)
                except OSError:
                    continue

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


def _is_safe_local_dir(path: Path) -> bool:
    if wc._is_unsupported_output_namespace(path):
        return False
    if not os.path.isabs(str(path)):
        return False
    if wc._has_reparse_component(path):
        return False
    try:
        return path.is_dir()
    except OSError:
        return False


def _normalize_account_dir(path: Path) -> Path:
    resolved = path.resolve()
    if resolved.name.casefold() == "db_storage" and (resolved.parent / "msg").is_dir():
        return resolved.parent
    return resolved


def _infer_account_dir_from_snapshot(decrypted_dir: Path) -> Path | None:
    """Safely infer local source account dir from manifest without network access."""
    manifest_path = decrypted_dir / "snapshot_manifest.json"
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    source = manifest.get("source")
    if not isinstance(source, str) or not source:
        return None
    raw_path = Path(source)
    if not _is_safe_local_dir(raw_path):
        return None
    candidate = _normalize_account_dir(raw_path)
    return candidate if _is_safe_local_dir(candidate) else None


def _infer_account_dir_from_dat(dat_path: Path) -> Path | None:
    resolved = dat_path.resolve()
    for parent in resolved.parents:
        if parent.name.casefold() == "msg" and (parent / "attach").is_dir():
            return parent.parent
    return None


def wxid_candidates(account_dir: Path | None, explicit_wxid: str | None = None) -> list[str]:
    """Build ordered wxid candidates for in-memory V2 image key derivation."""
    result: list[str] = []
    if explicit_wxid and explicit_wxid.strip():
        result.append(explicit_wxid.strip())
    if account_dir is not None:
        norm = _normalize_account_dir(account_dir)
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
        if default_xor is not None and (xor_tail[-1] ^ default_xor) == 0x3B:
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
    _ensure_job_api()
    job = wc.kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    if not wc.kernel32.AssignProcessToJobObject(job, raw_handle):
        wc.kernel32.CloseHandle(job)
        return None
    return int(job)


def _kill_process_tree(proc: subprocess.Popen, job: int | None) -> None:
    if job:
        try:
            wc.kernel32.TerminateJobObject(job, 1)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_ffmpeg_bounded(
    ffmpeg: str,
    hevc_stream: bytes,
    *,
    max_output_bytes: int = MAX_OUTPUT_IMAGE_BYTES,
    timeout: float = FFMPEG_TIMEOUT_SECONDS,
) -> tuple[int | None, bytes, bytes, bool, bool]:
    """Run ``ffmpeg`` with streaming stdout cap, process-tree kill, and unified deadline."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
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
    job = _attach_process_job(proc)

    timed_out = False
    oversized = False
    stderr_chunks: list[bytes] = []

    def _on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        _kill_process_tree(proc, job)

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

    timer = threading.Timer(max(0.05, deadline - time.monotonic()), _on_timeout)
    timer.daemon = True
    writer = threading.Thread(target=_write_stdin, daemon=True)
    err_reader = threading.Thread(target=_read_stderr, daemon=True)
    stdout_chunks: list[bytes] = []
    stdout_total = 0
    aborted = False

    timer.start()
    writer.start()
    err_reader.start()
    try:
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            if stdout_total + len(chunk) > max_output_bytes:
                oversized = True
                aborted = True
                _kill_process_tree(proc, job)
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
                _kill_process_tree(proc, job)
    except BaseException:
        aborted = True
        _kill_process_tree(proc, job)
        raise
    finally:
        timer.cancel()
        if aborted or timed_out:
            _kill_process_tree(proc, job)
        for pipe in (proc.stdout, proc.stderr, proc.stdin):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc, job)
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        if job:
            try:
                wc.kernel32.CloseHandle(job)
            except OSError:
                pass
        writer.join(timeout=1)
        err_reader.join(timeout=1)

    return proc.returncode, b"".join(stdout_chunks), b"".join(stderr_chunks), oversized, timed_out


def convert_wxgf_to_png(wxgf_bytes: bytes) -> bytes:
    """Transcode a WeChat ``wxgf`` (HEVC) payload to PNG via ``ffmpeg``."""
    ffmpeg = resolve_ffmpeg()
    if not ffmpeg:
        raise RuntimeError(
            "解码微信 WXGF（HEVC）图片需要 ffmpeg，但当前 PATH 中未找到；"
            "请安装 ffmpeg，或添加 --raw-wxgf 输出原始 .wxgf 文件。"
        )
    segments = extract_wxgf_hevc_segments(wxgf_bytes)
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


def peek_dat_payload_sizes(dat_path: Path) -> set[int]:
    """O(1) header inspection returning candidate decrypted payload sizes."""
    try:
        file_size = dat_path.stat().st_size
        with dat_path.open("rb") as stream:
            hdr = stream.read(15)
    except OSError:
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


def _infer_xor_from_magic(data: bytes, default_xor: int | None = None, *, allow_wxgf: bool = False) -> tuple[int, str] | None:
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
                if 1 <= pad_len <= 16 and aes_pt[-pad_len:] == bytes([pad_len]) * pad_len:
                    aes_pt = aes_pt[:-pad_len]
                else:
                    aes_pt = aes_pt[:aes_size]
        else:
            if 15 + xor_size > len(dat):
                raise ValueError("V1/V2 .dat 头部长度与文件大小不匹配")
            aes_enc = 0
            aes_pt = b""
            if is_v2 and v2_key_box[0] is not None:
                default_xor = v2_key_box[0][1]

        raw_mid = dat[15 + aes_enc : len(dat) - xor_size] if xor_size > 0 else dat[15 + aes_enc :]
        xor_ct = dat[len(dat) - xor_size :] if xor_size > 0 else b""
        head_sample = (aes_pt + raw_mid[:16])[:16]
        head_fmt = detect_image_format(head_sample) if head_sample else None

        if xor_ct:
            if not head_sample:
                # Full-payload XOR (aes_size == 0 and empty raw_mid)
                found = _infer_xor_from_magic(xor_ct, default_xor=default_xor, allow_wxgf=True)
                if found is None:
                    raise RuntimeError("无法推断图片尾部 XOR 参数")
                xor_b = found[0]
            else:
                try:
                    xor_b = infer_xor_tail_byte(head_fmt, xor_ct, default_xor)
                except RuntimeError:
                    if is_v2 and default_xor is None:
                        uins = _extract_kvcomm_uins(kvcomm_dir)
                        if len(uins) == 1:
                            xor_b = int(uins[0]) & 0xFF
                        else:
                            raise
                    else:
                        raise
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
    with dat_path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"不是普通图片文件：{dat_path.name}")
        if st.st_size > MAX_DAT_BYTES:
            raise ValueError(f"图片文件超过上限（{MAX_DAT_BYTES} 字节）：{dat_path.name}")
        raw = stream.read(MAX_DAT_BYTES + 1)
    if len(raw) > MAX_DAT_BYTES:
        raise ValueError(f"图片文件超过上限（{MAX_DAT_BYTES} 字节）：{dat_path.name}")
    if len(raw) < 16:
        raise ValueError(f"图片文件过小：{dat_path.name}")
    return decrypt_dat_bytes(
        raw,
        aes,
        v2_key_box,
        account_dir=account_dir,
        explicit_wxid=explicit_wxid,
        kvcomm_dir=kvcomm_dir,
        transcode_wxgf=transcode_wxgf,
    )


def _assert_safe_image_out_dir(protected_roots: list[Path], out_dir: Path) -> None:
    if not protected_roots:
        raise ValueError("缺少受保护的源目录上下文")
    for root in protected_roots:
        wc.assert_safe_output(root, out_dir)


def _month_candidates(send_time: int) -> list[str]:
    """Return local YYYY-MM folders covering ±3 days around ``send_time``."""
    try:
        dt = datetime.fromtimestamp(send_time, timezone.utc).astimezone()
    except (OSError, OverflowError, ValueError):
        return []
    months: list[str] = []
    for delta in (0, -3, 3):
        tag = (dt + timedelta(days=delta)).strftime("%Y-%m")
        if tag not in months:
            months.append(tag)
    return months


def _dat_variant_rank(name: str, prefer: str) -> tuple[int, str]:
    low = name.lower()
    if low.endswith("_h.dat"):
        kind = "hd"
    elif low.endswith("_t.dat"):
        kind = "thumb"
    elif low.endswith("_b.dat"):
        kind = "big"
    else:
        kind = "mid"
    order_map = {
        "best": {"hd": 0, "big": 1, "mid": 2, "thumb": 3},
        "hd": {"hd": 0, "big": 1, "mid": 2, "thumb": 3},
        "mid": {"mid": 0, "hd": 1, "big": 2, "thumb": 3},
        "thumb": {"thumb": 0, "mid": 1, "hd": 2, "big": 3},
    }
    return order_map.get(prefer, order_map["best"]).get(kind, 9), kind


def _dat_stem(name: str) -> str:
    return re.sub(r"(_[htbc])?\.dat$", "", name, flags=re.IGNORECASE)


def _is_usable_dat_file(path: Path, allowed_root: Path) -> bool:
    if wc._is_reparse_path(path):
        return False
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 16:
            return False
        resolved = path.resolve()
        return allowed_root in resolved.parents
    except OSError:
        return False


def _collect_conversation_images(
    directory: Path,
    conversation: str,
    *,
    local_id: int | None = None,
    message_id: str | None = None,
    since: int | None = None,
    until: int | None = None,
    limit: int = 20,
) -> tuple[dict[str, object], str, str, str, list[dict[str, object]]]:
    status = queries.snapshot_status(directory)
    root = queries.db_root(directory)
    names, hashes = queries.identities(root)
    if since is not None and until is not None and since > until:
        raise ValueError("--since 不能大于 --until")

    chat_hash = (
        conversation
        if re.fullmatch(r"[a-f0-9]{32}", conversation)
        else hashlib.md5(conversation.encode("utf-8")).hexdigest()
    )
    resolved_user = hashes.get(chat_hash, "")
    resolved_cid = resolved_user or (conversation if not re.fullmatch(r"[a-f0-9]{32}", conversation) else chat_hash)
    resolved_name = names.get(resolved_user, resolved_cid)
    target_table = "Msg_" + chat_hash

    heap: list[tuple] = []
    serial = 0
    for shard in queries.shards(root):
        with closing(backend.ro_open(shard)) as conn:
            conn.row_factory = sqlite3.Row
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name = ?",
                    (target_table,),
                )
            }
            if target_table not in tables:
                continue
            sender_map = {
                row[0]: queries.as_text(row[1])
                for row in conn.execute("SELECT rowid,user_name FROM Name2Id")
            }
            filters: list[str] = []
            params: list[object] = []
            if local_id is not None:
                filters.append("local_id=?")
                params.append(local_id)
            if since is not None:
                filters.append("create_time>=?")
                params.append(since)
            if until is not None:
                filters.append("create_time<=?")
                params.append(until)
            sql = (
                "SELECT * FROM "
                + queries.quote(target_table)
                + (" WHERE " + " AND ".join(filters) if filters else "")
                + " ORDER BY create_time DESC,sort_seq DESC,local_id DESC"
            )
            for row in conn.execute(sql, params):
                raw_type = row["local_type"]
                if not isinstance(raw_type, int) or (raw_type & 0xFFFFFFFF) != 3:
                    continue
                mid = f"{shard.name}:{target_table}:{row['local_id']}"
                if message_id and mid != message_id:
                    continue
                if len(heap) == limit and (row["create_time"] or 0) < heap[0][0]:
                    break
                text, parse_status = queries.decode_content(row["message_content"])
                if not text and row["compress_content"]:
                    fallback, fallback_status = queries.decode_content(row["compress_content"])
                    if fallback or parse_status == "empty":
                        text, parse_status = fallback, "compress_content:" + fallback_status
                    else:
                        parse_status += ";compress_content:" + fallback_status
                sender = sender_map.get(row["real_sender_id"], "")
                record: dict[str, object] = {
                    "message_id": mid,
                    "local_id": row["local_id"],
                    "server_id": row["server_id"],
                    "conversation_id": resolved_cid,
                    "conversation_name": resolved_name,
                    "sender_id": sender,
                    "sender_name": names.get(sender, sender),
                    "send_time": row["create_time"],
                    "send_time_iso_utc": wc._timestamp_to_utc_iso(row["create_time"]),
                    "parse_status": parse_status,
                    "image_meta": extract_image_meta(text),
                    "source_db": shard.name,
                    "source_table": target_table,
                }
                serial += 1
                heapq.heappush(
                    heap,
                    (
                        row["create_time"] or 0,
                        row["sort_seq"] or 0,
                        row["local_id"] or 0,
                        shard.name,
                        target_table,
                        serial,
                        record,
                    ),
                )
                if len(heap) > limit:
                    heapq.heappop(heap)

    records = [item[-1] for item in sorted(heap, reverse=True)]
    return status, chat_hash, resolved_cid, resolved_name, records


def _gather_dat_files(chat_attach_dir: Path, months: list[str], all_months: bool = False) -> list[Path]:
    if not _is_safe_local_dir(chat_attach_dir):
        return []
    resolved_root = chat_attach_dir.resolve()
    files: list[Path] = []
    if all_months:
        try:
            subdirs = sorted(chat_attach_dir.iterdir())
        except OSError:
            return []
        ym_dirs = [d for d in subdirs if not wc._is_reparse_path(d) and d.is_dir()]
    else:
        ym_dirs = [chat_attach_dir / ym for ym in months]

    for ym_dir in ym_dirs:
        if wc._is_reparse_path(ym_dir):
            continue
        img_dir = ym_dir / "Img"
        if wc._is_reparse_path(img_dir) or not img_dir.is_dir():
            continue
        try:
            for item in img_dir.glob("*.dat"):
                if _is_usable_dat_file(item, resolved_root):
                    files.append(item)
        except OSError:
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
    send_time = int(msg["send_time"] or 0)
    local_id = int(msg["local_id"])
    img_meta = msg.get("image_meta") if isinstance(msg.get("image_meta"), dict) else None

    chat_attach_dir = account_dir / "msg" / "attach" / chat_hash
    month_files = _gather_dat_files(chat_attach_dir, _month_candidates(send_time), all_months=False)
    all_files_cache: list[Path] | None = None

    def _get_other_months() -> list[Path]:
        nonlocal all_files_cache
        if all_files_cache is None:
            all_files_cache = _gather_dat_files(chat_attach_dir, [], all_months=True)
        seen_month = {p.resolve() for p in month_files}
        return [p for p in all_files_cache if p.resolve() not in seen_month]

    target_md5 = img_meta.get("md5") if img_meta else None
    mid_len = img_meta.get("length") if img_meta and isinstance(img_meta.get("length"), int) else None
    hd_len = img_meta.get("hd_length") if img_meta and isinstance(img_meta.get("hd_length"), int) else None
    hevc_mid_len = img_meta.get("hevc_mid_size") if img_meta and isinstance(img_meta.get("hevc_mid_size"), int) else None
    thumb_len = img_meta.get("thumb_length") if img_meta and isinstance(img_meta.get("thumb_length"), int) else None
    target_sizes = {v for v in (hd_len, mid_len, hevc_mid_len, thumb_len) if v is not None}

    decrypt_cache: dict[Path, tuple[str, str] | None] = {}
    md5_contradicted_files: set[Path] = set()
    contradicted_stems: set[tuple[Path, str]] = set()

    def _safe_diff(path: Path) -> float:
        try:
            return abs(path.stat().st_mtime - send_time)
        except OSError:
            return float("inf")

    def _inspect_candidate(candidate: Path) -> tuple[str, str] | None:
        resolved = candidate.resolve()
        if resolved in decrypt_cache:
            return decrypt_cache[resolved]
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
            info = (str(dec["orig_md5"]), str(dec["orig_format"]))
        except Exception:
            info = None
        decrypt_cache[resolved] = info
        if info is not None and target_md5 and info[0] != target_md5:
            md5_contradicted_files.add(resolved)
            low = candidate.name.lower()
            if not low.endswith(("_t.dat", "_h.dat", "_b.dat", "_c.dat")):
                psizes = peek_dat_payload_sizes(candidate)
                possible_distinct_hevc = (
                    info[1] == "wxgf"
                    and hevc_mid_len is not None
                    and hevc_mid_len != mid_len
                    and hevc_mid_len in psizes
                )
                if not possible_distinct_hevc:
                    contradicted_stems.add((candidate.parent.resolve(), _dat_stem(candidate.name)))
        return info

    def _thumb_stem_contradicted(thumb_path: Path) -> tuple[bool, Path | None]:
        """Verify whether a ``_t.dat`` candidate's stem is contradicted by a mid sibling."""
        stem_key = (thumb_path.parent.resolve(), _dat_stem(thumb_path.name))
        if stem_key in contradicted_stems:
            return True, None
        if not target_md5:
            return False, None
        mid_sibling = thumb_path.parent / f"{stem_key[1]}.dat"
        if _is_usable_dat_file(mid_sibling, chat_attach_dir.resolve()):
            info = _inspect_candidate(mid_sibling)
            if info is not None:
                if info[0] == target_md5:
                    return False, mid_sibling
                if stem_key in contradicted_stems:
                    return True, None
        return False, None

    def _find_exact_md5_by_size(pool: list[Path]) -> Path | None:
        if not pool or not target_md5 or not target_sizes:
            return None
        size_hits = sorted(
            ((_safe_diff(p), p) for p in pool if not p.name.lower().endswith("_t.dat") and (peek_dat_payload_sizes(p) & target_sizes)),
            key=lambda item: item[0],
        )
        for _, candidate in size_hits:
            info = _inspect_candidate(candidate)
            if info is not None and info[0] == target_md5:
                return candidate
        return None

    def _find_exact_md5_near(pool: list[Path]) -> Path | None:
        if not pool or not target_md5:
            return None
        near = sorted((p for p in pool if not p.name.lower().endswith("_t.dat")), key=_safe_diff)[:20]
        for candidate in near:
            info = _inspect_candidate(candidate)
            if info is not None and info[0] == target_md5:
                return candidate
        return None

    def _find_exact_size_fallback(pool: list[Path]) -> tuple[Path | None, str]:
        if not pool or not target_sizes:
            return None, ""
        size_hits = sorted(
            ((_safe_diff(p), p, psizes) for p in pool if (psizes := peek_dat_payload_sizes(p)) & target_sizes),
            key=lambda item: item[0],
        )
        for _, candidate, psizes in size_hits:
            low = candidate.name.lower()
            if low.endswith("_t.dat"):
                if thumb_len is None or thumb_len not in psizes:
                    continue
                contradicted, exact_mid = _thumb_stem_contradicted(candidate)
                if exact_mid is not None:
                    return exact_mid, "exact_md5"
                if contradicted:
                    continue
                return candidate, "exact_size"
            if target_md5:
                info = _inspect_candidate(candidate)
                if info is None:
                    continue
                if info[0] == target_md5:
                    return candidate, "exact_md5"
                stem_key = (candidate.parent.resolve(), _dat_stem(candidate.name))
                if stem_key in contradicted_stems:
                    continue
                distinct_hd = low.endswith("_h.dat") and hd_len is not None and hd_len != mid_len and hd_len in psizes
                distinct_hevc = (
                    info[1] == "wxgf"
                    and hevc_mid_len is not None
                    and hevc_mid_len != mid_len
                    and hevc_mid_len in psizes
                )
                if distinct_hd or distinct_hevc:
                    return candidate, "exact_size"
                continue
            return candidate, "exact_size"
        return None, ""

    matched_file: Path | None = None
    match_method = ""

    # Tier 1: exact_md5 via O(1) size hits (message month -> other months)
    if target_md5 and target_sizes:
        matched_file = _find_exact_md5_by_size(month_files)
        if matched_file is None:
            matched_file = _find_exact_md5_by_size(_get_other_months())
        if matched_file is not None:
            match_method = "exact_md5"

    # Tier 2: exact_md5 via closest-mtime scan (message month -> other months)
    if matched_file is None and target_md5:
        matched_file = _find_exact_md5_near(month_files)
        if matched_file is None:
            matched_file = _find_exact_md5_near(_get_other_months())
        if matched_file is not None:
            match_method = "exact_md5"

    # Tier 3: exact_size fallback (only after ALL exact_md5 tiers across months)
    if matched_file is None and target_sizes:
        matched_file, match_method = _find_exact_size_fallback(month_files)
        if matched_file is None:
            matched_file, match_method = _find_exact_size_fallback(_get_other_months())

    # Tier 4: timestamp proximity fallback inside message month (only if not contradicted)
    if matched_file is None:
        if not month_files:
            raise RuntimeError(
                f"本地未找到该会话当月图片目录或缓存文件（msg/attach/{chat_hash}），可能尚未在电脑微信中下载该图。"
            )
        proximity_candidates = sorted(((_safe_diff(p), p) for p in month_files), key=lambda item: item[0])
        for diff, candidate in proximity_candidates:
            if diff > TIMESTAMP_FALLBACK_WINDOW_SECONDS:
                break
            low = candidate.name.lower()
            if low.endswith("_t.dat"):
                if thumb_len is not None and thumb_len not in peek_dat_payload_sizes(candidate):
                    continue
                contradicted, exact_mid = _thumb_stem_contradicted(candidate)
                if exact_mid is not None:
                    matched_file, match_method = exact_mid, "exact_md5"
                    break
                if contradicted:
                    continue
                matched_file = candidate
                match_method = f"timestamp_proximity_{int(diff)}s"
                break
            if target_md5:
                info = _inspect_candidate(candidate)
                if info is not None and info[0] == target_md5:
                    matched_file, match_method = candidate, "exact_md5"
                    break
                continue
            if target_sizes and not (peek_dat_payload_sizes(candidate) & target_sizes):
                # Reject non-thumbnail candidates contradicted by known size metadata
                continue
            matched_file = candidate
            match_method = f"timestamp_proximity_{int(diff)}s"
            break
        if matched_file is None:
            closest_diff = int(proximity_candidates[0][0])
            raise RuntimeError(
                f"未找到与消息 #{local_id} 精确匹配的本地 .dat 图片（当月最近文件时间差 {closest_diff} 秒）。"
            )

    # Sibling variant selection preserving negative MD5 evidence
    resolved_root = chat_attach_dir.resolve()
    stem = _dat_stem(matched_file.name)
    raw_siblings = [
        p
        for p in matched_file.parent.glob("*.dat")
        if _dat_stem(p.name) == stem and _is_usable_dat_file(p, resolved_root)
    ]
    matched_is_thumb = matched_file.name.lower().endswith("_t.dat")
    eligible_siblings: list[Path] = []
    for sib in raw_siblings:
        sib_resolved = sib.resolve()
        if sib_resolved == matched_file.resolve():
            eligible_siblings.append(sib)
            continue
        if sib_resolved in md5_contradicted_files:
            continue
        if matched_is_thumb and target_md5 and not sib.name.lower().endswith("_t.dat"):
            # Do not promote a weak thumbnail match to a sibling that contradicts target_md5
            info = _inspect_candidate(sib)
            if info is None:
                continue
            if info[0] != target_md5:
                sib_low = sib.name.lower()
                psizes = peek_dat_payload_sizes(sib)
                ok_hd = sib_low.endswith("_h.dat") and hd_len is not None and hd_len != mid_len and hd_len in psizes
                ok_hevc = info[1] == "wxgf" and hevc_mid_len is not None and hevc_mid_len != mid_len and hevc_mid_len in psizes
                if not (ok_hd or ok_hevc):
                    continue
        eligible_siblings.append(sib)

    if not eligible_siblings:
        eligible_siblings = [matched_file]
    eligible_siblings.sort(key=lambda p: _dat_variant_rank(p.name, prefer)[0])
    chosen = eligible_siblings[0]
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

    reported_method = match_method
    if chosen.resolve() != matched_file.resolve():
        if target_md5 and dec["orig_md5"] == target_md5:
            reported_method = "exact_md5"
        elif match_method == "exact_md5":
            reported_method = "exact_md5_sibling"

    result: dict[str, object] = {
        "message_id": msg["message_id"],
        "local_id": local_id,
        "conversation_id": msg["conversation_id"],
        "conversation_name": msg["conversation_name"],
        "sender_id": msg["sender_id"],
        "sender_name": msg["sender_name"],
        "send_time": send_time,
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
    if chosen.resolve() != matched_file.resolve():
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
    kvcomm_dir = Path(kvcomm_dir_arg).resolve() if kvcomm_dir_arg else None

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
        src = Path(dat_arg).resolve()
        if not src.is_file():
            raise FileNotFoundError(src)
        inferred_account = _infer_account_dir_from_dat(src)
        explicit_account = _normalize_account_dir(Path(account_dir_arg)) if account_dir_arg else None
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
    conversation = getattr(args, "conversation_id", None)
    if not conversation:
        raise ValueError("快照模式必须指定 --conversation-id")

    directory = Path(decrypted_dir_arg).resolve()
    local_id = getattr(args, "local_id", None)
    message_id = getattr(args, "message_id", None)
    since = getattr(args, "since", None)
    until = getattr(args, "until", None)
    req_limit = getattr(args, "limit", None)
    if req_limit is None:
        limit = 20 if list_only else 1
    else:
        limit = req_limit

    # Detect duplicate shard-local IDs before truncating to default limit=1
    fetch_limit = max(limit, 2) if (local_id is not None and message_id is None and not list_only) else limit

    status, chat_hash, resolved_cid, resolved_name, records = _collect_conversation_images(
        directory,
        conversation,
        local_id=local_id,
        message_id=message_id,
        since=since,
        until=until,
        limit=fetch_limit,
    )

    inferred_account = _infer_account_dir_from_snapshot(directory)
    explicit_account = _normalize_account_dir(Path(account_dir_arg)) if account_dir_arg else None
    account_dir = explicit_account or inferred_account

    if list_only:
        attach_present = bool(
            account_dir is not None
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

    if local_id is not None and message_id is None and len(records) > 1:
        ids = ", ".join(str(r["message_id"]) for r in records[:5])
        raise ValueError(
            f"local_id={local_id} 在多个消息分片中存在歧义，请改用 --message-id 精确指定：{ids}"
        )

    if not out_dir_arg:
        raise ValueError("解密模式必须指定全新的 --out-dir 输出目录（仅列出图片请使用 --list）")
    if account_dir is None or not _is_safe_local_dir(account_dir / "msg" / "attach"):
        raise ValueError(
            "无法定位个人微信账号的 msg/attach 目录；请显式传入 --account-dir '<账号目录>'"
        )
    if not records:
        raise RuntimeError(f"会话 {resolved_name} 中未找到匹配的图片消息")

    out_dir = Path(out_dir_arg)
    protected_roots: list[Path] = [directory]
    for root in (inferred_account, explicit_account):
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
                    written_file = target_file
                    with target_file.open("xb") as stream:
                        stream.write(payload)
                    used_names.add(filename)
                    res["output_path"] = str(out_dir_abs / filename)
                    res["output_bytes"] = len(payload)
                    res["success"] = True
                    results.append(res)
                    decrypted_count += 1
                except Exception as exc:
                    if written_file is not None and written_file.exists():
                        written_file.unlink()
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
