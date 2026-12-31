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
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import wechat_backend as backend
import wechat_queries as queries
import wecomcracker as wc

DAT_V1_MAGIC = b"\x07\x08V1\x08\x07"
DAT_V2_MAGIC = b"\x07\x08V2\x08\x07"
DAT_V1_KEY = b"cfcd208495d565ef"

MAX_DAT_BYTES = 128 * 1024 * 1024
MAX_OUTPUT_IMAGE_BYTES = 128 * 1024 * 1024
MAX_IMAGE_XML_CHARS = 500_000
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


def extract_image_meta(raw_text: str) -> dict[str, object] | None:
    """Extract allowlisted non-sensitive image metadata from message XML."""
    if not raw_text or "<img" not in raw_text:
        return None
    body = queries.redact(raw_text)
    if ":\n" in body:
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
        if raw_num.isdigit():
            parsed = int(raw_num)
            if parsed > 0:
                meta[dst] = parsed
    return meta or None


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


def _normalize_account_dir(path: Path) -> Path:
    resolved = path.resolve()
    if resolved.name.casefold() == "db_storage" and (resolved.parent / "msg").is_dir():
        return resolved.parent
    return resolved


def _infer_account_dir_from_snapshot(decrypted_dir: Path) -> Path | None:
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
    candidate = _normalize_account_dir(Path(source))
    return candidate if candidate.is_dir() else None


def _infer_account_dir_from_dat(dat_path: Path) -> Path | None:
    resolved = dat_path.resolve()
    for parent in resolved.parents:
        if parent.name.casefold() == "msg" and (parent / "attach").is_dir():
            return parent.parent
    return None


def wxid_candidates(account_dir: Path | None, explicit_wxid: str | None = None) -> list[str]:
    """Build ordered wxid candidates for in-memory V2 image key derivation."""
    result: list[str] = []
    if explicit_wxid:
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
    uins: list[str] = []
    seen_uins: set[str] = set()
    for stat_file in kvcomm_stat_files(kvcomm_dir):
        match = re.match(r"key_(\d+)_", stat_file.name)
        if match and match.group(1) not in seen_uins:
            seen_uins.add(match.group(1))
            uins.append(match.group(1))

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
        "请确认当前 Windows 用户已登录过该微信账号，或显式提供 --account-dir / --kvcomm-dir。"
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
            and bytes(v ^ default_xor for v in xor_tail[-8:]) == b"IEND\xaeB`\x82"
        ):
            return default_xor
        inferred = xor_tail[-1] ^ 0x82
        if bytes(v ^ inferred for v in xor_tail[-8:]) == b"IEND\xaeB`\x82":
            return inferred
    if img_fmt == "gif" and len(xor_tail) >= 1:
        if default_xor is not None and (xor_tail[-1] ^ default_xor) == 0x3B:
            return default_xor
        if default_xor is None:
            return xor_tail[-1] ^ 0x3B
    if default_xor is not None:
        return default_xor
    raise RuntimeError("无法推断图片尾部 XOR 参数")


def extract_wxgf_hevc_segments(wxgf_bytes: bytes) -> list[bytes]:
    """Extract candidate HEVC Annex-B streams from a ``wxgf`` container.

    Dual-stream ``wxgf`` files (e.g. PNGs with alpha) place a tiny alpha plane
    before the main RGB plane; ordering segments by byte length descending ensures
    the primary RGB image is decoded first.
    """
    vps_offsets: list[int] = []
    pos = 0
    while True:
        idx = wxgf_bytes.find(b"\x00\x00\x00\x01\x40\x01", pos)
        if idx < 0:
            break
        vps_offsets.append(idx)
        pos = idx + 6

    if vps_offsets:
        segments = [
            wxgf_bytes[off : (vps_offsets[i + 1] if i + 1 < len(vps_offsets) else len(wxgf_bytes))]
            for i, off in enumerate(vps_offsets)
        ]
        segments.sort(key=len, reverse=True)
        return segments

    sps = wxgf_bytes.find(b"\x00\x00\x00\x01\x42\x01")
    if sps >= 0:
        return [wxgf_bytes[sps:]]
    return []


def convert_wxgf_to_png(wxgf_bytes: bytes) -> bytes:
    """Transcode a WeChat ``wxgf`` (HEVC) payload to PNG via ``ffmpeg``."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError(
            "解码微信 WXGF（HEVC）图片需要 ffmpeg，但当前 PATH 中未找到；"
            "请安装 ffmpeg，或添加 --raw-wxgf 输出原始 .wxgf 文件。"
        )
    segments = extract_wxgf_hevc_segments(wxgf_bytes)
    if not segments:
        raise RuntimeError("WXGF 容器中未找到有效的 HEVC 帧")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    last_error = ""
    for hevc_stream in segments:
        proc = subprocess.run(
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
            input=hevc_stream,
            capture_output=True,
            timeout=30,
            creationflags=creationflags,
        )
        if (
            proc.returncode == 0
            and proc.stdout.startswith(b"\x89PNG\r\n\x1a\n")
            and len(proc.stdout) <= MAX_OUTPUT_IMAGE_BYTES
        ):
            return proc.stdout
        last_error = proc.stderr.decode("utf-8", errors="replace").strip()

    raise RuntimeError(f"WXGF（HEVC）转码 PNG 失败：{last_error or '解码输出无效'}")


def peek_dat_payload_size(dat_path: Path) -> int | None:
    """O(1) header inspection returning expected decrypted image payload size."""
    try:
        file_size = dat_path.stat().st_size
        with dat_path.open("rb") as stream:
            hdr = stream.read(15)
    except OSError:
        return None
    if len(hdr) >= 15 and hdr[:6] in (DAT_V1_MAGIC, DAT_V2_MAGIC):
        _, aes_size, xor_size = struct.unpack_from("<6sII", hdr, 0)
        aes_enc = ((aes_size // 16) + 1) * 16 if aes_size > 0 else 0
        if 15 + aes_enc + xor_size <= file_size:
            raw_mid = file_size - 15 - aes_enc - xor_size
            return aes_size + raw_mid + xor_size
        aes_enc_alt = ((aes_size + 15) // 16) * 16 if aes_size > 0 else 0
        if 15 + aes_enc_alt + xor_size <= file_size:
            raw_mid = file_size - 15 - aes_enc_alt - xor_size
            return aes_size + raw_mid + xor_size
    return file_size


def _decrypt_legacy_xor(dat: bytes) -> tuple[bytes, str] | None:
    """Attempt legacy WeChat 3.x single-byte XOR decryption with strict magic check."""
    first_candidates = (0xFF, 0x89, 0x47, 0x52, 0x42)  # jpg, png, gif, webp, bmp
    tried: set[int] = set()
    head_sample = dat[:16]
    for expected_b0 in first_candidates:
        key_byte = head_sample[0] ^ expected_b0
        if key_byte in tried:
            continue
        tried.add(key_byte)
        decoded_head = bytes(v ^ key_byte for v in head_sample)
        fmt = detect_image_format(decoded_head)
        if fmt is not None:
            return bytes(v ^ key_byte for v in dat), fmt
    return None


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
        aes_enc = ((aes_size // 16) + 1) * 16 if aes_size > 0 else 0
        if 15 + aes_enc + xor_size > len(dat):
            aes_enc = ((aes_size + 15) // 16) * 16 if aes_size > 0 else 0
        if 15 + aes_enc + xor_size > len(dat):
            raise ValueError("V1/V2 .dat 头部长度与文件大小不匹配")

        default_xor: int | None = None
        if aes_enc > 0:
            aes_ct = dat[15 : 15 + aes_enc]
            expected_pad = aes_enc - aes_size if aes_enc > aes_size else 0
            if is_v2:
                key_pair = v2_key_box[0]
                if key_pair is not None:
                    if detect_image_format(aes.decrypt(key_pair[0], aes_ct[:16])) is None:
                        key_pair = None
                if key_pair is None:
                    key_pair = derive_v2_key_in_memory(
                        aes,
                        aes_ct[:16],
                        account_dir=account_dir,
                        explicit_wxid=explicit_wxid,
                        kvcomm_dir=kvcomm_dir,
                        last_ct16=aes_ct[-16:] if expected_pad else None,
                        expected_pad=expected_pad,
                    )
                    v2_key_box[0] = key_pair
                key16, default_xor = key_pair
            else:
                key16 = DAT_V1_KEY

            aes_pt = aes.decrypt(key16, aes_ct)
            if len(aes_pt) > aes_size:
                pad_len = len(aes_pt) - aes_size
                if 1 <= pad_len <= 16 and aes_pt[-pad_len:] == bytes([pad_len]) * pad_len:
                    aes_pt = aes_pt[:-pad_len]
                else:
                    aes_pt = aes_pt[:aes_size]
        else:
            aes_pt = b""
            if is_v2 and v2_key_box[0] is not None:
                default_xor = v2_key_box[0][1]

        raw_mid = dat[15 + aes_enc : len(dat) - xor_size] if xor_size > 0 else dat[15 + aes_enc :]
        xor_ct = dat[len(dat) - xor_size :] if xor_size > 0 else b""
        head_fmt = detect_image_format((aes_pt + raw_mid[:16])[:16])
        if xor_ct:
            xor_b = infer_xor_tail_byte(head_fmt, xor_ct, default_xor)
            xor_pt = bytes(v ^ xor_b for v in xor_ct)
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
    size = dat_path.stat().st_size
    if size < 16:
        raise ValueError(f"图片文件过小：{dat_path.name}")
    if size > MAX_DAT_BYTES:
        raise ValueError(f"图片文件超过上限（{MAX_DAT_BYTES} 字节）：{dat_path.name}")
    return decrypt_dat_bytes(
        dat_path.read_bytes(),
        aes,
        v2_key_box,
        account_dir=account_dir,
        explicit_wxid=explicit_wxid,
        kvcomm_dir=kvcomm_dir,
        transcode_wxgf=transcode_wxgf,
    )


def _assert_safe_image_out_dir(protected_roots: list[Path], out_dir: Path) -> None:
    for root in protected_roots:
        wc.assert_safe_output(root, out_dir)
    if out_dir.is_symlink() or wc._has_reparse_component(out_dir):
        raise ValueError("输出路径不得经过符号链接、目录联接或重解析点")
    if out_dir.exists():
        raise FileExistsError(f"输出路径已存在；请选择一个全新目录：{out_dir}")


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
    return re.sub(r"(_[a-z])?\.dat$", "", name, flags=re.IGNORECASE)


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
    files: list[Path] = []
    if all_months:
        if not chat_attach_dir.is_dir():
            return []
        try:
            subdirs = sorted(chat_attach_dir.iterdir())
        except OSError:
            return []
        for ym_dir in subdirs:
            img_dir = ym_dir / "Img"
            if img_dir.is_dir():
                try:
                    files.extend(p for p in img_dir.glob("*.dat") if p.is_file())
                except OSError:
                    continue
        return files

    for ym in months:
        img_dir = chat_attach_dir / ym / "Img"
        if img_dir.is_dir():
            try:
                files.extend(p for p in img_dir.glob("*.dat") if p.is_file())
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

    def _get_all_files() -> list[Path]:
        nonlocal all_files_cache
        if all_files_cache is None:
            all_files_cache = _gather_dat_files(chat_attach_dir, [], all_months=True)
        return all_files_cache

    target_md5 = img_meta.get("md5") if img_meta else None
    target_sizes = {
        v
        for key in ("hd_length", "length", "hevc_mid_size", "thumb_length")
        if img_meta and isinstance((v := img_meta.get(key)), int)
    }

    def _safe_diff(path: Path) -> float:
        try:
            return abs(path.stat().st_mtime - send_time)
        except OSError:
            return float("inf")

    def _search_pool(pool: list[Path]) -> tuple[Path | None, str]:
        if not pool:
            return None, ""
        # Strategy 1: O(1) header payload size match + cryptographic MD5 verification
        if target_sizes:
            size_hits = sorted(
                ((_safe_diff(p), p) for p in pool if peek_dat_payload_size(p) in target_sizes),
                key=lambda item: item[0],
            )
            fallback_hit: Path | None = None
            for _, candidate in size_hits:
                if target_md5 and not candidate.name.lower().endswith("_t.dat"):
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
                        if dec["orig_md5"] == target_md5:
                            return candidate, "exact_md5"
                    except Exception:
                        continue
                if fallback_hit is None:
                    fallback_hit = candidate
            if fallback_hit is not None:
                return fallback_hit, "exact_size"

        # Strategy 2: MD5 check against up to 20 closest-mtime non-thumb files
        if target_md5:
            near = sorted(pool, key=_safe_diff)[:20]
            for candidate in near:
                if candidate.name.lower().endswith("_t.dat"):
                    continue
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
                    if dec["orig_md5"] == target_md5:
                        return candidate, "exact_md5"
                except Exception:
                    continue
        return None, ""

    matched_file, match_method = _search_pool(month_files)

    # Cross-month download fallback when metadata is known (e.g., older image opened later)
    if matched_file is None and (target_sizes or target_md5):
        seen_month = {p.resolve() for p in month_files}
        other_months = [p for p in _get_all_files() if p.resolve() not in seen_month]
        matched_file, match_method = _search_pool(other_months)

    # Strategy 3: Closest file mtime within 15 minutes inside the message's month window
    if matched_file is None:
        if not month_files:
            raise RuntimeError(
                f"本地未找到该会话当月图片目录或缓存文件（msg/attach/{chat_hash}），可能尚未在电脑微信中下载该图。"
            )
        closest = min(month_files, key=_safe_diff)
        diff = _safe_diff(closest)
        if diff > TIMESTAMP_FALLBACK_WINDOW_SECONDS:
            raise RuntimeError(
                f"未找到与消息 #{local_id} 精确匹配的本地 .dat 图片（当月最近文件时间差 {int(diff)} 秒）。"
            )
        matched_file = closest
        match_method = f"timestamp_proximity_{int(diff)}s"

    stem = _dat_stem(matched_file.name)
    siblings = [
        p
        for p in matched_file.parent.glob("*.dat")
        if p.is_file() and _dat_stem(p.name) == stem and p.stat().st_size >= 16
    ]
    if not siblings:
        siblings = [matched_file]
    siblings.sort(key=lambda p: _dat_variant_rank(p.name, prefer)[0])
    chosen = siblings[0]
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
    return {
        "message_id": msg["message_id"],
        "local_id": local_id,
        "conversation_id": msg["conversation_id"],
        "conversation_name": msg["conversation_name"],
        "sender_id": msg["sender_id"],
        "sender_name": msg["sender_name"],
        "send_time": send_time,
        "send_time_iso_utc": msg["send_time_iso_utc"],
        "match_method": match_method,
        "variant": variant,
        "available_variants": [_dat_variant_rank(p.name, prefer)[1] for p in siblings],
        "source_dat": str(chosen),
        "orig_format": dec["orig_format"],
        "output_format": dec["output_format"],
        "orig_size": dec["orig_size"],
        "orig_md5": dec["orig_md5"],
        "encryption": dec["encryption"],
        "bytes": dec["bytes"],
    }


def _safe_dat_filename(src: Path, output_format: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", src.stem)[:64].strip("._") or "image"
    return f"{stem}.{output_format}"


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
        if not out_dir_arg:
            raise ValueError("解密模式必须指定全新的 --out-dir 输出目录")
        src = Path(dat_arg).resolve()
        if not src.is_file():
            raise FileNotFoundError(src)
        account_dir = (
            _normalize_account_dir(Path(account_dir_arg))
            if account_dir_arg
            else _infer_account_dir_from_dat(src)
        )
        out_dir = Path(out_dir_arg).absolute()
        protected = [src.parent]
        if account_dir is not None:
            protected.append(account_dir)
        _assert_safe_image_out_dir(protected, out_dir)

        out_dir.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.staging-", dir=out_dir.parent))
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
            _publish_staging(staging, out_dir)
        except BaseException as error:
            _publish_staging(staging, out_dir, error)
            raise
        finally:
            v2_key_box[0] = None

        final_path = out_dir / filename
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
            output_dir=str(out_dir),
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

    status, chat_hash, resolved_cid, resolved_name, records = _collect_conversation_images(
        directory,
        conversation,
        local_id=local_id,
        message_id=message_id,
        since=since,
        until=until,
        limit=limit,
    )

    account_dir = (
        _normalize_account_dir(Path(account_dir_arg))
        if account_dir_arg
        else _infer_account_dir_from_snapshot(directory)
    )

    if list_only:
        attach_present = bool(
            account_dir is not None
            and (account_dir / "msg" / "attach" / chat_hash).is_dir()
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

    if not out_dir_arg:
        raise ValueError("解密模式必须指定全新的 --out-dir 输出目录（仅列出图片请使用 --list）")
    if account_dir is None or not (account_dir / "msg" / "attach").is_dir():
        raise ValueError(
            "无法定位个人微信账号的 msg/attach 目录；请显式传入 --account-dir '<账号目录>'"
        )
    if not records:
        raise RuntimeError(f"会话 {resolved_name} 中未找到匹配的图片消息")

    out_dir = Path(out_dir_arg).absolute()
    _assert_safe_image_out_dir([directory, account_dir], out_dir)

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.staging-", dir=out_dir.parent))
    v2_key_box = [None]
    results: list[dict[str, object]] = []
    decrypted_count = 0
    failed_count = 0
    used_names: set[str] = set()

    try:
        with WindowsAesEcb() as aes:
            cng_ecb_self_test(aes)
            for msg in records:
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
                    used_names.add(filename)

                    payload = res.pop("bytes")
                    assert isinstance(payload, bytes)
                    with (staging / filename).open("xb") as stream:
                        stream.write(payload)
                    res["output_path"] = str(out_dir / filename)
                    res["output_bytes"] = len(payload)
                    res["success"] = True
                    results.append(res)
                    decrypted_count += 1
                except Exception as exc:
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

        _publish_staging(staging, out_dir)
    except BaseException as error:
        _publish_staging(staging, out_dir, error)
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
        output_dir=str(out_dir),
        images=results,
    )
    return 0 if all_ok else 1
