"""Synthetic regression tests for WeChat 4.x image decryption; no real account data."""
from __future__ import annotations

from argparse import Namespace
from contextlib import closing, contextmanager, redirect_stdout
import ctypes
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zlib

import wechat_images as img
import wechat_queries as q
import wecomcracker as wc


@contextmanager
def writable(path: Path):
    with closing(sqlite3.connect(path)) as connection:
        with connection:
            yield connection


def aes_ecb_encrypt(aes: img.WindowsAesEcb, key16: bytes, plaintext: bytes) -> bytes:
    """Synthetic test-only AES-128-ECB encryption via Windows CNG."""
    assert len(key16) == 16 and len(plaintext) % 16 == 0
    fn = wc.bcrypt.BCryptEncrypt
    fn.argtypes = wc.bcrypt.BCryptDecrypt.argtypes
    fn.restype = wc.bcrypt.BCryptDecrypt.restype

    key_handle = ctypes.c_void_p()
    key_object = ctypes.create_string_buffer(aes._key_object_length)
    key_material = ctypes.create_string_buffer(key16, 16)
    wc._check_ntstatus(
        wc.bcrypt.BCryptGenerateSymmetricKey(
            aes._algorithm,
            ctypes.byref(key_handle),
            key_object,
            aes._key_object_length,
            key_material,
            16,
            0,
        ),
        "test ecb key",
    )
    try:
        source = ctypes.create_string_buffer(plaintext, len(plaintext))
        output = ctypes.create_string_buffer(len(plaintext))
        written = wc.wt.ULONG()
        wc._check_ntstatus(
            fn(
                key_handle,
                source,
                len(plaintext),
                None,
                None,
                0,
                output,
                len(plaintext),
                ctypes.byref(written),
                0,
            ),
            "test ecb encrypt",
        )
        return output.raw[: written.value]
    finally:
        wc.bcrypt.BCryptDestroyKey(key_handle)


def pkcs7_pad(data: bytes) -> bytes:
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def build_v2_or_v1_dat(
    aes: img.WindowsAesEcb,
    plain: bytes,
    *,
    magic: bytes,
    key16: bytes,
    xor_byte: int,
    aes_size: int = 1024,
    xor_size: int = 64,
    add_pkcs7_padding: bool = True,
) -> bytes:
    actual_aes_size = min(aes_size, len(plain))
    remaining = len(plain) - actual_aes_size
    actual_xor_size = min(xor_size, remaining)
    aes_plain = plain[:actual_aes_size]
    raw_mid = plain[actual_aes_size : len(plain) - actual_xor_size] if actual_xor_size else plain[actual_aes_size:]
    xor_plain = plain[len(plain) - actual_xor_size :] if actual_xor_size else b""

    if actual_aes_size > 0:
        to_encrypt = pkcs7_pad(aes_plain) if add_pkcs7_padding else aes_plain
        aes_ct = aes_ecb_encrypt(aes, key16, to_encrypt)
    else:
        aes_ct = b""
    xor_ct = bytes(v ^ xor_byte for v in xor_plain)
    header = struct.pack("<6sIIB", magic, actual_aes_size, actual_xor_size, 1)
    return header + aes_ct + raw_mid + xor_ct


def _png_chunk(ctype: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def synthetic_png(size: int = 2048, seed: int = 2) -> bytes:
    """Build a structurally valid PNG (with valid CRC-32s) of exact ``size``."""
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr = _png_chunk(b"IHDR", ihdr_data)
    idat_raw = zlib.compress(b"\x00\x01\x02\x03")
    idat = _png_chunk(b"IDAT", idat_raw)
    iend = _png_chunk(b"IEND", b"")
    base_len = 8 + len(ihdr) + len(idat) + len(iend)
    if size <= base_len:
        return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend
    pad_len = max(1, size - base_len - 12)
    text_body = bytes((i * 17 + seed) % 251 for i in range(pad_len))
    extra = _png_chunk(b"tEXt", text_body)
    return b"\x89PNG\r\n\x1a\n" + ihdr + extra + idat + iend


def synthetic_jpeg(size: int = 2048, seed: int = 1) -> bytes:
    """Build a structurally valid JPEG (SOI + SOF0 + SOS + non-empty scan + EOI) of exact ``size``."""
    sof0 = b"\xff\xc0" + struct.pack(">HBHHBBBB", 11, 8, 1, 1, 1, 1, 0x11, 0)
    sos = b"\xff\xda" + struct.pack(">HBBBBBB", 8, 1, 1, 0, 0, 63, 0)
    eoi = b"\xff\xd9"
    base_len = 2 + len(sof0) + len(sos) + 4 + len(eoi)
    if size <= base_len:
        return b"\xff\xd8" + sof0 + sos + b"\x11\x22\x33\x44" + eoi
    scan_len = size - (2 + len(sof0) + len(sos) + len(eoi))
    scan = bytes(((i * 13 + seed) % 250) + 1 for i in range(scan_len))
    return b"\xff\xd8" + sof0 + sos + scan + eoi


def synthetic_gif(size: int = 512, seed: int = 3, *, trailing_nul: bool = False) -> bytes:
    """Build a structurally valid GIF89a with LSD, image data sub-block, and 0x3B trailer."""
    header = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x00, 0, 0)
    img_block = b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02\x02\x4c\x01\x00"
    trailer = b"\x3b\x00" if trailing_nul else b"\x3b"
    base_len = len(header) + len(img_block) + len(trailer)
    if size <= base_len:
        return header + img_block + trailer
    remaining = size - base_len - 3
    subs = bytearray()
    idx = 0
    while remaining > 1:
        chunk_len = min(200, remaining - 1)
        subs.append(chunk_len)
        subs.extend(bytes(((idx + j) * 7 + seed) % 251 for j in range(chunk_len)))
        idx += chunk_len
        remaining -= chunk_len + 1
    ext = b"\x21\xfe" + bytes(subs) + b"\x00"
    return header + ext + img_block + trailer


def synthetic_wxgf() -> bytes:
    header = b"wxgf" + b"\x00" * 12 + b"\x00\x00\x00\x01\x99\x99" + b"\x00" * 10
    alpha_stream = b"\x00\x00\x00\x01\x40\x01" + b"\x11" * 48
    rgb_stream = b"\x00\x00\x00\x01\x40\x01" + b"\x22" * 512
    return header + alpha_stream + rgb_stream


def manifest_with_dbs(db_dir: Path, source: str | Path) -> str:
    dbs = [{"relative_path": p.relative_to(db_dir).as_posix()} for p in sorted(db_dir.rglob("*.db"))]
    return json.dumps(
        {
            "format": "wechat-local-snapshot-v1",
            "source": str(source),
            "success": True,
            "failed": 0,
            "complete": True,
            "wal_processed": True,
            "databases": dbs,
        }
    )


class WeChatImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.aes = img.WindowsAesEcb()
        self.uin = "123456789"
        self.wxid = "wxid_synthetic001"
        self.account_folder = f"{self.wxid}_a1b2"
        self.v2_key = hashlib.md5((self.uin + self.wxid).encode("utf-8")).hexdigest()[:16].encode("ascii")
        self.v2_xor = int(self.uin) & 0xFF

    def tearDown(self) -> None:
        self.aes.close()

    def make_kvcomm(self, root: Path, uin: str | None = None) -> Path:
        kv_dir = root / "xwechat_appdata" / "net1" / "kvcomm"
        kv_dir.mkdir(parents=True, exist_ok=True)
        (kv_dir / f"key_{uin or self.uin}_001.statistic").write_bytes(b"synthetic")
        return root / "xwechat_appdata"

    def test_cng_aes128_ecb_self_test(self) -> None:
        img.cng_ecb_self_test(self.aes)

    def test_container_validation_rejects_all_six_corruptions_and_accepts_large_chunk_png(self) -> None:
        # 1. Valid containers pass, including a >4096-chunk valid PNG
        ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        idat_one = _png_chunk(b"IDAT", b"\x78")
        large_chunk_png = b"\x89PNG\r\n\x1a\n" + ihdr + (idat_one * 4200) + _png_chunk(b"IEND", b"")
        self.assertTrue(img.validate_image_container(large_chunk_png, "png"))
        self.assertTrue(img.validate_image_container(synthetic_jpeg(300), "jpg"))
        self.assertTrue(img.validate_image_container(synthetic_gif(300, trailing_nul=True), "gif"))
        self.assertTrue(img.validate_image_container(synthetic_wxgf(), "wxgf"))

        # 2. All six demonstrably corrupt structures must be rejected
        # (a) PNG with corrupted IDAT CRC
        bad_png = bytearray(synthetic_png(200))
        idat_idx = bad_png.find(b"IDAT")
        bad_png[idat_idx + 4] ^= 0xFF
        # (b) JPEG with SOS immediately followed by EOI (zero scan data)
        sof0 = b"\xff\xc0" + struct.pack(">HBHHBBBB", 11, 8, 1, 1, 1, 1, 0x11, 0)
        sos = b"\xff\xda" + struct.pack(">HBBBBBB", 8, 1, 1, 0, 0, 63, 0)
        jpg_empty_scan = b"\xff\xd8" + sof0 + sos + b"\xff\xd9"
        # (c) GIF with image block containing zero image-data sub-blocks
        gif_empty_img = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0, 0, 0) + b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02\x00\x3b"
        # (d) WebP with VP8X metadata chunk only (no image payload)
        webp_vp8x_only = b"RIFF" + struct.pack("<I", 22) + b"WEBP" + b"VP8X" + struct.pack("<I", 10) + bytes(10)
        # (e) BMP with bfOffBits pointing inside DIB header (no pixel data)
        bmp_bad_off = b"BM" + struct.pack("<III", 54, 0, 20) + struct.pack("<IiiHHIIIIII", 40, 1, 1, 1, 24, 0, 0, 0, 0, 0, 0)
        # (f) 16-byte WXGF ending with bare 6-byte VPS marker
        wxgf_bare = b"wxgf" + b"\x00" * 6 + b"\x00\x00\x00\x01\x40\x01"
        # (g) JPEG with SOS followed exclusively by restart markers/fill bytes + EOI (no scan data)
        jpg_restart_only = b"\xff\xd8" + sof0 + sos + b"\xff\xd0\xff\xd1\xff\xff\xd9"
        # (h) WebP with ANMF chunk containing 26 zero bytes and no nested VP8/VP8L frame payload
        webp_empty_anmf = b"RIFF" + struct.pack("<I", 38) + b"WEBP" + b"ANMF" + struct.pack("<I", 26) + bytes(26)
        # (i) 1920x1080 24-bit uncompressed BMP declaring only 1 byte of pixel data
        bmp_tiny_pixels = b"BM" + struct.pack("<III", 55, 0, 54) + struct.pack("<IiiHHIIIIII", 40, 1920, 1080, 1, 24, 0, 1, 0, 0, 0, 0) + b"\x00"
        # (j) JPEG with valid first scan followed by empty second SOS (restart/fill only)
        jpg_second_scan_empty = b"\xff\xd8" + sof0 + sos + b"\x11\x22\x33\x44" + sos + b"\xff\xd0\xff\xff\xd9"
        # (k) WebP with valid first ANMF frame followed by empty second ANMF frame
        valid_vp8_frame = bytes.fromhex(
            "d001009d012a0200020002003425a00274ba01f80003b000"
            "fef0e8f7ff20b96175c8d7ff203fe407fc80fff8f2000000"
        )
        anmf_good_payload = bytes(16) + b"VP8 " + struct.pack("<I", len(valid_vp8_frame)) + valid_vp8_frame
        anmf_empty_payload = bytes(26)
        anmf_chunks = b"ANMF" + struct.pack("<I", len(anmf_good_payload)) + anmf_good_payload + b"ANMF" + struct.pack("<I", len(anmf_empty_payload)) + anmf_empty_payload
        webp_second_anmf_empty = b"RIFF" + struct.pack("<I", 4 + len(anmf_chunks)) + b"WEBP" + anmf_chunks
        # (l) 1920x1080 32-bit BI_BITFIELDS (compression=3) BMP with masks and only 1 byte of pixel data
        bmp_bitfields_tiny = b"BM" + struct.pack("<III", 67, 0, 66) + struct.pack("<IiiHHIIIIII", 40, 1920, 1080, 1, 32, 3, 1, 0, 0, 0, 0) + struct.pack("<III", 0xFF0000, 0xFF00, 0xFF) + b"\x00"
        # (m) JPEG with empty SOS header (seg_len == 2, no component selectors) or SOS before SOF
        jpg_no_sos_hdr = b"\xff\xd8" + sof0 + b"\xff\xda\x00\x02\x01\xff\xd9"
        jpg_sos_before_sof = b"\xff\xd8" + sos + b"\x11\x22" + sof0 + b"\xff\xd9"
        # (n) BMP BI_RLE8 / BI_RLE4 truncated delta (`00 02`) and truncated absolute run (`00 04 11 22`)
        bmp_rle8_trunc_delta = b"BM" + struct.pack("<III", 56, 0, 54) + struct.pack("<IiiHHIIIIII", 40, 1920, 1080, 1, 8, 1, 2, 0, 0, 0, 0) + b"\x00\x02"
        bmp_rle8_trunc_abs = b"BM" + struct.pack("<III", 58, 0, 54) + struct.pack("<IiiHHIIIIII", 40, 1920, 1080, 1, 8, 1, 4, 0, 0, 0, 0) + b"\x00\x04\x11\x22"
        bmp_rle4_no_eob = b"BM" + struct.pack("<III", 56, 0, 54) + struct.pack("<IiiHHIIIIII", 40, 4, 2, 1, 4, 2, 2, 0, 0, 0, 0) + b"\x04\x12"
        # (o) WebP boundary violations & invalid VP8/VP8L headers (RFC 9649 §3.4 & RFC 6386 §9.1)
        vp8_ok = b"VP8 " + struct.pack("<I", len(valid_vp8_frame)) + valid_vp8_frame
        webp_trailing_junk = b"RIFF" + struct.pack("<I", 4 + len(vp8_ok) + 3) + b"WEBP" + vp8_ok + b"\x01\x02\x03"
        webp_extra_past_riff = b"RIFF" + struct.pack("<I", 4 + len(vp8_ok)) + b"WEBP" + vp8_ok + b"\xaa\xbb"
        webp_riff_plus_one = b"RIFF" + struct.pack("<I", 4 + len(vp8_ok) + 1) + b"WEBP" + vp8_ok
        vp8l_odd_unpadded = b"VP8L" + struct.pack("<I", 9) + b"\x2f" + bytes(8)
        webp_odd_missing_pad = b"RIFF" + struct.pack("<I", 4 + len(vp8l_odd_unpadded)) + b"WEBP" + vp8l_odd_unpadded
        anmf_odd_unpadded_payload = bytes(16) + vp8l_odd_unpadded
        webp_anmf_pad_overflow = (
            b"RIFF"
            + struct.pack("<I", 4 + 8 + len(anmf_odd_unpadded_payload) + 1)
            + b"WEBP"
            + b"ANMF"
            + struct.pack("<I", len(anmf_odd_unpadded_payload))
            + anmf_odd_unpadded_payload
            + b"\x00"
        )
        vp8l_zero_sig = b"VP8L" + struct.pack("<I", 8) + bytes(8)
        vp8l_bad_ver = b"VP8L" + struct.pack("<I", 8) + bytes.fromhex("2f00000020000000")
        webp_vp8l_zero_sig = b"RIFF" + struct.pack("<I", 4 + len(vp8l_zero_sig)) + b"WEBP" + vp8l_zero_sig
        webp_vp8l_bad_ver = b"RIFF" + struct.pack("<I", 4 + len(vp8l_bad_ver)) + b"WEBP" + vp8l_bad_ver
        anmf_bad_vp8l = bytes(16) + vp8l_bad_ver
        webp_anmf_bad_vp8l = b"RIFF" + struct.pack("<I", 4 + 8 + len(anmf_bad_vp8l)) + b"WEBP" + b"ANMF" + struct.pack("<I", len(anmf_bad_vp8l)) + anmf_bad_vp8l
        webp_vp8_zero_hdr = b"RIFF" + struct.pack("<I", 4 + 8 + 10) + b"WEBP" + b"VP8 " + struct.pack("<I", 10) + bytes(10)
        vp8_hdr_only = b"\x10\x00\x00\x9d\x01\x2a\x01\x00\x01\x00"  # 10-byte header with zero partition data
        webp_vp8_hdr_only = b"RIFF" + struct.pack("<I", 4 + 8 + 10) + b"WEBP" + b"VP8 " + struct.pack("<I", 10) + vp8_hdr_only
        vp8_trunc_part = b"\x00\x20\x00\x9d\x01\x2a\x01\x00\x01\x00"  # first_part_size=256 > remaining 0 bytes
        webp_vp8_trunc_part = b"RIFF" + struct.pack("<I", 4 + 8 + 10) + b"WEBP" + b"VP8 " + struct.pack("<I", 10) + vp8_trunc_part
        anmf_many_bad = (b"ANMF" + struct.pack("<I", len(anmf_good_payload)) + anmf_good_payload) * 1024 + (
            b"ANMF" + struct.pack("<I", len(anmf_empty_payload)) + anmf_empty_payload
        )
        webp_bad_chunk_1025 = b"RIFF" + struct.pack("<I", 4 + len(anmf_many_bad)) + b"WEBP" + anmf_many_bad

        for bad in (
            bytes(bad_png), jpg_empty_scan, gif_empty_img, webp_vp8x_only,
            bmp_bad_off, wxgf_bare, jpg_restart_only, webp_empty_anmf, bmp_tiny_pixels,
            jpg_second_scan_empty, webp_second_anmf_empty, bmp_bitfields_tiny,
            jpg_no_sos_hdr, jpg_sos_before_sof, bmp_rle8_trunc_delta, bmp_rle8_trunc_abs,
            bmp_rle4_no_eob, webp_trailing_junk, webp_extra_past_riff, webp_riff_plus_one,
            webp_odd_missing_pad, webp_anmf_pad_overflow, webp_vp8l_zero_sig,
            webp_vp8l_bad_ver, webp_anmf_bad_vp8l, webp_vp8_zero_hdr, webp_vp8_hdr_only,
            webp_vp8_trunc_part, webp_bad_chunk_1025,
        ):
            with self.assertRaisesRegex(RuntimeError, "不完整|损坏"):
                img.decrypt_dat_bytes(bad, self.aes, [None])

        # Valid 8-byte & properly padded odd 9-byte VP8L WebP + valid VP8 keyframe + RLE8/RLE4 BMPs pass
        webp_vp8l_8 = b"RIFF" + struct.pack("<I", 4 + 8 + 8) + b"WEBP" + b"VP8L" + struct.pack("<I", 8) + b"\x2f" + bytes(7)
        webp_vp8l_9_padded = b"RIFF" + struct.pack("<I", 4 + 8 + 10) + b"WEBP" + vp8l_odd_unpadded + b"\x00"
        webp_vp8_valid = b"RIFF" + struct.pack("<I", 4 + len(vp8_ok)) + b"WEBP" + vp8_ok
        self.assertTrue(img.validate_image_container(webp_vp8l_8, "webp"))
        self.assertTrue(img.validate_image_container(webp_vp8l_9_padded, "webp"))
        self.assertTrue(img.validate_image_container(webp_vp8_valid, "webp"))
        with patch.object(img, "MAX_CONTAINER_CHUNKS", 2):
            anmf_3 = (b"ANMF" + struct.pack("<I", len(anmf_good_payload)) + anmf_good_payload) * 3
            webp_over_cap = b"RIFF" + struct.pack("<I", 4 + len(anmf_3)) + b"WEBP" + anmf_3
            self.assertFalse(img.validate_image_container(webp_over_cap, "webp"))
        bmp_rle8_ok = (
            b"BM" + struct.pack("<III", 66, 0, 54)
            + struct.pack("<IiiHHIIIIII", 40, 4, 2, 1, 8, 1, 12, 0, 0, 0, 0)
            + b"\x04\x11\x00\x00\x00\x03\x22\x33\x44\x00\x00\x01"
        )
        bmp_rle4_ok = (
            b"BM" + struct.pack("<III", 58, 0, 54)
            + struct.pack("<IiiHHIIIIII", 40, 4, 1, 1, 4, 2, 4, 0, 0, 0, 0)
            + b"\x04\x12\x00\x01"
        )
        self.assertTrue(img.validate_image_container(bmp_rle8_ok, "bmp"))
        self.assertTrue(img.validate_image_container(bmp_rle4_ok, "bmp"))

    def test_extract_image_meta_redacts_secrets_handles_malformed_numbers_and_parent_tags(self) -> None:
        xml = (
            'wxid_sender:\n<msg><img aeskey="SECRET_AES_KEY" cdnthumbaeskey="SECRET_THUMB_KEY" '
            'cdnmidimgurl="https://example.test/?token=SECRET_TOK" '
            'md5="0123456789abcdef0123456789abcdef" length="43210" hdlength="123456" '
            'cdnthumblength="4567" hevc_mid_size="32100" '
            'cdnthumbwidth="120" cdnthumbheight="90" /></msg>'
        )
        meta = img.extract_image_meta(xml)
        self.assertEqual(meta["md5"], "0123456789abcdef0123456789abcdef")
        self.assertNotIn("SECRET_AES_KEY", json.dumps(meta))
        self.assertIsNone(img.extract_image_meta('<!DOCTYPE foo><msg><img md5="0123456789abcdef0123456789abcdef"/></msg>'))

        weird_xml = (
            '<msg><img md5="0123456789abcdef0123456789abcdef" '
            'length="\u00b2" hdlength="' + ("9" * 4305) + '" cdnthumblength="512" /></msg>'
        )
        self.assertEqual(img.extract_image_meta(weird_xml), {"md5": "0123456789abcdef0123456789abcdef", "thumb_length": 512})

        broken_xml = '<msg md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" length="999"'
        self.assertEqual(img.extract_image_meta(broken_xml)["md5"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

        # Quote-aware malformed XML ignores hyphenated data-md5, quoted-inside-value md5,
        # XML comments, CDATA, and parent attributes; fails closed on conflicts, invalid
        # truncated tags, per-tag cross-merge, or whitespace-padded oversize tags.
        hyphen_xml = '<img data-md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" title=\'md5="cccccccccccccccccccccccccccccccc"\' md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" length="1600"'
        self.assertEqual(img.extract_image_meta(hyphen_xml), {"md5": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "length": 1600})
        conflict_norm = '<msg><img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" MD5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" length="1600"/></msg>'
        conflict_broken = '<img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" MD5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" length="1600"'
        self.assertEqual(img._extract_image_meta_with_status(conflict_norm), (None, True, True))
        self.assertEqual(img._extract_image_meta_with_status(conflict_broken), (None, True, True))

        comment_fake = '<msg>a & b<!-- <img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/> --><img length="1600"/></msg>'
        self.assertEqual(img._extract_image_meta_with_status(comment_fake), ({"length": 1600}, False, False))
        comment_unclosed_img = '<msg><!-- <img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/> --><img length="1600"'
        self.assertEqual(img._extract_image_meta_with_status(comment_unclosed_img), (None, True, True))
        parent_attr_fake = '<msg title=\'<img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>\'>a & b<img length="1600"/></msg>'
        self.assertEqual(img._extract_image_meta_with_status(parent_attr_fake), ({"length": 1600}, False, False))
        # Valid XML declarations, comments, and PIs before <msg> remain accepted in both Expat & fallback
        for valid_prolog in (
            '<?xml version="1.0" encoding="utf-8"?><!-- ok --><msg><img length="800"/></msg>',
            '<?xml version="1.0"?><!-- ok --><msg>a & b<img length="800"/></msg>',
            'wxid_sender:\n<?xml version="1.0"?><msg><img length="800"/></msg>',
        ):
            self.assertEqual(img._extract_image_meta_with_status(valid_prolog), ({"length": 800}, False, False))
        # Truncated XML, pre-root garbage/CDATA, quoted/nested <img>, and trailing junk all fail closed
        for bad_xml in (
            "\ufeff<msg><im",
            "  \ufeff<msg><im",
            "bob:\n\ufeff<msg><im",
            "bob:\r\n\ufeff<msg><im",
            "bob:\n \ufeff<msg><im",
            "<msg>",
            "<msg><x/>",
            '<msg><img length="2048"/></wrong>',
            '<msg><img length="2048"/></MSG>',
            '<msg><img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" length="1600"/></msg><img hdlength="2600"/>',
            '<msg><img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" length="1600"/></msg>trailing',
            'junk<msg><img length="800"/></msg>',
            'junk<msg>a & b<img length="800"/></msg>',
            'junk<msg><im',
            'img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>',
            'img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" length="1600">',
            'img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" length="1600"',
            'md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
            ' ',
            '\ufeff',
            '   \r\n\ufeff  ',
            '[a][b]',
            '[\x00]',
            'img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" url="http:\n<msg><img length="800"/></msg>',
            'img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/><quote><img length="1600"/></quote>',
            '<![CDATA[junk]]><msg><img length="800"/></msg>',
            '<!-- ok -->junk<msg><img length="800"/></msg>',
            '<msg><quote><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></quote></msg>',
            '<msg>a & b<quote><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></quote></msg>',
            '<quote><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></quote>',
        ):
            self.assertEqual(img._extract_image_meta_with_status(bad_xml), (None, True, True), f"must reject {bad_xml!r}")
        for benign_non_xml in ("[image]", "[图片]", "wxid_sender:\n[image]", "wxid_sender:\r\n[图片]"):
            self.assertEqual(img._extract_image_meta_with_status(benign_non_xml), (None, False, False))
        bom_cdata = '\ufeff<msg><![CDATA[user:\n<img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>]]></msg>'
        self.assertIsNone(img.extract_image_meta(bom_cdata))
        self.assertEqual(img._extract_image_meta_with_status(bom_cdata), (None, True, True))
        for unrecognized_xml in (
            '<msg xmlns:m="urn:test"><m:img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></msg>',
            '<msg>&lt;img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/&gt;</msg>',
            '<msg><other/></msg>',
            '<msg><img/></msg>',
        ):
            self.assertEqual(img._extract_image_meta_with_status(unrecognized_xml), (None, True, True))
        # Duplicate identifying attributes on single <img> vs ambiguous multi-<img> elements (e.g. quoted <img>)
        dup_multi = '<msg><img md5="" length="1600"/><img md5="   "/></msg>'
        dup_single = '<msg><img md5="" MD5="   " length="1600"/></msg>'
        multi_quoted = '<msg><img length="1600"/><quote><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></quote></msg>'
        multi_quoted_broken = '<msg>a & b<img length="1600"/><quote><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></quote></msg>'
        self.assertEqual(img._extract_image_meta_with_status(dup_multi), (None, True, True))
        self.assertEqual(img._extract_image_meta_with_status(multi_quoted), (None, True, True))
        self.assertEqual(img._extract_image_meta_with_status(multi_quoted_broken), (None, True, True))
        self.assertEqual(img._extract_image_meta_with_status(dup_single), ({"length": 1600}, False, True))
        oversize_tag = '<img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" filler="' + ("x" * 16400) + '" MD5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"'
        self.assertEqual(img._extract_image_meta_with_status(oversize_tag), (None, True, True))
        too_many_imgs = "<msg>" + ('<img length="100"/>' * 16) + '<img length="200"/>'
        self.assertEqual(img._extract_image_meta_with_status(too_many_imgs), (None, True, True))
        for bad_trunc in (
            '<img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/><img length="1600"',
            '<img md5="" length="1600"',
            '<img md5="bad" length="1600"',
            '<parent><img length="1600"' + (" " * 16385) + "/>",
        ):
            self.assertEqual(img._extract_image_meta_with_status(bad_trunc), (None, True, True))

        # Prohibited XML declarations without <img still return rejected/unresolved
        self.assertEqual(img._extract_image_meta_with_status("<!DOCTYPE msg><msg/>"), (None, True, True))
        self.assertEqual(img._extract_image_meta_with_status('<!ENTITY a "b">'), (None, True, True))

        # Nonempty invalid 31-hex md5 & whitespace-only identifying attrs mark incomplete=True
        self.assertEqual(
            img._extract_image_meta_with_status('<msg><img md5="0123456789abcdef0123456789abcde" length="1600"/></msg>'),
            ({"length": 1600}, False, True),
        )
        self.assertEqual(
            img._extract_image_meta_with_status('<msg><img md5="   " length="1600"/></msg>'),
            ({"length": 1600}, False, True),
        )
        self.assertEqual(
            img._extract_image_meta_with_status('<msg><img length="   " hdlength="2600"/></msg>'),
            ({"hd_length": 2600}, False, True),
        )
        # Comment containing quote/credential text does not erase subsequent <img .../>
        self.assertEqual(
            img._extract_image_meta_with_status('<msg><!-- key=" --><img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></msg>'),
            ({"md5": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, False, False),
        )
        # Truncated XML without complete <img fails closed
        self.assertEqual(img._extract_image_meta_with_status("<msg><im"), (None, True, True))

        # Streaming Expat parser & fallback scanner both bound elements/attrs and avoid amplification
        import tracemalloc
        ns_uri = "http://example.invalid/" + ("n" * 4000)
        ns_xml = (
            f'<msg xmlns:p="{ns_uri}">'
            + "".join(f"<p:e{i}/>" for i in range(2000))
            + '<img md5="0123456789abcdef0123456789abcdef" length="1600"/></msg>'
        )
        tracemalloc.start()
        try:
            ns_res = img._extract_image_meta_with_status(ns_xml)
            _, peak_ns = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(ns_res, ({"md5": "0123456789abcdef0123456789abcdef", "length": 1600}, False, False))
        self.assertLess(peak_ns, 2 * 1024 * 1024)
        too_many_elems = "<msg>" + ("<a/>" * (img.MAX_XML_ELEMENTS + 5)) + '<img length="1600"/></msg>'
        too_many_fallback = "<msg>name & text" + ("<x/>" * (img.MAX_XML_ELEMENTS + 1)) + '<img length="1600"/></msg>'
        self.assertEqual(img._extract_image_meta_with_status(too_many_elems), (None, True, True))
        self.assertEqual(img._extract_image_meta_with_status(too_many_fallback), (None, True, True))

        # Concatenated empty zstd frames hit MAX_IMAGE_ZSTD_FRAMES cleanly without quadratic copies
        from compression import zstd
        empty_frame = zstd.compress(b"")
        many_frames = empty_frame * 200
        self.assertEqual(img._decode_image_content(many_frames), ("", "zstd_unresolved", False))

    def test_v2_v1_padding_corruption_zero_aes_and_trailing_nul_gif(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root)
            account_dir = root / self.account_folder
            account_dir.mkdir()

            jpg = synthetic_jpeg(2200, seed=7)
            v2_jpg = build_v2_or_v1_dat(self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            self.assertEqual(img.decrypt_dat_bytes(v2_jpg, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"], jpg)

            png_body = synthetic_png(2000, seed=19)
            v2_unpadded = build_v2_or_v1_dat(
                self.aes, png_body, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor,
                aes_size=1024, xor_size=64, add_pkcs7_padding=False,
            )
            self.assertEqual(img.decrypt_dat_bytes(v2_unpadded, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"], png_body)

            # Corrupt mandatory PKCS#7 padding rejected
            v1_bad_pad = bytearray(
                build_v2_or_v1_dat(
                    self.aes, png_body, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A,
                    aes_size=1010, xor_size=64, add_pkcs7_padding=True,
                )
            )
            v1_bad_pad[15 + 1023] ^= 0xFF
            with self.assertRaisesRegex(RuntimeError, "填充校验失败"):
                img.decrypt_dat_bytes(bytes(v1_bad_pad), self.aes, [None])

            # V1 & V2 GIFs ending in trailing NUL (\x3b\x00) round-trip intact
            gif_nul = synthetic_gif(1400, seed=29, trailing_nul=True)
            v2_gif = build_v2_or_v1_dat(self.aes, gif_nul, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            v1_gif = build_v2_or_v1_dat(self.aes, gif_nul, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A)
            self.assertEqual(img.decrypt_dat_bytes(v2_gif, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"], gif_nul)
            self.assertEqual(img.decrypt_dat_bytes(v1_gif, self.aes, [None])["bytes"], gif_nul)

            # aes_size == 0, xor_size == 0, legacy XOR
            v2_zero_aes = build_v2_or_v1_dat(self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=0x3C, aes_size=0, xor_size=len(jpg))
            v2_zero_xor = build_v2_or_v1_dat(self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor, aes_size=1024, xor_size=0)
            self.assertEqual(img.decrypt_dat_bytes(v2_zero_aes, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"], jpg)
            self.assertEqual(img.decrypt_dat_bytes(v2_zero_xor, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"], jpg)
            self.assertEqual(img.decrypt_dat_bytes(bytes(v ^ 0xA7 for v in jpg), self.aes, [None])["bytes"], jpg)

            # Zero-AES partial-tail BMP cannot independently verify XOR byte -> must fail closed (not corrupt pixels!)
            bmp_1x1 = (
                b"BM" + struct.pack("<III", 58, 0, 54)
                + struct.pack("<IiiHHIIIIII", 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0)
                + b"\x00\x00\xff\x00"
            )
            v2_zero_aes_bmp = build_v2_or_v1_dat(
                self.aes, bmp_1x1, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=0x04, aes_size=0, xor_size=4
            )
            with self.assertRaisesRegex(RuntimeError, "无法推断"):
                img.decrypt_dat_bytes(v2_zero_aes_bmp, self.aes, [(self.v2_key, self.v2_xor)], account_dir=account_dir, kvcomm_dir=kvcomm)

    def test_v2_failure_never_leaks_uin_or_key_and_kvcomm_rejects_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root, uin="987654321")
            wrong_account = root / "wxid_other999_beef"
            wrong_account.mkdir()
            v2_jpg = build_v2_or_v1_dat(self.aes, synthetic_jpeg(), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            with self.assertRaises(RuntimeError) as caught:
                img.decrypt_dat_bytes(v2_jpg, self.aes, [None], account_dir=wrong_account, kvcomm_dir=kvcomm)
            msg = str(caught.exception)
            self.assertNotIn("987654321", msg)
            self.assertNotIn(self.v2_key.decode("ascii"), msg)
            self.assertNotIn("wxid_other999", msg)

            # Junction inside kvcomm root must NOT be followed
            outside = root / "outside_kv"
            outside.mkdir()
            (outside / "key_444444_1.statistic").write_bytes(b"outside")
            junc_net = kvcomm / "net_junc"
            junc_net.mkdir()
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_net / "kvcomm"), str(outside)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk.returncode, 0)
            found = img.kvcomm_stat_files(kvcomm)
            self.assertTrue(all("444444" not in p.name for p in found))

            # Kvcomm discovery is bounded cleanly by MAX_KVCOMM_STAT_FILES / MAX_KVCOMM_SCAN_ENTRIES
            flood_kv = root / "flood_kv"
            flood_kv.mkdir()
            for i in range(80):
                (flood_kv / f"key_{100000 + i}_0.statistic").write_bytes(b"x")
            with patch.object(img, "MAX_KVCOMM_STAT_FILES", 10):
                self.assertLessEqual(len(img.kvcomm_stat_files(flood_kv)), 10)

    def test_resolve_ffmpeg_rejects_cwd_network_and_reparse_redirection(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            decoy_cwd = root / "untrusted_cwd"
            decoy_cwd.mkdir()
            (decoy_cwd / "ffmpeg.exe").write_bytes(b"decoy")
            trusted_bin = root / "trusted_bin"
            trusted_bin.mkdir()
            real_exe = trusted_bin / "ffmpeg.exe"
            real_exe.write_bytes(b"real")

            # Junctioned PATH directory must be rejected
            junc_bin = root / "junc_bin"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_bin), str(trusted_bin)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk.returncode, 0)

            orig_cwd = os.getcwd()
            try:
                os.chdir(decoy_cwd)
                with patch.dict(
                    os.environ,
                    {"PATH": os.pathsep.join([".", "rel", r"\Tools", str(decoy_cwd), str(junc_bin), r"\/server\share"])},
                ):
                    self.assertIsNone(img.resolve_ffmpeg())
                with patch.dict(os.environ, {"PATH": str(trusted_bin)}), \
                     patch.object(wc.kernel32, "GetDriveTypeW", return_value=4):
                    self.assertIsNone(img.resolve_ffmpeg())

                # Symlink on candidate ONLY (not PATH dir!) pointing to UNC or chained link must invoke readlink & reject
                orig_is_reparse = wc._is_reparse_path
                readlink_calls = [0]

                def only_exe_is_reparse(p: Path) -> bool:
                    if p.name.lower() == "ffmpeg.exe":
                        return True
                    return orig_is_reparse(p)

                def fake_readlink_unc(p):
                    readlink_calls[0] += 1
                    return r"\\evil.invalid\share\ffmpeg.exe"

                with patch.dict(os.environ, {"PATH": str(trusted_bin)}), \
                     patch.object(wc, "_is_reparse_path", side_effect=only_exe_is_reparse), \
                     patch.object(os, "readlink", side_effect=fake_readlink_unc):
                    self.assertIsNone(img.resolve_ffmpeg())
                self.assertGreaterEqual(readlink_calls[0], 1)

                # Ancestor CWD (like %USERPROFILE% with WinGet/Scoop under it, or C:\) MUST still resolve trusted_bin!
                os.chdir(root)
                with patch.dict(os.environ, {"PATH": str(trusted_bin)}):
                    self.assertEqual(img.resolve_ffmpeg(), str(real_exe))

                # PermissionError on an earlier PATH entry skips it cleanly instead of crashing doctor/resolve_ffmpeg
                denied_bin = root / "denied_path_bin"
                denied_bin.mkdir()
                orig_lstat_ff = os.lstat

                def deny_first_path(p, *a, **kw):
                    if Path(p) == denied_bin:
                        raise PermissionError(13, "Access is denied", str(p))
                    return orig_lstat_ff(p, *a, **kw)

                with patch.dict(os.environ, {"PATH": os.pathsep.join([str(denied_bin), str(trusted_bin)])}), \
                     patch.object(os, "lstat", side_effect=deny_first_path):
                    self.assertEqual(img.resolve_ffmpeg(), str(real_exe))
            finally:
                os.chdir(orig_cwd)

    def test_wxgf_caps_startup_cleanup_fail_closed_job_and_real_subprocess_deadlines(self) -> None:
        flooded = b"wxgf" + (b"\x00\x00\x00\x01\x40\x01\xAA" * (img.MAX_WXGF_VPS_MARKERS + 5))
        with self.assertRaisesRegex(RuntimeError, "过多"):
            img.extract_wxgf_hevc_segments(flooded)

        # Startup failure (timer.start raises) MUST still kill process, terminate job, and close handle
        killed = [False]
        terminated = [False]
        closed = [False]

        class FakeProc:
            _handle = 12345
            pid = 99999

            def __init__(self, *a, **kw):
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO()
                self.stderr = io.BytesIO()
                self.returncode = 0

            def kill(self):
                killed[0] = True

            def wait(self, timeout=None):
                return 0

        with patch.object(img.subprocess, "Popen", FakeProc), \
             patch.object(img, "_attach_process_job", return_value=777), \
             patch.object(img, "_resume_process_threads", return_value=True), \
             patch.object(wc.kernel32, "TerminateJobObject", side_effect=lambda *a: terminated.__setitem__(0, True) or 1), \
             patch.object(wc.kernel32, "CloseHandle", side_effect=lambda *a: closed.__setitem__(0, True) or 1), \
             patch.object(img.threading.Timer, "start", side_effect=RuntimeError("can't start new thread")):
            with self.assertRaisesRegex(RuntimeError, "can't start new thread"):
                img._run_ffmpeg_bounded("ffmpeg.exe", b"hevc", timeout=1.0)
        self.assertTrue(killed[0] and terminated[0] and closed[0])

        def run_python_helper(code: str, *, max_bytes: int = 100_000, timeout: float = 0.45):
            orig_popen = img.subprocess.Popen

            def patched_popen(cmd, **kwargs):
                return orig_popen([sys.executable, "-c", code], **kwargs)

            t0 = time.monotonic()
            with patch.object(img.subprocess, "Popen", side_effect=patched_popen):
                res = img._run_ffmpeg_bounded("ignored", b"x", max_output_bytes=max_bytes, timeout=timeout)
            return res, time.monotonic() - t0

        # Descendant retains STDERR after stdout closes and parent exits -> deadline honored
        (_, _, _, oversized_err, timed_out_err), dt_err = run_python_helper(
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'], stdout=subprocess.DEVNULL); sys.stdout.close(); sys.exit(0)",
            timeout=0.45,
        )
        self.assertTrue(timed_out_err and not oversized_err and dt_err < 4.0)

        # Fail-closed when Job Object assignment fails on a real Windows process
        with patch.object(img, "_attach_process_job", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Job Object"):
                run_python_helper("import time; time.sleep(5)", timeout=1.0)

        # Oversized stdout killed mid-stream
        (_, out_c, _, oversized_c, timed_out_c), dt_c = run_python_helper(
            "import sys; chunk = b'A' * 65536\nwhile True:\n try: sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n except OSError: break",
            max_bytes=120_000,
            timeout=6.0,
        )
        self.assertTrue(oversized_c and not timed_out_c and len(out_c) <= 120_000 and dt_c < 5.0)

    def test_output_safety_relative_cli_paths_missing_db_storage_and_direct_mode(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root)
            account_a = root / self.account_folder
            account_b = root / "wxid_other002_beef"
            account_b.mkdir()
            chat_hash = hashlib.md5(b"alice").hexdigest()
            img_dir = account_a / "msg" / "attach" / chat_hash / "2026-12" / "Img"
            img_dir.mkdir(parents=True)

            jpg = synthetic_jpeg(1600, seed=5)
            dat_file = img_dir / "deadbeef00112233.dat"
            dat_file.write_bytes(build_v2_or_v1_dat(self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))

            # 1. Extended-length, mixed-slash UNC, mapped remote drive, live & dangling junctions rejected
            with self.assertRaises(ValueError):
                wc.assert_safe_output(account_a, Path("\\\\?\\" + str(root / "ext_out")))
            with self.assertRaises(ValueError):
                wc.assert_safe_output(account_a, Path(r"\/server\share\out"))
            with patch.object(wc.kernel32, "GetDriveTypeW", return_value=4):
                with self.assertRaises(ValueError):
                    wc.assert_safe_output(account_a, root / "remote_out")
            orig_lstat_out = os.lstat

            def deny_out_ancestor(path, *a, **kw):
                if Path(path) == root:
                    raise PermissionError(13, "Access is denied", str(path))
                return orig_lstat_out(path, *a, **kw)

            with patch.object(os, "lstat", side_effect=deny_out_ancestor):
                with self.assertRaises(ValueError):
                    wc.assert_safe_output(account_a, root / "perm_denied_out")

            # Junction traversal via .. (safe\..\junc\out, missing\..\junc\out, junc\..\safe\out, ..\junc\out) rejected
            safe_sub = root / "safe_sub"
            safe_sub.mkdir()
            junc_target = root / "junc_target"
            junc_target.mkdir()
            junc_dir = root / "junc_out"
            mk_j = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_dir), str(junc_target)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk_j.returncode, 0)
            for sneaky in (
                junc_dir / "out",
                safe_sub / ".." / "junc_out" / "out",
                root / "missing_dir_xyz" / ".." / "junc_out" / "out",
                junc_dir / ".." / "safe_sub" / "out",
            ):
                self.assertTrue(wc._has_reparse_component(sneaky), f"must detect junction in {sneaky}")
                with self.assertRaises(ValueError):
                    wc.assert_safe_output(account_a, sneaky)
            orig_cwd_j = os.getcwd()
            try:
                os.chdir(safe_sub)
                with self.assertRaises(ValueError):
                    wc.assert_safe_output(account_a, Path("..\\junc_out\\rel_out"))
            finally:
                os.chdir(orig_cwd_j)
            self.assertFalse(os.path.isreserved(img._safe_dat_filename(Path("_CON.dat"), "jpg")))

            # 2. Relative local CLI paths for --dat, --account-dir, --kvcomm-dir, --out-dir succeed!
            orig_cwd = os.getcwd()
            try:
                os.chdir(root)
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = img.dispatch(
                        Namespace(
                            dat=str(dat_file.relative_to(root)),
                            decrypted_dir=None,
                            account_dir=str(account_a.relative_to(root)),
                            kvcomm_dir=str(kvcomm.relative_to(root)),
                            out_dir="rel_out",
                        )
                    )
                self.assertEqual(rc, 0)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(Path(payload["images"][0]["output_path"]).read_bytes(), jpg)
            finally:
                os.chdir(orig_cwd)

            # 3. Direct-mode explicit --account-dir override still protects inferred source account A
            with self.assertRaises(ValueError):
                img.dispatch(
                    Namespace(
                        dat=str(dat_file),
                        decrypted_dir=None,
                        account_dir=str(account_b),
                        out_dir=str(account_a / "escape_out"),
                        kvcomm_dir=str(kvcomm),
                    )
                )

            # 4. Snapshot manifest with deleted db_storage OR extended-length \\?\ path STILL protects Account A root
            snap = root / "snap_missing_src"
            db = snap / "db"
            for folder in ("contact", "session", "message"):
                (db / folder).mkdir(parents=True)
            with writable(db / "contact/contact.db") as c:
                c.execute("CREATE TABLE contact(username,nick_name,remark)")
            with writable(db / "session/session.db") as c:
                c.execute("CREATE TABLE SessionTable(username)")
            table = "Msg_" + chat_hash
            with writable(db / "message/message_0.db") as c:
                c.execute("CREATE TABLE Name2Id(user_name)")
                c.execute("INSERT INTO Name2Id VALUES('alice')")
                c.execute(f"CREATE TABLE {table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)")
                c.execute(f"INSERT INTO {table} VALUES(1,100,1,1765792800,1,3,?,NULL)", ('<msg><img md5="0123456789abcdef0123456789abcdef"/></msg>',))
            (account_b / "msg" / "attach").mkdir(parents=True)
            for src_variant in (account_a / "db_storage", Path("\\\\?\\" + str(account_a / "db_storage"))):
                (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, src_variant), encoding="utf-8")
                self.assertEqual(img._manifest_account_roots_for_protection(snap), [account_a])
                with self.assertRaisesRegex(ValueError, "分离|祖先"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap),
                            conversation_id="alice",
                            local_id=1,
                            list_only=False,
                            dat=None,
                            account_dir=str(account_b),
                            out_dir=str(account_a / "protected_leak"),
                            kvcomm_dir=str(kvcomm),
                        )
                    )

            # 5. If manifest original account root OR db_storage leaf is a junction, explicit
            #    --account-dir override MUST STILL protect the resolved target; missing/empty
            #    manifest source or a disappearing snapshot db junction MUST fail closed on export
            #    while keeping --list working.
            moved_account = root / "moved_account"
            moved_db_storage = moved_account / "db_storage"
            moved_db_storage.mkdir(parents=True)
            junc_orig = root / "junc_orig_account"
            mk_orig_j = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_orig), str(moved_account)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk_orig_j.returncode, 0)
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, junc_orig / "db_storage"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "分离|祖先"):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=1,
                        list_only=False,
                        dat=None,
                        account_dir=str(account_b),
                        out_dir=str(moved_account / "leaked_out"),
                        kvcomm_dir=str(kvcomm),
                    )
                )

            # 5b. Ordinary original account dir with junctioned db_storage leaf -> moved_account\db_storage
            ord_orig = root / "ordinary_orig_account"
            ord_orig.mkdir()
            mk_leaf_j = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(ord_orig / "db_storage"), str(moved_db_storage)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk_leaf_j.returncode, 0)
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, ord_orig / "db_storage"), encoding="utf-8")
            leaf_roots = img._manifest_account_roots_for_protection(snap)
            self.assertIn(moved_db_storage, leaf_roots)
            self.assertIn(moved_account, leaf_roots)
            for bad_target in (moved_db_storage / "export", moved_account / "export"):
                with self.assertRaisesRegex(ValueError, "分离|祖先"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap),
                            conversation_id="alice",
                            local_id=1,
                            list_only=False,
                            dat=None,
                            account_dir=str(account_b),
                            out_dir=str(bad_target),
                            kvcomm_dir=str(kvcomm),
                        )
                    )

            # 5c. Missing/null/empty manifest source fails closed for export while --list still works
            base_manifest = json.loads(manifest_with_dbs(db, account_a / "db_storage"))
            for bad_src_manifest in (
                {k: v for k, v in base_manifest.items() if k != "source"},
                {**base_manifest, "source": None},
                {**base_manifest, "source": ""},
                {**base_manifest, "source": "   "},
            ):
                (snap / "snapshot_manifest.json").write_text(json.dumps(bad_src_manifest), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "源目录"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap),
                            conversation_id="alice",
                            local_id=1,
                            list_only=False,
                            dat=None,
                            account_dir=str(account_b),
                            out_dir=str(root / "bad_src_out"),
                            kvcomm_dir=str(kvcomm),
                        )
                    )
                list_buf_empty_src = io.StringIO()
                with redirect_stdout(list_buf_empty_src):
                    rc_l = q.dispatch(Namespace(command="image", decrypted_dir=str(snap), conversation_id="alice", list_only=True, limit=1))
                self.assertEqual(rc_l, 0)

            # 5c2. Manifest source pointing to a regular file or non-directory ancestor fails closed
            dummy_file = root / "not_a_dir.txt"
            dummy_file.write_text("file", encoding="utf-8")
            file_db_parent = root / "acc_with_file_leaf"
            file_db_parent.mkdir()
            (file_db_parent / "db_storage").write_text("file", encoding="utf-8")
            for file_src in (
                dummy_file,
                dummy_file / "db_storage",
                dummy_file / "sub" / "db_storage",
                dummy_file / ".." / account_a.name / "db_storage",
                dummy_file / ".." / junc_orig.name / "db_storage",
                file_db_parent / "db_storage",
            ):
                (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, file_src), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "非目录"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap),
                            conversation_id="alice",
                            local_id=1,
                            list_only=False,
                            dat=None,
                            account_dir=str(account_b),
                            out_dir=str(root / "file_src_out"),
                            kvcomm_dir=str(kvcomm),
                        )
                    )

            # 5c3. Drive-less rooted manifest source, large legitimate multi-thousand-table manifest (>1 MiB),
            #      and oversized manifest (>MAX_MANIFEST_BYTES)
            (snap / "snapshot_manifest.json").write_text(
                manifest_with_dbs(db, r"\Users\alice\db_storage"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "源目录路径"):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=1,
                        list_only=False,
                        dat=None,
                        account_dir=str(account_b),
                        out_dir=str(root / "driveless_out"),
                        kvcomm_dir=str(kvcomm),
                    )
                )
            large_tables = [
                {
                    "name": f"Msg_{i:032x}",
                    "sql": (
                        f"CREATE TABLE Msg_{i:032x}(local_id INTEGER,server_id INTEGER,"
                        "real_sender_id INTEGER,create_time INTEGER,sort_seq INTEGER,"
                        "local_type INTEGER,message_content TEXT,compress_content BLOB)"
                    ),
                }
                for i in range(5000)
            ]
            large_manifest = json.loads(json.dumps(base_manifest))
            large_manifest["databases"][0]["tables"] = large_tables
            large_manifest_bytes = json.dumps(large_manifest, ensure_ascii=False, indent=2).encode("utf-8")
            self.assertGreater(len(large_manifest_bytes), 1 * 1024 * 1024)
            (snap / "snapshot_manifest.json").write_bytes(large_manifest_bytes)
            self.assertTrue(q.snapshot_status(snap)["complete"])
            self.assertEqual(len(img._collect_conversation_images(snap, "alice", local_id=1, limit=1)[4]), 1)
            with patch.object(q, "MAX_MANIFEST_BYTES", 128 * 1024):
                with self.assertRaisesRegex(ValueError, "超过大小上限"):
                    q.load_snapshot_manifest(snap)
                with self.assertRaisesRegex(ValueError, "超过大小上限"):
                    img._collect_conversation_images(snap, "alice", local_id=1, limit=1)

            # 5d. Disappearing snapshot db junction between collection and staging fails closed
            snap_j = root / "snap_junc_db"
            snap_j.mkdir()
            phys_db = root / "physical_snap_db"
            phys_db.mkdir()
            for folder in ("contact", "session", "message"):
                (phys_db / folder).mkdir()
            for rel_db in ("contact/contact.db", "session/session.db", "message/message_0.db"):
                (phys_db / rel_db).write_bytes((db / rel_db).read_bytes())
            mk_snap_j = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(snap_j / "db"), str(phys_db)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk_snap_j.returncode, 0)
            (snap_j / "snapshot_manifest.json").write_text(manifest_with_dbs(phys_db, account_a / "db_storage"), encoding="utf-8")
            orig_collect_imgs = img._collect_conversation_images

            def remove_db_junc_after_collect(*a, **kw):
                out_res = orig_collect_imgs(*a, **kw)
                (snap_j / "db").rmdir()
                return out_res

            with patch.object(img, "_collect_conversation_images", side_effect=remove_db_junc_after_collect):
                with self.assertRaisesRegex(ValueError, "快照 db 目录"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap_j),
                            conversation_id="alice",
                            local_id=1,
                            list_only=False,
                            dat=None,
                            account_dir=str(account_b),
                            out_dir=str(phys_db / "escaped_out"),
                            kvcomm_dir=str(kvcomm),
                        )
                    )

    def test_matching_integrity_budgets_ambiguity_ties_and_end_to_end_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root)
            account_dir = root / self.account_folder
            source_db = account_dir / "db_storage"
            source_db.mkdir(parents=True)

            user = "alice"
            chat_hash = hashlib.md5(user.encode("utf-8")).hexdigest()
            send_time = int(datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc).timestamp())
            ym = datetime.fromtimestamp(send_time, timezone.utc).astimezone().strftime("%Y-%m")
            img_dir = account_dir / "msg" / "attach" / chat_hash / ym / "Img"
            img_dir.mkdir(parents=True)

            mid_jpg = synthetic_jpeg(1600, seed=10)
            hd_png = synthetic_png(2600, seed=11)
            mid_md5 = hashlib.md5(mid_jpg).hexdigest()

            # 1. Tier 2 exact_md5 recovery with mismatched XML length / _b.dat must SUCCEED
            p_big = img_dir / "bigstem_b.dat"
            p_big.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_big, (send_time, send_time))
            msg_tier2 = {
                "message_id": f"message_0.db:Msg_{chat_hash}:1",
                "local_id": 1,
                "conversation_id": user,
                "conversation_name": "Alice",
                "sender_id": user,
                "sender_name": "Alice",
                "send_time": send_time,
                "send_time_iso_utc": wc._timestamp_to_utc_iso(send_time),
                "image_meta": {"md5": mid_md5, "length": 1999},  # intentional size skew
            }
            res_t2 = img._locate_and_decrypt_message(msg_tier2, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            self.assertEqual(res_t2["match_method"], "exact_md5")
            self.assertEqual(res_t2["bytes"], mid_jpg)
            p_big.unlink()

            # 2. Unrelated thumbnail without mid sibling MUST NOT match via timestamp fallback when MD5/length is known
            p_thumb_only = img_dir / "otherthumb_t.dat"
            p_thumb_only.write_bytes(build_v2_or_v1_dat(self.aes, synthetic_jpeg(400, seed=2), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_thumb_only, (send_time + 1, send_time + 1))
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                img._locate_and_decrypt_message(msg_tier2, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            p_thumb_only.unlink()

            # 3. Equal-size + equal-timestamp tie across distinct stems is rejected as ambiguous
            a_jpg = synthetic_jpeg(1600, seed=21)
            b_jpg = synthetic_jpeg(1600, seed=22)
            for name, payload in (("tieA.dat", a_jpg), ("tieB.dat", b_jpg)):
                p = img_dir / name
                p.write_bytes(build_v2_or_v1_dat(self.aes, payload, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
                os.utime(p, (send_time, send_time))
            msg_size_only = {**msg_tier2, "image_meta": {"length": 1600}}
            with self.assertRaisesRegex(RuntimeError, "并列|消歧"):
                img._locate_and_decrypt_message(msg_size_only, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 4. Budget exhaustion inside _stem_mid_contradicted fails CLOSED (never returns wrong thumb!)
            wrong_mid = synthetic_jpeg(1700, seed=31)
            wrong_thumb = synthetic_jpeg(400, seed=32)
            (img_dir / "wrongstem.dat").write_bytes(build_v2_or_v1_dat(self.aes, wrong_mid, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            (img_dir / "wrongstem_t.dat").write_bytes(build_v2_or_v1_dat(self.aes, wrong_thumb, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(img_dir / "wrongstem.dat", (send_time + 50, send_time + 50))
            os.utime(img_dir / "wrongstem_t.dat", (send_time, send_time))
            msg_budget = {
                **msg_tier2,
                "image_meta": {"md5": "f" * 32, "length": 1600, "thumb_length": len(wrong_thumb)},
            }
            with patch.object(img, "MAX_CANDIDATE_DECRYPTS_PER_MESSAGE", 1):
                with self.assertRaisesRegex(RuntimeError, "预算"):
                    img._locate_and_decrypt_message(msg_budget, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5. Streaming scan budget counts unusable entries, AND O(1) sibling lookup still succeeds
            #    when matched_file is found right at the scan budget limit
            for i in range(12):
                (img_dir / f"junk_{i}.dat").write_bytes(b"")
            sb = [5]
            st = [False]
            got = img._gather_dat_files(account_dir / "msg" / "attach" / chat_hash, [ym], budget_left=sb, truncated_flag=st)
            self.assertEqual(got, [])
            self.assertTrue(st[0])
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5b. Case-insensitive stem contradiction on Windows: Abc.dat wrong MD5 blocks abc_t.dat!
            wrong_mid_case = synthetic_jpeg(1600, seed=41)
            wrong_thumb_case = synthetic_jpeg(450, seed=42)
            (img_dir / "AbcStem.dat").write_bytes(build_v2_or_v1_dat(self.aes, wrong_mid_case, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            (img_dir / "abcstem_t.dat").write_bytes(build_v2_or_v1_dat(self.aes, wrong_thumb_case, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(img_dir / "AbcStem.dat", (send_time, send_time))
            os.utime(img_dir / "abcstem_t.dat", (send_time, send_time))
            msg_case = {**msg_tier2, "image_meta": {"md5": "a" * 32, "length": 1600, "thumb_length": len(wrong_thumb_case)}}
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                img._locate_and_decrypt_message(msg_case, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5c. Standalone thumbnail from another year must NOT match via exact_size,
            #     AND equal-size/equal-time cross-month thumbnail vetoes in-month ambiguity!
            old_dir = account_dir / "msg" / "attach" / chat_hash / "2024-01" / "Img"
            old_dir.mkdir(parents=True)
            old_thumb = old_dir / "oldyear_t.dat"
            old_thumb.write_bytes(build_v2_or_v1_dat(self.aes, wrong_thumb_case, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(old_thumb, (send_time - 30_000_000, send_time - 30_000_000))
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                img._locate_and_decrypt_message(msg_case, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            old_thumb.unlink()

            prev_dir = account_dir / "msg" / "attach" / chat_hash / "2026-11" / "Img"
            prev_dir.mkdir(parents=True)
            thumb_a = synthetic_png(520, seed=61)
            thumb_b = synthetic_png(520, seed=62)
            p_decoy_t = img_dir / "decoy_t.dat"
            p_real_t = prev_dir / "real_t.dat"
            p_decoy_t.write_bytes(build_v2_or_v1_dat(self.aes, thumb_a, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_real_t.write_bytes(build_v2_or_v1_dat(self.aes, thumb_b, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_decoy_t, (send_time, send_time))
            os.utime(p_real_t, (send_time, send_time))
            with self.assertRaisesRegex(RuntimeError, "并列|消歧"):
                img._locate_and_decrypt_message(
                    {**msg_tier2, "image_meta": {"thumb_length": len(thumb_a)}},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    kvcomm_dir=kvcomm,
                )
            p_decoy_t.unlink()
            p_real_t.unlink()
            # Near month boundary (Dec 2): standalone November thumbnail MUST NOT match via exact_size OR timestamp fallback,
            # AND a November regular image MUST NOT promote its November _t.dat sibling under --prefer thumb!
            dec2_time = int(datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc).timestamp())
            p_nov_only = prev_dir / "nov_only_t.dat"
            p_nov_only.write_bytes(build_v2_or_v1_dat(self.aes, thumb_a, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_nov_only, (dec2_time, dec2_time))
            for dec2_meta in ({"thumb_length": len(thumb_a)}, None):
                with self.assertRaisesRegex(RuntimeError, "未找到"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "send_time": dec2_time, "image_meta": dec2_meta},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
            p_nov_mid = prev_dir / "nov_only.dat"
            p_nov_mid.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_nov_mid, (dec2_time, dec2_time))
            os.utime(p_nov_only, (dec2_time + 1, dec2_time + 1))
            for dec2_sib_meta in ({"length": len(mid_jpg), "thumb_length": len(thumb_a)}, None):
                res_nov_keep_mid = img._locate_and_decrypt_message(
                    {**msg_tier2, "send_time": dec2_time, "image_meta": dec2_sib_meta},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    prefer="thumb",
                    kvcomm_dir=kvcomm,
                )
                self.assertEqual(res_nov_keep_mid["variant"], "mid")
                self.assertEqual(res_nov_keep_mid["bytes"], mid_jpg)
            p_nov_mid.unlink()
            p_nov_only.unlink()
            prev_dir.rmdir()
            prev_dir.parent.rmdir()

            # 5d. Verified exact_md5 match succeeds with O(1) sibling lookup even when scan budget is exhausted
            p_tight = img_dir / "tight01.dat"
            p_tight.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_tight, (send_time, send_time))
            with patch.object(img, "MAX_ATTACH_SCAN_ENTRIES", 1):
                res_tight = img._locate_and_decrypt_message(msg_tier2, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            self.assertEqual(res_tight["bytes"], mid_jpg)
            p_tight.unlink()

            # 5e. Sibling promotion MUST NOT replace exact_md5 file with different-digest sibling when:
            #     (i) hd_length is absent, (ii) hd_length == actual matched_size (omitted or inaccurate XML length),
            #     or (iii) --prefer thumb without explicit thumb_length metadata.
            p_red = img_dir / "nondist01.dat"
            p_blue_hd = img_dir / "nondist01_h.dat"
            p_blue_thumb = img_dir / "nondist01_t.dat"
            blue_same_len = synthetic_jpeg(len(mid_jpg), seed=91)
            blue_thumb = synthetic_jpeg(420, seed=92)
            p_red.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_blue_hd.write_bytes(build_v2_or_v1_dat(self.aes, blue_same_len, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_blue_thumb.write_bytes(build_v2_or_v1_dat(self.aes, blue_thumb, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_red, (send_time, send_time))
            os.utime(p_blue_hd, (send_time, send_time))
            os.utime(p_blue_thumb, (send_time, send_time))
            for meta_case, pref in (
                ({"md5": mid_md5, "length": len(mid_jpg)}, "best"),
                ({"md5": mid_md5, "hd_length": len(mid_jpg)}, "best"),
                ({"md5": mid_md5, "length": len(mid_jpg) - 100, "hd_length": len(mid_jpg)}, "best"),
                ({"md5": mid_md5, "length": len(mid_jpg)}, "thumb"),
            ):
                res_keep_md5 = img._locate_and_decrypt_message(
                    {**msg_tier2, "image_meta": meta_case},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    prefer=pref,
                    kvcomm_dir=kvcomm,
                )
                self.assertEqual(res_keep_md5["variant"], "mid")
                self.assertEqual(res_keep_md5["bytes"], mid_jpg)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5e2. Size-only match MUST NOT promote unsupported sibling (no hd_length) or stale (>7d) sibling
            p_sz_mid = img_dir / "szonly01.dat"
            p_sz_hd = img_dir / "szonly01_h.dat"
            p_sz_mid.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_sz_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_sz_mid, (send_time, send_time))
            os.utime(p_sz_hd, (send_time - 350 * 86400, send_time - 350 * 86400))
            res_sz_no_hd = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": {"length": len(mid_jpg)}},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                prefer="best",
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_sz_no_hd["variant"], "mid")
            self.assertEqual(res_sz_no_hd["bytes"], mid_jpg)
            res_sz_stale_hd = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": {"length": len(mid_jpg), "hd_length": len(hd_png)}},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                prefer="best",
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_sz_stale_hd["variant"], "mid")
            self.assertEqual(res_sz_stale_hd["bytes"], mid_jpg)

            # 5e3. meta_unresolved=True blocks weak exact_size fallback
            with self.assertRaisesRegex(RuntimeError, "未完整解析"):
                img._locate_and_decrypt_message(
                    {**msg_tier2, "image_meta": {"length": len(mid_jpg)}, "meta_unresolved": True},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    prefer="best",
                    kvcomm_dir=kvcomm,
                )
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5e3b. Corrupt nearer candidate blocks weak exact_size & timestamp substitution
            #       with a more distant unrelated valid image, while exact_md5 still succeeds!
            valid_1600_png = synthetic_png(1600, seed=77)
            valid_1600_md5 = hashlib.md5(valid_1600_png).hexdigest()
            corrupt_1600_png = bytearray(synthetic_png(1600, seed=78))
            corrupt_idat = corrupt_1600_png.find(b"IDAT")
            corrupt_1600_png[corrupt_idat + 4] ^= 0xFF
            p_corrupt_near = img_dir / "near_corrupt.dat"
            p_other_far = img_dir / "far_unrelated.dat"
            p_corrupt_near.write_bytes(
                build_v2_or_v1_dat(self.aes, bytes(corrupt_1600_png), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            )
            p_other_far.write_bytes(
                build_v2_or_v1_dat(self.aes, valid_1600_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            )
            os.utime(p_corrupt_near, (send_time, send_time))
            os.utime(p_other_far, (send_time + 60, send_time + 60))
            for weak_meta in (None, {"length": 1600}):
                with self.assertRaisesRegex(RuntimeError, "校验失败|降级"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": weak_meta},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
            res_corrupt_exact_md5 = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": {"md5": valid_1600_md5, "length": 1600}},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_corrupt_exact_md5["match_method"], "exact_md5")
            self.assertEqual(res_corrupt_exact_md5["bytes"], valid_1600_png)
            # Truncated <16-byte nearer candidate also blocks weak substitution while exact_md5 still succeeds!
            p_corrupt_near.write_bytes(b"\x07\x08V2\x08\x07\x00\x00\x00\x00\x00\x00")
            os.utime(p_corrupt_near, (send_time, send_time))
            for weak_meta in (None, {"length": 1600}):
                with self.assertRaisesRegex(RuntimeError, "截断|校验失败|降级"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": weak_meta},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
            res_short_exact_md5 = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": {"md5": valid_1600_md5, "length": 1600}},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_short_exact_md5["match_method"], "exact_md5")
            self.assertEqual(res_short_exact_md5["bytes"], valid_1600_png)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5e3c. When message includes an MD5 digest, standalone different-digest HD/WXGF/thumb
            #       files without an MD5-verified same-stem mid file MUST fail closed (never match
            #       by size alone). For size-only metadata (no MD5), intact near_h.dat + corrupt/truncated
            #       near.dat sibling blocks downgrade to far_h.dat while proven wrong-size near.dat allows it.
            near_hd_png = synthetic_png(2600, seed=93)
            far_hd_png = synthetic_png(2600, seed=94)
            wxgf_sample = synthetic_wxgf()
            p_nh = img_dir / "nhstem_h.dat"
            p_nm = img_dir / "nhstem.dat"
            p_fh = img_dir / "fhstem_h.dat"
            p_wxgf_only = img_dir / "wxgfonly.dat"
            p_nh.write_bytes(build_v2_or_v1_dat(self.aes, near_hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_fh.write_bytes(build_v2_or_v1_dat(self.aes, far_hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_wxgf_only.write_bytes(build_v2_or_v1_dat(self.aes, wxgf_sample, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_nh, (send_time, send_time))
            os.utime(p_fh, (send_time + 60, send_time + 60))
            os.utime(p_wxgf_only, (send_time, send_time))
            for md5_distinct_meta in (
                {"md5": "f" * 32, "length": 1600, "hd_length": 2600},
                {"md5": "f" * 32, "length": 1600, "hevc_mid_size": len(wxgf_sample)},
            ):
                with self.assertRaisesRegex(RuntimeError, "未找到"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": md5_distinct_meta},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
            p_wxgf_only.unlink()
            hd_tier3_meta = {"length": 1600, "hd_length": 2600}
            for bad_mid_bytes in (b"\x07\x08V2\x08\x07" + (b"\x00" * 45), b"\x07\x08V2\x08\x07\x00\x00\x00\x00\x00\x00"):
                p_nm.write_bytes(bad_mid_bytes)
                os.utime(p_nm, (send_time + 120, send_time + 120))
                with self.assertRaisesRegex(RuntimeError, "截断|校验失败|降级"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": hd_tier3_meta},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
            # Proven wrong-size intact near.dat (different message) still allows far_h.dat!
            p_nm.write_bytes(build_v2_or_v1_dat(self.aes, synthetic_jpeg(1700, seed=95), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_nm, (send_time + 120, send_time + 120))
            res_proven_contra = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": hd_tier3_meta},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_proven_contra["match_method"], "exact_size")
            self.assertEqual(res_proven_contra["bytes"], far_hd_png)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5e4. Exact-MD5 thumbnail beats closer wrong-MD5 same-size thumbnail (with or without length)
            red_thumb_png = synthetic_png(1600, seed=71)
            blue_thumb_png = synthetic_png(1600, seed=72)
            blue_md5 = hashlib.md5(blue_thumb_png).hexdigest()
            p_red_t = img_dir / "a_t.dat"
            p_blue_t = img_dir / "b_t.dat"
            p_red_t.write_bytes(build_v2_or_v1_dat(self.aes, red_thumb_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_blue_t.write_bytes(build_v2_or_v1_dat(self.aes, blue_thumb_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_red_t, (send_time, send_time))
            os.utime(p_blue_t, (send_time + 1, send_time + 1))
            for t_meta in (
                {"md5": blue_md5, "thumb_length": len(blue_thumb_png)},
                {"md5": blue_md5, "length": 8000, "thumb_length": len(blue_thumb_png)},
            ):
                res_t_md5 = img._locate_and_decrypt_message(
                    {**msg_tier2, "image_meta": t_meta},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    kvcomm_dir=kvcomm,
                )
                self.assertEqual(res_t_md5["match_method"], "exact_md5")
                self.assertEqual(res_t_md5["bytes"], blue_thumb_png)
            # Without mid_len, a different-digest thumbnail alone is rejected rather than assumed distinct
            p_blue_t.unlink()
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                img._locate_and_decrypt_message(
                    {**msg_tier2, "image_meta": {"md5": blue_md5, "thumb_length": len(red_thumb_png)}},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    kvcomm_dir=kvcomm,
                )
            p_red_t.unlink()

            # 5e5. Interrupted scandir, directory PermissionError, and candidate lstat PermissionError
            #      all mark scan incomplete and block weak size/timestamp fallbacks (while missing months do not).
            p_wrong_t = img_dir / "interrupted_t.dat"
            p_wrong_t.write_bytes(build_v2_or_v1_dat(self.aes, wrong_thumb_case, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_wrong_t, (send_time, send_time))
            orig_scandir = os.scandir

            def fail_chat_attach_scandir(path):
                if Path(path) == (account_dir / "msg" / "attach" / chat_hash):
                    raise OSError("simulated I/O interruption")
                return orig_scandir(path)

            with patch.object(os, "scandir", side_effect=fail_chat_attach_scandir):
                with self.assertRaisesRegex(RuntimeError, "扫描不完整|预算"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": {"md5": "c" * 32, "length": 8000, "thumb_length": len(wrong_thumb_case)}},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )

            # PermissionError on adjacent month directory or sibling candidate .dat via os.lstat sets truncated=True
            denied_month = account_dir / "msg" / "attach" / chat_hash / "2026-11" / "Img"
            denied_month.mkdir(parents=True)
            p_denied_dat = img_dir / "denied_candidate.dat"
            p_denied_dat.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            orig_lstat = os.lstat

            def deny_month_lstat(path, *a, **kw):
                if Path(path) == denied_month or Path(path) == denied_month.parent:
                    raise PermissionError(13, "Access is denied", str(path))
                return orig_lstat(path, *a, **kw)

            def deny_dat_lstat(path, *a, **kw):
                if Path(path) == p_denied_dat:
                    raise PermissionError(13, "Access is denied", str(path))
                return orig_lstat(path, *a, **kw)

            for deny_fn in (deny_month_lstat, deny_dat_lstat):
                with patch.object(os, "lstat", side_effect=deny_fn):
                    with self.assertRaisesRegex(RuntimeError, "扫描不完整|预算"):
                        img._locate_and_decrypt_message(
                            {**msg_tier2, "image_meta": {"md5": "c" * 32, "length": 8000, "thumb_length": len(wrong_thumb_case)}},
                            chat_hash,
                            account_dir,
                            self.aes,
                            [None],
                            kvcomm_dir=kvcomm,
                        )
            p_denied_dat.unlink()
            denied_month.rmdir()
            denied_month.parent.rmdir()
            p_wrong_t.unlink()

            # 5e6. meta_unresolved=True AND contradicted stems both block different-digest sibling promotion over exact_md5
            p_unres_mid = img_dir / "unres01.dat"
            p_unres_hd = img_dir / "unres01_h.dat"
            p_unres_mid.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_unres_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_unres_mid, (send_time, send_time))
            os.utime(p_unres_hd, (send_time, send_time))
            res_unres_keep = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": {"md5": mid_md5, "length": len(mid_jpg), "hd_length": len(hd_png)}, "meta_unresolved": True},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                prefer="best",
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_unres_keep["variant"], "mid")
            self.assertEqual(res_unres_keep["bytes"], mid_jpg)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # Contradicted stem (same_t matches target_md5, same.dat contradicts mid, same_h matches hd_length)
            # must NOT promote same_h.dat over verified exact_md5 same_t.dat!
            same_t_png = synthetic_png(900, seed=81)
            same_mid_wrong = synthetic_jpeg(len(mid_jpg), seed=82)
            same_t_md5 = hashlib.md5(same_t_png).hexdigest()
            (img_dir / "cstem_t.dat").write_bytes(build_v2_or_v1_dat(self.aes, same_t_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            (img_dir / "cstem.dat").write_bytes(build_v2_or_v1_dat(self.aes, same_mid_wrong, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            (img_dir / "cstem_h.dat").write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            for fn in ("cstem_t.dat", "cstem.dat", "cstem_h.dat"):
                os.utime(img_dir / fn, (send_time, send_time))
            res_cstem = img._locate_and_decrypt_message(
                {**msg_tier2, "image_meta": {"md5": same_t_md5, "length": len(mid_jpg), "hd_length": len(hd_png), "thumb_length": len(same_t_png)}},
                chat_hash,
                account_dir,
                self.aes,
                [None],
                prefer="best",
                kvcomm_dir=kvcomm,
            )
            self.assertEqual(res_cstem["variant"], "thumb")
            self.assertEqual(res_cstem["bytes"], same_t_png)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # Candidate open/read sharing violation (OSError) blocks weak exact_size & timestamp fallback
            p_share_a = img_dir / "share_a.dat"
            p_share_b = img_dir / "share_b.dat"
            p_share_a.write_bytes(build_v2_or_v1_dat(self.aes, synthetic_jpeg(1600, seed=85), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_share_b.write_bytes(build_v2_or_v1_dat(self.aes, synthetic_jpeg(1600, seed=86), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_share_a, (send_time, send_time))
            os.utime(p_share_b, (send_time, send_time))
            orig_open_dat = Path.open

            def deny_share_a(self_path, *a, **kw):
                if self_path == p_share_a:
                    raise PermissionError(13, "sharing violation", str(self_path))
                return orig_open_dat(self_path, *a, **kw)

            with patch.object(Path, "open", deny_share_a):
                with self.assertRaisesRegex(RuntimeError, "扫描不完整|访问失败|预算"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": {"length": 1600}},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
                with self.assertRaisesRegex(RuntimeError, "扫描不完整|访问失败|预算"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": None},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        kvcomm_dir=kvcomm,
                    )
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # Late sibling PermissionError (reading sample_t.dat):
            # - exact_md5 retains verified sample.dat and refuses different-digest HD promotion
            # - exact_size and timestamp_proximity fail closed!
            p_ls_mid = img_dir / "latesib.dat"
            p_ls_hd = img_dir / "latesib_h.dat"
            p_ls_t = img_dir / "latesib_t.dat"
            p_ls_mid.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_ls_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_ls_t.write_bytes(build_v2_or_v1_dat(self.aes, wrong_thumb_case, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            for p_ls in (p_ls_mid, p_ls_hd, p_ls_t):
                os.utime(p_ls, (send_time, send_time))
            orig_open_ls = Path.open

            def deny_ls_thumb_open(self_path, *a, **kw):
                if self_path == p_ls_t:
                    raise PermissionError(13, "Access is denied", str(self_path))
                return orig_open_ls(self_path, *a, **kw)

            with patch.object(Path, "open", deny_ls_thumb_open):
                res_ls_md5 = img._locate_and_decrypt_message(
                    {**msg_tier2, "image_meta": {"md5": mid_md5, "length": len(mid_jpg), "hd_length": len(hd_png)}},
                    chat_hash,
                    account_dir,
                    self.aes,
                    [None],
                    prefer="best",
                    kvcomm_dir=kvcomm,
                )
                self.assertEqual(res_ls_md5["match_method"], "exact_md5")
                self.assertEqual(res_ls_md5["variant"], "mid")
                self.assertEqual(res_ls_md5["bytes"], mid_jpg)
                with self.assertRaisesRegex(RuntimeError, "访问失败|预算"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": {"length": len(mid_jpg), "hd_length": len(hd_png)}},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        prefer="best",
                        kvcomm_dir=kvcomm,
                    )
                with self.assertRaisesRegex(RuntimeError, "访问失败|扫描不完整|预算"):
                    img._locate_and_decrypt_message(
                        {**msg_tier2, "image_meta": None},
                        chat_hash,
                        account_dir,
                        self.aes,
                        [None],
                        prefer="best",
                        kvcomm_dir=kvcomm,
                    )
            # Transient lstat PermissionError inside decrypt_dat_file() itself must fail closed too
            with patch.object(img, "_lstat_path_state", return_value=("error", None)):
                with self.assertRaises(PermissionError):
                    img.decrypt_dat_file(p_ls_t, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 5f. Standalone HD size match from another year (347d earlier) must be rejected
            old_hd = old_dir / "oldyear_h.dat"
            old_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(old_hd, (send_time - 347 * 86400, send_time - 347 * 86400))
            msg_old_hd = {**msg_tier2, "image_meta": {"md5": "b" * 32, "length": len(mid_jpg), "hd_length": len(hd_png)}}
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                img._locate_and_decrypt_message(msg_old_hd, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            old_hd.unlink()

            # 5g. Sibling promotion MUST revalidate original matched_file (reject if original vanishes/changes)
            p_orig = img_dir / "prom01.dat"
            p_orig_hd = img_dir / "prom01_h.dat"
            p_orig.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_orig_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_orig, (send_time, send_time))
            os.utime(p_orig_hd, (send_time + 5, send_time + 5))
            msg_prom = {**msg_tier2, "image_meta": {"md5": mid_md5, "length": len(mid_jpg), "hd_length": len(hd_png)}}
            orig_dec = img.decrypt_dat_file

            def delete_orig_when_hd_checked(path, *a, **kw):
                res_d = orig_dec(path, *a, **kw)
                if path.name == "prom01_h.dat" and p_orig.exists():
                    p_orig.unlink()
                return res_d

            with patch.object(img, "decrypt_dat_file", side_effect=delete_orig_when_hd_checked):
                with self.assertRaisesRegex(RuntimeError, "复验失败|发生变化"):
                    img._locate_and_decrypt_message(msg_prom, chat_hash, account_dir, self.aes, [None], prefer="best", kvcomm_dir=kvcomm)
            for f in img_dir.glob("*.dat"):
                f.unlink()

            # 6. Full two-shard dispatch: duplicate --local-id rejected, empty --message-id rejected,
            #    exact --message-id succeeds with HD promotion & partial-write cleanup works
            later_dir = account_dir / "msg" / "attach" / chat_hash / "2027-01" / "Img"
            later_dir.mkdir(parents=True)
            p_mid = later_dir / "realstem.dat"
            p_hd = later_dir / "realstem_h.dat"
            p_mid.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            os.utime(p_hd, (send_time, send_time))
            os.utime(p_mid, (send_time + 5, send_time + 5))

            xml = f'<msg><img aeskey="SECRET" md5="{mid_md5}" length="{len(mid_jpg)}" hdlength="{len(hd_png)}"/></msg>'
            snap = root / "snapshot"
            db = snap / "db"
            for folder in ("contact", "session", "message"):
                (db / folder).mkdir(parents=True)
            with writable(db / "contact/contact.db") as c:
                c.execute("CREATE TABLE contact(username,nick_name,remark)")
                c.execute("INSERT INTO contact VALUES('alice','Alice','Alice Remark')")
            with writable(db / "session/session.db") as c:
                c.execute("CREATE TABLE SessionTable(username)")
                c.execute("INSERT INTO SessionTable VALUES('alice')")
            table = "Msg_" + chat_hash
            for shard_name, t_val in (("message_0.db", send_time), ("message_1.db", send_time + 60)):
                with writable(db / "message" / shard_name) as c:
                    c.execute("CREATE TABLE Name2Id(user_name)")
                    c.execute("INSERT INTO Name2Id VALUES('alice')")
                    c.execute(f"CREATE TABLE {table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)")
                    c.execute(f"INSERT INTO {table} VALUES(7,700,1,?,1,3,?,NULL)", (t_val, xml))
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, source_db), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "--message-id"):
                q.dispatch(Namespace(command="image", decrypted_dir=str(snap), conversation_id="alice", local_id=7, list_only=False, dat=None, out_dir=str(root / "ambig")))
            with self.assertRaisesRegex(ValueError, "--message-id"):
                q.dispatch(Namespace(command="image", decrypted_dir=str(snap), conversation_id="alice", local_id=7, message_id="", list_only=False, dat=None, out_dir=str(root / "empty_mid")))

            out_ok = root / "out_ok"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        message_id=f"message_0.db:{table}:7",
                        list_only=False,
                        dat=None,
                        out_dir=str(out_ok),
                        kvcomm_dir=str(kvcomm),
                        prefer="best",
                    )
                )
            self.assertEqual(rc, 0)
            item = json.loads(stdout.getvalue())["images"][0]
            self.assertEqual(item["match_method"], "exact_md5_sibling")
            self.assertEqual(item["variant"], "hd")
            self.assertEqual(Path(item["output_path"]).read_bytes(), hd_png)

            # Partial batch write error cleans truncated file
            orig_open = Path.open
            writes = [0]

            def fail_second_write(self_path, mode="r", *a, **kw):
                handle = orig_open(self_path, mode, *a, **kw)
                if mode == "xb":
                    writes[0] += 1
                    if writes[0] == 2:
                        orig_w = handle.write

                        def boom(buf):
                            orig_w(buf[:16])
                            raise OSError("disk full")

                        handle.write = boom
                return handle

            out_part = root / "out_part"
            with patch.object(Path, "open", fail_second_write), redirect_stdout(io.StringIO()):
                rc = q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        limit=2,
                        list_only=False,
                        dat=None,
                        out_dir=str(out_part),
                        kvcomm_dir=str(kvcomm),
                        prefer="mid",
                    )
                )
            self.assertEqual(rc, 1)
            self.assertEqual(len(list(out_part.iterdir())), 1)

            # If cleanup of a failed partial write raises PermissionError, abort staging publication completely
            out_abort = root / "out_abort"
            writes[0] = 0
            orig_unlink = Path.unlink

            def deny_part_unlink(self_path, *a, **kw):
                if self_path.name.endswith(".part"):
                    raise PermissionError(13, "Access is denied", str(self_path))
                return orig_unlink(self_path, *a, **kw)

            with patch.object(Path, "open", fail_second_write), \
                 patch.object(Path, "unlink", deny_part_unlink), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "清理失败"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap),
                            conversation_id="alice",
                            limit=2,
                            list_only=False,
                            dat=None,
                            out_dir=str(out_abort),
                            kvcomm_dir=str(kvcomm),
                            prefer="mid",
                        )
                    )
            self.assertFalse(out_abort.exists())

            # 7. Dual-column metadata merge (partial message_content + zstd compress_content md5)
            #    AND end-to-end collector-to-matcher unresolved propagation:
            #    invalid UTF-8 secondary, truncated zstd primary, oversized XML, unsupported int
            from compression import zstd
            valid_thumb_xml = f'<msg><img md5="{"d" * 32}" length="{len(mid_jpg)}" cdnthumblength="{len(wrong_thumb_case)}"/></msg>'
            oversized_xml = "<msg><img " + ("a" * (img.MAX_IMAGE_XML_CHARS + 5)) + "/></msg>"
            with writable(db / "message/message_0.db") as c:
                c.execute(
                    f"INSERT INTO {table} VALUES(9,900,1,?,2,3,?,?)",
                    (send_time + 10, f'<msg><img length="{len(mid_jpg)}"/></msg>', zstd.compress(xml.encode("utf-8"))),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(10,1000,1,?,3,3,?,?)",
                    (send_time + 20, b"\xff\xfe\xfd", "[image]"),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(11,1100,1,?,4,3,?,?)",
                    (send_time + 30, valid_thumb_xml, b"\xff\xfe"),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(12,1200,1,?,5,3,?,?)",
                    (send_time + 40, b"\x28\xb5\x2f\xfd\x00", valid_thumb_xml),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(13,1300,1,?,6,3,?,?)",
                    (send_time + 50, oversized_xml, f'<msg><img length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(14,1400,1,?,7,3,?,NULL)",
                    (send_time + 60, 12345),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(15,1500,1,?,8,3,?,NULL)",
                    (send_time + 70, "<!DOCTYPE msg><msg/>"),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(16,1600,1,?,9,3,?,?)",
                    (send_time + 80, '<!ENTITY a "b">', f'<msg><img length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(17,1700,1,?,10,3,?,NULL)",
                    (send_time + 90, f'<msg><img aeskey="{"A" * (img.MAX_IMAGE_XML_CHARS + 5)}" length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(18,1800,1,?,11,3,?,NULL)",
                    (send_time + 100, f'<msg><img md5="{"e" * 31}" length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(25,2500,1,?,18,3,?,?)",
                    (
                        send_time + 110,
                        f'<msg><img length="{len(mid_jpg)}"/></msg>',
                        zstd.compress(f'<msg><quote><img md5="{mid_md5}"/></quote></msg>'.encode("utf-8")),
                    ),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(26,2600,1,?,19,3,?,NULL)",
                    (send_time + 115, "junk<msg><im"),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(27,2700,1,?,20,3,?,?)",
                    (send_time + 116, "junk<msg><im", f'<msg><img length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(29,2900,1,?,23,3,?,NULL)",
                    (send_time + 119, f'img md5="{"a" * 32}" length="{len(mid_jpg)}">'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(30,3000,1,?,24,3,?,?)",
                    (send_time + 120, f'img md5="{"a" * 32}" length="{len(mid_jpg)}">', f'<msg><img length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(31,3100,1,?,25,3,?,NULL)",
                    (send_time + 121, " "),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(32,3200,1,?,26,3,?,?)",
                    (send_time + 122, "\ufeff", f'<msg><img length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(35,3500,1,?,31,3,?,NULL)",
                    (send_time + 122, '<msg xmlns:m="urn:test"><m:img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(36,3600,1,?,32,3,?,?)",
                    (
                        send_time + 122,
                        '<msg xmlns:m="urn:test"><m:img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></msg>',
                        f'<msg><img length="{len(mid_jpg)}"/></msg>',
                    ),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(37,3700,1,?,33,3,?,NULL)",
                    (send_time + 122, '<msg>&lt;img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/&gt;</msg>'),
                )
                # Mixed INTEGER/TEXT storage-class collision & image/text type collision on local_id
                c.execute(
                    f"INSERT INTO {table} VALUES(33,3301,1,?,27,3,?,NULL)",
                    (send_time + 123, f'<msg><img md5="{mid_md5}" length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES('33',3302,1,?,28,3,?,NULL)",
                    (send_time + 124, f'<msg><img md5="{mid_md5}" length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(34,3401,1,?,29,3,?,NULL)",
                    (send_time + 124, f'<msg><img md5="{mid_md5}" length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(34,3402,1,?,30,1,?,NULL)",
                    (send_time + 124, "plain text colliding on local_id=34"),
                )
                # Duplicate exact message_id (same shard, table, and local_id) with distinct timestamps
                c.execute(
                    f"INSERT INTO {table} VALUES(28,2801,1,?,21,3,?,NULL)",
                    (send_time + 117, f'<msg><img md5="{mid_md5}" length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(28,2802,1,?,22,3,?,NULL)",
                    (send_time + 125, f'<msg><img md5="{mid_md5}" length="{len(mid_jpg)}"/></msg>'),
                )
            _, _, _, _, merged_recs = img._collect_conversation_images(snap, "alice", local_id=9, limit=5)
            self.assertEqual(merged_recs[0]["image_meta"]["md5"], mid_md5)
            self.assertFalse(merged_recs[0]["meta_unresolved"])
            _, _, _, _, quoted_cross_recs = img._collect_conversation_images(snap, "alice", local_id=25, limit=5)
            self.assertIsNone(quoted_cross_recs[0]["image_meta"])
            self.assertTrue(quoted_cross_recs[0]["meta_unresolved"])
            for junk_lid in (26, 27, 29, 30, 31, 32, 35, 36, 37):
                _, _, _, _, junk_recs = img._collect_conversation_images(snap, "alice", local_id=junk_lid, limit=5)
                self.assertIsNone(junk_recs[0]["image_meta"])
                self.assertTrue(junk_recs[0]["meta_unresolved"])
                with self.assertRaisesRegex(RuntimeError, "未完整解析"):
                    img._locate_and_decrypt_message(junk_recs[0], chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            # Duplicate exact message_id rejected across timestamps, mixed INT/TEXT local_id, and non-image collisions
            for dup_lid, dup_since, dup_until in (
                (28, None, None),
                (28, send_time + 120, None),
                (28, None, send_time + 120),
                (33, None, None),
                (34, None, None),
            ):
                with self.assertRaisesRegex(ValueError, "多条相同的 message_id"):
                    q.dispatch(
                        Namespace(
                            command="image",
                            decrypted_dir=str(snap),
                            conversation_id="alice",
                            message_id=f"message_0.db:{table}:{dup_lid}",
                            since=dup_since,
                            until=dup_until,
                            list_only=False,
                            dat=None,
                            out_dir=str(root / "dup_mid_out"),
                            kvcomm_dir=str(kvcomm),
                        )
                    )
            # Unique exact message_id still honors --since/--until boundaries after uniqueness check
            with self.assertRaisesRegex(RuntimeError, "未找到匹配的图片消息"):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        message_id=f"message_0.db:{table}:7",
                        since=send_time + 1000,
                        list_only=False,
                        dat=None,
                        out_dir=str(root / "mid_out_of_range"),
                        kvcomm_dir=str(kvcomm),
                    )
                )
            _, _, _, _, unres_recs = img._collect_conversation_images(snap, "alice", local_id=10, limit=5)
            self.assertIsNone(unres_recs[0]["image_meta"])
            self.assertTrue(unres_recs[0]["meta_unresolved"])
            self.assertIn("binary_unresolved", unres_recs[0]["parse_status"])
            p_decoy_t = img_dir / "e2e_decoy_t.dat"
            p_decoy_m = img_dir / "e2e_decoy.dat"
            p_decoy_t.write_bytes(build_v2_or_v1_dat(self.aes, wrong_thumb_case, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_decoy_m.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            for lid in (11, 12, 13, 14, 15, 16, 17, 18):
                _, _, _, _, recs = img._collect_conversation_images(snap, "alice", local_id=lid, limit=5)
                self.assertTrue(recs[0]["meta_unresolved"], f"local_id={lid} must preserve meta_unresolved=True")
                os.utime(p_decoy_t, (recs[0]["send_time"], recs[0]["send_time"]))
                os.utime(p_decoy_m, (recs[0]["send_time"], recs[0]["send_time"]))
                with self.assertRaisesRegex(RuntimeError, "未完整解析"):
                    img._locate_and_decrypt_message(recs[0], chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            p_decoy_t.unlink()
            p_decoy_m.unlink()

            # 8. Oversized SQLite blobs, NUL-prefixed TEXT, oversized identity/ordering columns,
            #    and oversized Name2Id/contact/SessionTable entries are bounded inside SQLite;
            #    --since excludes non-int timestamps
            import tracemalloc
            big_blob = b"Z" * (4 * 1024 * 1024)
            nul_big_text = "\x00" + ("A" * (8 * 1024 * 1024))
            with writable(db / "contact/contact.db") as c:
                c.execute("INSERT INTO contact VALUES(?,?,?)", (big_blob, big_blob, big_blob))
                c.execute("INSERT INTO contact VALUES(?,?,?)", (nul_big_text, "BigNulNick", "BigNulRemark"))
            with writable(db / "session/session.db") as c:
                c.execute("INSERT INTO SessionTable VALUES(?)", (big_blob,))
            with writable(db / "message/message_0.db") as c:
                c.execute("INSERT INTO Name2Id VALUES(?)", (big_blob,))
                c.execute(
                    f"INSERT INTO {table} VALUES(19,1900,1,?,12,3,?,?)",
                    (send_time + 200, big_blob, big_blob),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(20,2000,1,'bad',13,3,?,NULL)",
                    (f'<msg><img length="{len(mid_jpg)}"/></msg>',),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(21,?,1,?,14,3,?,NULL)",
                    (big_blob, send_time + 210, nul_big_text),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(22,2200,1,?,15,3,?,NULL)",
                    (b"bad", f'<msg><img length="{len(mid_jpg)}"/></msg>'),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(23,2300,1,?,16,3,?,NULL)",
                    (send_time + 220, "bob:\r\n\ufeff<msg><im"),
                )
                c.execute(
                    f"INSERT INTO {table} VALUES(24,2400,1,?,17,3,?,NULL)",
                    (send_time + 230, '<msg><img length="2048"/></MSG>'),
                )
            sqlite_dll = Path(sqlite3.__file__).resolve().parent.parent.parent / "DLLs" / "sqlite3.dll"
            sqlite_lib = ctypes.CDLL(str(sqlite_dll)) if sqlite_dll.is_file() else None
            if sqlite_lib is not None:
                sqlite_lib.sqlite3_memory_highwater.argtypes = [ctypes.c_int]
                sqlite_lib.sqlite3_memory_highwater.restype = ctypes.c_int64
                sqlite_lib.sqlite3_memory_highwater(1)
            tracemalloc.start()
            try:
                _, _, _, _, big_recs = img._collect_conversation_images(snap, "alice", local_id=19, limit=1)
                _, _, _, _, nul_recs = img._collect_conversation_images(snap, "alice", local_id=21, limit=1)
                _, _, _, _, hash_recs = img._collect_conversation_images(snap, chat_hash, local_id=19, limit=1)
                _, peak_sql_blob = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLess(peak_sql_blob, 2 * 1024 * 1024)
            if sqlite_lib is not None:
                # Default SQLite page cache is ~2 MiB; native highwater stays far below the 8 MiB NUL-TEXT cell
                self.assertLess(sqlite_lib.sqlite3_memory_highwater(0), 4 * 1024 * 1024)
            self.assertEqual(hash_recs[0]["conversation_id"], "alice")
            self.assertEqual(hash_recs[0]["conversation_name"], "Alice Remark")
            self.assertTrue(big_recs[0]["meta_unresolved"])
            self.assertIn("oversized_unresolved", big_recs[0]["parse_status"])
            self.assertTrue(nul_recs[0]["meta_unresolved"])
            self.assertIsNone(nul_recs[0]["server_id"])
            self.assertIn("oversized_unresolved", nul_recs[0]["parse_status"])

            # Collector-to-matcher check for CRLF BOM truncated XML & case-mismatched </MSG>
            for lid in (23, 24):
                _, _, _, _, bad_recs = img._collect_conversation_images(snap, "alice", local_id=lid, limit=1)
                self.assertTrue(bad_recs[0]["meta_unresolved"])

            # --since strictly excludes TEXT/BLOB invalid create_time rows
            _, _, _, _, since_recs = img._collect_conversation_images(snap, "alice", since=send_time + 500, limit=10)
            self.assertEqual(since_recs, [])

            # Mixed int/'bad' create_time across conversation does not raise TypeError;
            # invalid-timestamp row refuses weak exact_size fallback
            _, _, _, _, top_recs = img._collect_conversation_images(snap, "alice", limit=1)
            self.assertEqual(top_recs[0]["local_id"], 24)
            _, _, _, _, bad_ts_recs = img._collect_conversation_images(snap, "alice", local_id=20, limit=1)
            self.assertIsNone(bad_ts_recs[0]["send_time"])
            with self.assertRaisesRegex(RuntimeError, "缺少有效时间戳"):
                img._locate_and_decrypt_message(bad_ts_recs[0], chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)

            # 9. --list survives inaccessible manifest source ancestor
            orig_lstat_list = os.lstat

            def deny_source_root(p, *a, **kw):
                if Path(p) == account_dir:
                    raise PermissionError(13, "Access is denied", str(p))
                return orig_lstat_list(p, *a, **kw)

            out_list_buf = io.StringIO()
            with patch.object(os, "lstat", side_effect=deny_source_root), redirect_stdout(out_list_buf):
                rc_list = q.dispatch(Namespace(command="image", decrypted_dir=str(snap), conversation_id="alice", list_only=True, limit=1))
            self.assertEqual(rc_list, 0)
            self.assertEqual(json.loads(out_list_buf.getvalue())["count"], 1)

    def test_wecom_image_command_reports_unsupported(self) -> None:
        with self.assertRaises(NotImplementedError):
            wc.image_not_supported_for_wecom(Namespace())

    def test_doctor_reports_ecb_self_test_and_kvcomm_count_without_leaking_uin(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root, uin="555123456")
            stdout = io.StringIO()
            with patch.object(img, "kvcomm_stat_files", return_value=[kvcomm / "net1/kvcomm/key_555123456_001.statistic"]), \
                 patch.object(wc.shell32, "IsUserAnAdmin", return_value=1), \
                 redirect_stdout(stdout):
                rc = q.dispatch(Namespace(command="doctor", data_root=str(root)))
            self.assertEqual(rc, 0)
            text = stdout.getvalue()
            data = json.loads(text)
            self.assertEqual(data["cng_aes128_ecb_self_test"], "ok")
            self.assertIsInstance(data["ffmpeg_available"], bool)
            self.assertEqual(data["kvcomm_stat_files_found"], 1)
            self.assertNotIn("555123456", text)


if __name__ == "__main__":
    unittest.main()
