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
    """Build a structurally valid PNG (IHDR + IDAT + optional tEXt + IEND) of exact ``size``."""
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
    """Build a structurally valid JPEG (SOI + APP0 + SOF0 + SOS + scan + EOI) of exact ``size``."""
    sof0 = b"\xff\xc0" + struct.pack(">HBHHBBBB", 11, 8, 1, 1, 1, 1, 0x11, 0)
    sos = b"\xff\xda" + struct.pack(">HBBBBBB", 8, 1, 1, 0, 0, 63, 0)
    eoi = b"\xff\xd9"
    base_len = 2 + len(sof0) + len(sos) + 4 + len(eoi)
    if size <= base_len:
        return b"\xff\xd8" + sof0 + sos + b"\x11\x22\x33\x44" + eoi
    # Fill scan bytes without accidental 0xFF marker bytes
    scan_len = size - (2 + len(sof0) + len(sos) + len(eoi))
    scan = bytes(((i * 13 + seed) % 250) + 1 for i in range(scan_len))
    return b"\xff\xd8" + sof0 + sos + scan + eoi


def synthetic_gif(size: int = 512, seed: int = 3, *, trailing_nul: bool = False) -> bytes:
    """Build a structurally valid GIF89a with LSD, comment sub-blocks, image block, and 0x3B trailer."""
    header = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x00, 0, 0)
    img_block = b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02\x02\x4c\x01\x00"
    trailer = b"\x3b\x00" if trailing_nul else b"\x3b"
    base_len = len(header) + len(img_block) + len(trailer)
    if size <= base_len:
        return header + img_block + trailer
    # Add GIF comment extension (0x21 0xFE ...) sub-blocks to reach desired size
    remaining = size - base_len - 3  # 0x21, 0xFE, terminating 0x00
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

    def test_container_validation_rejects_structurally_invalid_images(self) -> None:
        self.assertTrue(img.validate_image_container(synthetic_png(300), "png"))
        self.assertTrue(img.validate_image_container(synthetic_jpeg(300), "jpg"))
        self.assertTrue(img.validate_image_container(synthetic_gif(300), "gif"))
        self.assertTrue(img.validate_image_container(synthetic_gif(300, trailing_nul=True), "gif"))
        self.assertTrue(img.validate_image_container(synthetic_wxgf(), "wxgf"))

        # Structurally impossible containers with valid magic bytes must be rejected
        png_no_idat = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + _png_chunk(b"IEND", b"")
        )
        jpg_no_sof = b"\xff\xd8\xff\xe0\x00\x0aJFIF\x00\x01\x01\x00\xff\xd9"
        webp_no_chunk = b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 12
        for bad in (
            png_no_idat,
            jpg_no_sof,
            webp_no_chunk,
            b"\x89PNG\r\n\x1a\n" + b"\x00" * 8,
            b"GIF89a" + b"\x00" * 10,
            b"wxgf" + b"\x00" * 20,
        ):
            with self.assertRaisesRegex(RuntimeError, "不完整|损坏"):
                img.decrypt_dat_bytes(bad, self.aes, [None])

    def test_extract_image_meta_redacts_secrets_handles_malformed_numbers_and_parent_tags(self) -> None:
        xml = (
            'wxid_sender:\n<msg><img aeskey="SECRET_AES_KEY" cdnthumbaeskey="SECRET_THUMB_KEY" '
            'cdnmidimgurl="https://example.test/?token=SECRET_TOK" '
            'md5="0123456789abcdef0123456789abcdef" length="43210" hdlength="123456" '
            'cdnthumblength="4567" hevc_mid_size="32100" '
            'cdnthumbwidth="120" cdnthumbheight="90" /></msg>'
        )
        meta = img.extract_image_meta(xml)
        self.assertEqual(
            meta,
            {
                "md5": "0123456789abcdef0123456789abcdef",
                "length": 43210,
                "hd_length": 123456,
                "thumb_length": 4567,
                "hevc_mid_size": 32100,
                "thumb_width": 120,
                "thumb_height": 90,
            },
        )
        self.assertNotIn("SECRET_AES_KEY", json.dumps(meta))
        self.assertIsNone(img.extract_image_meta('<!DOCTYPE foo><msg><img md5="0123456789abcdef0123456789abcdef"/></msg>'))

        # Superscript Unicode digits and >4300-digit numbers must not crash
        weird_xml = (
            '<msg><img md5="0123456789abcdef0123456789abcdef" '
            'length="\u00b2" hdlength="' + ("9" * 4305) + '" cdnthumblength="512" /></msg>'
        )
        self.assertEqual(
            img.extract_image_meta(weird_xml),
            {"md5": "0123456789abcdef0123456789abcdef", "thumb_length": 512},
        )

        # Malformed XML fallback must NOT steal md5 from an unrelated parent element
        broken_xml = '<parent md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"><img md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" length="999"'
        broken_meta = img.extract_image_meta(broken_xml)
        self.assertEqual(broken_meta["md5"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

    def test_v2_v1_padding_corruption_zero_aes_and_trailing_nul_gif(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root)
            account_dir = root / self.account_folder
            account_dir.mkdir()

            # 1. V2 JPEG (PKCS#7 padded) & unpadded V2/V1 with nonempty raw_mid
            jpg = synthetic_jpeg(2200, seed=7)
            v2_jpg = build_v2_or_v1_dat(
                self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor
            )
            self.assertEqual(
                img.decrypt_dat_bytes(v2_jpg, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"],
                jpg,
            )

            png_body = synthetic_png(2000, seed=19)
            v2_unpadded = build_v2_or_v1_dat(
                self.aes, png_body, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor,
                aes_size=1024, xor_size=64, add_pkcs7_padding=False,
            )
            self.assertEqual(
                img.decrypt_dat_bytes(v2_unpadded, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"],
                png_body,
            )

            # 2. Corrupt mandatory PKCS#7 padding (non-block-aligned AES section) must be rejected
            v1_nonaligned = bytearray(
                build_v2_or_v1_dat(
                    self.aes, png_body, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A,
                    aes_size=1010, xor_size=64, add_pkcs7_padding=True,
                )
            )
            # Flip a byte in the final encrypted AES block (15 + 1024 - 1)
            v1_nonaligned[15 + 1023] ^= 0xFF
            with self.assertRaisesRegex(RuntimeError, "填充校验失败"):
                img.decrypt_dat_bytes(bytes(v1_nonaligned), self.aes, [None])

            # 3. V1 and V2 GIFs ending in trailing NUL byte (\x3b\x00) round-trip identically
            gif_nul = synthetic_gif(1400, seed=29, trailing_nul=True)
            v2_gif_nul = build_v2_or_v1_dat(
                self.aes, gif_nul, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor,
                aes_size=1024, xor_size=64,
            )
            self.assertEqual(
                img.decrypt_dat_bytes(v2_gif_nul, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"],
                gif_nul,
            )
            v1_gif_nul = build_v2_or_v1_dat(
                self.aes, gif_nul, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A,
                aes_size=1024, xor_size=64,
            )
            self.assertEqual(img.decrypt_dat_bytes(v1_gif_nul, self.aes, [None])["bytes"], gif_nul)

            # 4. V2 aes_size == 0 full-XOR & xor_size == 0 & legacy XOR
            v2_zero_aes = build_v2_or_v1_dat(
                self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=0x3C,
                aes_size=0, xor_size=len(jpg),
            )
            self.assertEqual(
                img.decrypt_dat_bytes(v2_zero_aes, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"],
                jpg,
            )
            v2_zero_xor = build_v2_or_v1_dat(
                self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor,
                aes_size=1024, xor_size=0,
            )
            self.assertEqual(
                img.decrypt_dat_bytes(v2_zero_xor, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"],
                jpg,
            )
            self.assertEqual(img.decrypt_dat_bytes(bytes(v ^ 0xA7 for v in jpg), self.aes, [None])["bytes"], jpg)

    def test_v2_failure_never_leaks_uin_or_key_material(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root, uin="987654321")
            wrong_account = root / "wxid_other999_beef"
            wrong_account.mkdir()
            v2_jpg = build_v2_or_v1_dat(
                self.aes, synthetic_jpeg(), magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor
            )
            with self.assertRaises(RuntimeError) as caught:
                img.decrypt_dat_bytes(v2_jpg, self.aes, [None], account_dir=wrong_account, kvcomm_dir=kvcomm)
            msg = str(caught.exception)
            self.assertNotIn("987654321", msg)
            self.assertNotIn(self.v2_key.decode("ascii"), msg)
            self.assertNotIn("wxid_other999", msg)

    def test_resolve_ffmpeg_rejects_cwd_mixed_unc_and_network_drives(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            decoy_cwd = root / "untrusted_cwd"
            decoy_cwd.mkdir()
            (decoy_cwd / "ffmpeg.exe").write_bytes(b"decoy")
            trusted_bin = root / "trusted_bin"
            trusted_bin.mkdir()
            real_exe = trusted_bin / "ffmpeg.exe"
            real_exe.write_bytes(b"real")

            orig_cwd = os.getcwd()
            try:
                os.chdir(decoy_cwd)
                # Reject implicit CWD, explicit absolute CWD in PATH, relative dirs, and mixed-slash UNC
                with patch.dict(
                    os.environ,
                    {"PATH": os.pathsep.join([".", "relative_dir", str(decoy_cwd), r"\/server\share", r"/\server\share"])},
                ):
                    self.assertIsNone(img.resolve_ffmpeg())
                # Reject mapped network drive (DRIVE_REMOTE = 4)
                with patch.dict(os.environ, {"PATH": str(trusted_bin)}), \
                     patch.object(wc.kernel32, "GetDriveTypeW", return_value=4):
                    self.assertIsNone(img.resolve_ffmpeg())
                # Accept trusted local absolute directory
                with patch.dict(os.environ, {"PATH": f".{os.pathsep}{decoy_cwd}{os.pathsep}{trusted_bin}"}):
                    self.assertEqual(img.resolve_ffmpeg(), str(real_exe))
            finally:
                os.chdir(orig_cwd)

    def test_wxgf_caps_fail_closed_job_and_real_subprocess_stderr_deadlines(self) -> None:
        wxgf = synthetic_wxgf()
        flooded = b"wxgf" + (b"\x00\x00\x00\x01\x40\x01\xAA" * (img.MAX_WXGF_VPS_MARKERS + 5))
        with self.assertRaisesRegex(RuntimeError, "过多"):
            img.extract_wxgf_hevc_segments(flooded)

        def run_python_helper(code: str, *, max_bytes: int = 100_000, timeout: float = 0.45):
            orig_popen = img.subprocess.Popen

            def patched_popen(cmd, **kwargs):
                return orig_popen([sys.executable, "-c", code], **kwargs)

            t0 = time.monotonic()
            with patch.object(img.subprocess, "Popen", side_effect=patched_popen):
                res = img._run_ffmpeg_bounded("ignored", b"x", max_output_bytes=max_bytes, timeout=timeout)
            return res, time.monotonic() - t0

        # (a) Descendant retains STDERR after stdout closes and parent exits -> must honor deadline!
        (_, _, _, oversized_err, timed_out_err), dt_err = run_python_helper(
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'], stdout=subprocess.DEVNULL); sys.stdout.close(); sys.exit(0)",
            timeout=0.45,
        )
        self.assertTrue(timed_out_err)
        self.assertFalse(oversized_err)
        self.assertLess(dt_err, 2.5)

        # (b) Descendant retains STDOUT after parent exits -> killed at deadline!
        (_, _, _, oversized_out, timed_out_out), dt_out = run_python_helper(
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)']); sys.exit(0)",
            timeout=0.45,
        )
        self.assertTrue(timed_out_out)
        self.assertFalse(oversized_out)
        self.assertLess(dt_out, 2.5)

        # (c) Fail-closed when Job Object assignment fails on a real Windows process
        with patch.object(img, "_attach_process_job", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Job Object"):
                run_python_helper("import time; time.sleep(5)", timeout=1.0)

        # (d) Oversized stdout killed mid-stream
        (_, out_c, _, oversized_c, timed_out_c), dt_c = run_python_helper(
            "import sys; chunk = b'A' * 65536\nwhile True:\n try: sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n except OSError: break",
            max_bytes=120_000,
            timeout=3.0,
        )
        self.assertTrue(oversized_c)
        self.assertFalse(timed_out_c)
        self.assertLessEqual(len(out_c), 120_000)
        self.assertLess(dt_c, 2.5)

    def test_output_safety_junctions_namespaces_network_drives_and_volume_guid(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            account_a = root / self.account_folder
            account_a.mkdir()

            # Extended-length, mixed-slash UNC, and mapped network drive (DRIVE_REMOTE=4) rejected
            with self.assertRaises(ValueError):
                wc.assert_safe_output(account_a, Path("\\\\?\\" + str(root / "ext_out")))
            with self.assertRaises(ValueError):
                wc.assert_safe_output(account_a, Path(r"\/server\share\out"))
            with patch.object(wc.kernel32, "GetDriveTypeW", return_value=4):
                with self.assertRaises(ValueError):
                    wc.assert_safe_output(account_a, root / "remote_out")

            # Volume-GUID prefix must not be stripped into a relative path
            vol = Path(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\foo")
            self.assertEqual(wc._canonical_local_path(vol), vol)

            # Live & dangling junctions rejected
            junc_target = root / "junc_target"
            junc_target.mkdir()
            live_junc = root / "live_junc"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(live_junc), str(junc_target)],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(mk.returncode, 0)
            with self.assertRaisesRegex(ValueError, "重解析点|目录联接"):
                wc.assert_safe_output(account_a, live_junc / "out")
            junc_target.rmdir()
            with self.assertRaisesRegex(ValueError, "重解析点|目录联接"):
                wc.assert_safe_output(account_a, live_junc / "child")

            # Reserved filename guard
            self.assertFalse(os.path.isreserved(img._safe_dat_filename(Path("_CON.dat"), "jpg")))

    def test_order_independent_matching_verified_sizes_toctou_and_ambiguity(self) -> None:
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

            # Case 1: HD sibling has CLOSER mtime than mid (order-independence test!)
            # AND verify an exact-size shortlist verifies actual decrypted orig_size.
            mid_jpg = synthetic_jpeg(1600, seed=10)
            hd_png = synthetic_png(2600, seed=11)
            thumb_jpg = synthetic_jpeg(400, seed=12)
            mid_md5 = hashlib.md5(mid_jpg).hexdigest()

            p_mid = img_dir / "stem0001.dat"
            p_hd = img_dir / "stem0001_h.dat"
            p_thumb = img_dir / "stem0001_t.dat"
            p_mid.write_bytes(build_v2_or_v1_dat(self.aes, mid_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_hd.write_bytes(build_v2_or_v1_dat(self.aes, hd_png, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            p_thumb.write_bytes(build_v2_or_v1_dat(self.aes, thumb_jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor))
            # Make HD closer in mtime so Tier 1 inspects HD BEFORE mid!
            os.utime(p_hd, (send_time, send_time))
            os.utime(p_mid, (send_time + 5, send_time + 5))
            os.utime(p_thumb, (send_time + 10, send_time + 10))

            msg = {
                "message_id": f"message_0.db:Msg_{chat_hash}:1",
                "local_id": 1,
                "conversation_id": user,
                "conversation_name": "Alice",
                "sender_id": user,
                "sender_name": "Alice",
                "send_time": send_time,
                "send_time_iso_utc": wc._timestamp_to_utc_iso(send_time),
                "image_meta": {
                    "md5": mid_md5,
                    "length": len(mid_jpg),
                    "hd_length": len(hd_png),
                    "thumb_length": len(thumb_jpg),
                },
            }
            res = img._locate_and_decrypt_message(msg, chat_hash, account_dir, self.aes, [None], prefer="best", kvcomm_dir=kvcomm)
            self.assertEqual(res["variant"], "hd")
            self.assertEqual(res["match_method"], "exact_md5_sibling")
            self.assertEqual(res["bytes"], hd_png)
            self.assertIn("hd", res["available_variants"])
            self.assertIn("mid", res["available_variants"])

            # Case 2: Wrong hd_length on _h.dat must NOT promote _h.dat even for exact_md5 stem
            msg_bad_hd = {**msg, "image_meta": {**msg["image_meta"], "hd_length": len(hd_png) + 100}}
            res_no_hd = img._locate_and_decrypt_message(msg_bad_hd, chat_hash, account_dir, self.aes, [None], prefer="best", kvcomm_dir=kvcomm)
            self.assertEqual(res_no_hd["variant"], "mid")
            self.assertEqual(res_no_hd["match_method"], "exact_md5")

            # Case 3: Thumbnail closer in mtime than HD (with no JPEG mid on disk) still promotes to HD!
            p_mid.unlink()
            os.utime(p_thumb, (send_time, send_time))
            os.utime(p_hd, (send_time + 15, send_time + 15))
            res_thumb_to_hd = img._locate_and_decrypt_message(msg, chat_hash, account_dir, self.aes, [None], prefer="best", kvcomm_dir=kvcomm)
            self.assertEqual(res_thumb_to_hd["variant"], "hd")
            self.assertEqual(res_thumb_to_hd["bytes"], hd_png)

            # Case 4: Possible padded/unpadded payload size shortlist MUST verify decrypted orig_size
            # Build two V1 PNGs of 238 bytes (padded -> peek {238, 254}) and 254 bytes (actual 254)
            for f in img_dir.glob("*.dat"):
                f.unlink()
            png_238 = synthetic_png(238, seed=31)
            png_254 = synthetic_png(254, seed=32)
            self.assertEqual(len(png_238), 238)
            self.assertEqual(len(png_254), 254)
            p_x = img_dir / "x001.dat"
            p_y = img_dir / "y001.dat"
            p_x.write_bytes(build_v2_or_v1_dat(self.aes, png_238, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A, aes_size=128, xor_size=32, add_pkcs7_padding=True))
            p_y.write_bytes(build_v2_or_v1_dat(self.aes, png_254, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A, aes_size=128, xor_size=32, add_pkcs7_padding=True))
            os.utime(p_x, (send_time, send_time))
            os.utime(p_y, (send_time + 5, send_time + 5))
            msg_254 = {**msg, "image_meta": {"length": 254}}
            res_254 = img._locate_and_decrypt_message(msg_254, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)
            self.assertEqual(res_254["bytes"], png_254)

            # Case 5: Variant-specific size check: length=254, thumb_length=238 must NOT match 238B mid p_x
            p_y.unlink()
            msg_variant = {**msg, "image_meta": {"length": 254, "thumb_length": 238}}
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                img._locate_and_decrypt_message(msg_variant, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)

            # Case 6: TOCTOU file replacement between inspection and final decryption is rejected
            p_y.write_bytes(build_v2_or_v1_dat(self.aes, png_254, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A, aes_size=128, xor_size=32))
            msg_toctou = {**msg, "image_meta": {"md5": hashlib.md5(png_254).hexdigest(), "length": 254}}
            orig_decrypt = img.decrypt_dat_file
            calls = [0]

            def swap_on_second_read(path, *a, **kw):
                res_d = orig_decrypt(path, *a, **kw)
                if path.resolve() == p_y.resolve():
                    calls[0] += 1
                    if calls[0] == 1:
                        # Swap file contents on disk right after candidate verification!
                        p_y.write_bytes(build_v2_or_v1_dat(self.aes, synthetic_png(254, seed=99), magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A, aes_size=128, xor_size=32))
                return res_d

            with patch.object(img, "decrypt_dat_file", side_effect=swap_on_second_read):
                with self.assertRaisesRegex(RuntimeError, "发生变化|复验"):
                    img._locate_and_decrypt_message(msg_toctou, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)

            # Case 7: Empty --message-id "" is rejected cleanly before query
            snap = root / "snapshot"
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
                c.execute(f"CREATE TABLE {table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)")
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, source_db), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "--message-id"):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=7,
                        message_id="",
                        list_only=False,
                        dat=None,
                        out_dir=str(root / "empty_mid_out"),
                    )
                )

            # Case 8: Candidate decrypt budget stops unbounded inspection cleanly
            with patch.object(img, "MAX_CANDIDATE_DECRYPTS_PER_MESSAGE", 1):
                for i in range(3):
                    pf = img_dir / f"dup_{i}.dat"
                    pf.write_bytes(build_v2_or_v1_dat(self.aes, synthetic_png(254, seed=50 + i), magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A))
                    os.utime(pf, (send_time, send_time))
                msg_miss = {**msg, "image_meta": {"md5": "0" * 32, "length": 254}}
                with self.assertRaisesRegex(RuntimeError, "预算"):
                    img._locate_and_decrypt_message(msg_miss, chat_hash, account_dir, self.aes, [None], kvcomm_dir=kvcomm)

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
