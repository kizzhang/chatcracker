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


def synthetic_jpeg(size: int = 2048, seed: int = 1) -> bytes:
    body = bytes((i * 13 + seed) % 251 for i in range(max(32, size - 6)))
    return b"\xff\xd8\xff\xe0" + body + b"\xff\xd9"


def synthetic_png(size: int = 2048, seed: int = 2) -> bytes:
    ihdr = b"\x00\x00\x00\x0dIHDR" + bytes(17)
    body = bytes((i * 17 + seed) % 251 for i in range(max(32, size - 8 - len(ihdr) - 8)))
    return b"\x89PNG\r\n\x1a\n" + ihdr + body + b"IEND\xaeB`\x82"


def synthetic_gif(size: int = 512, seed: int = 3) -> bytes:
    body = bytes((i * 7 + seed) % 251 for i in range(max(16, size - 7)))
    return b"GIF89a" + body + b"\x3b"


def synthetic_wxgf() -> bytes:
    # Header intentionally includes a decoy 00 00 00 01 before two HEVC VPS streams:
    # a tiny alpha-mask stream followed by a larger primary RGB stream.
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

    def test_detect_and_validate_containers_reject_truncated_payloads(self) -> None:
        self.assertEqual(img.detect_image_format(b"\x89PNG\r\n\x1a\n1234"), "png")
        self.assertEqual(img.detect_image_format(b"\xff\xd8\xff\xe0\x00\x10JFIF"), "jpg")
        self.assertEqual(img.detect_image_format(b"GIF89a\x01\x00"), "gif")
        self.assertEqual(img.detect_image_format(b"RIFF\x10\x00\x00\x00WEBP"), "webp")
        self.assertEqual(img.detect_image_format(b"wxgf\x00\x00\x00\x00"), "wxgf")
        self.assertEqual(img.detect_image_format(b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), "bmp")
        self.assertIsNone(img.detect_image_format(b"BM\x36\x00\x00\x00\xde\xad\xbe\xef\x36\x00\x00\x00"))
        self.assertIsNone(img.detect_image_format(b"RIFF\x10\x00\x00\x00WAVE"))

        # Truncated plaintext images with valid magic bytes must be rejected
        for bad in (
            b"\x89PNG\r\n\x1a\n" + b"\x00" * 8,
            b"GIF89a" + b"\x00" * 10,
            b"\xff\xd8\xff\xe0" + b"\x00" * 12,
            b"RIFF\xff\x00\x00\x00WEBP" + b"\x00" * 8,
            b"wxgf" + b"\x00" * 20,
        ):
            with self.assertRaisesRegex(RuntimeError, "不完整|损坏"):
                img.decrypt_dat_bytes(bad, self.aes, [None])

    def test_extract_image_meta_redacts_secrets_and_handles_malformed_numbers(self) -> None:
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
        dumped = json.dumps(meta)
        for secret in ("SECRET_AES_KEY", "SECRET_THUMB_KEY", "SECRET_TOK", "aeskey"):
            self.assertNotIn(secret, dumped)
        self.assertIsNone(img.extract_image_meta('<!DOCTYPE foo><msg><img md5="0123456789abcdef0123456789abcdef"/></msg>'))

        # Superscript Unicode digits and >4300-digit numbers must not crash query
        weird_xml = (
            '<msg><img md5="0123456789abcdef0123456789abcdef" '
            'length="\u00b2" hdlength="' + ("9" * 4305) + '" cdnthumblength="512" /></msg>'
        )
        weird_meta = img.extract_image_meta(weird_xml)
        self.assertEqual(
            weird_meta,
            {"md5": "0123456789abcdef0123456789abcdef", "thumb_length": 512},
        )

    def test_v2_v1_legacy_xor_zero_aes_gif_and_plain_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root)
            account_dir = root / self.account_folder
            account_dir.mkdir()

            # 1. V2 JPEG (PKCS#7 padded)
            jpg = synthetic_jpeg(2200, seed=7)
            v2_jpg = build_v2_or_v1_dat(
                self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor
            )
            res = img.decrypt_dat_bytes(v2_jpg, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)
            self.assertEqual(res["encryption"], "v2")
            self.assertEqual(res["output_format"], "jpg")
            self.assertEqual(res["bytes"], jpg)
            self.assertEqual(res["orig_md5"], hashlib.md5(jpg).hexdigest())

            # 2. V2 PNG (unpadded multiple-of-16 AES section whose final byte is 0x01,
            #    with a NONEMPTY raw middle section followed by an XOR tail)
            ihdr = b"\x00\x00\x00\x0dIHDR" + bytes(17)
            png_body = (
                b"\x89PNG\r\n\x1a\n"
                + ihdr
                + b"A" * (1024 - 8 - len(ihdr) - 1)
                + b"\x01"
                + b"M" * 512
                + b"B" * 64
                + b"IEND\xaeB`\x82"
            )
            v2_unpadded = build_v2_or_v1_dat(
                self.aes,
                png_body,
                magic=img.DAT_V2_MAGIC,
                key16=self.v2_key,
                xor_byte=self.v2_xor,
                aes_size=1024,
                xor_size=64,
                add_pkcs7_padding=False,
            )
            res_unpadded = img.decrypt_dat_bytes(v2_unpadded, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)
            self.assertEqual(res_unpadded["bytes"], png_body)

            # 2b. V1 JPEG (unpadded multiple-of-16 AES + nonempty raw middle + XOR tail)
            v1_unpadded = build_v2_or_v1_dat(
                self.aes,
                jpg,
                magic=img.DAT_V1_MAGIC,
                key16=img.DAT_V1_KEY,
                xor_byte=0x5A,
                aes_size=1024,
                xor_size=64,
                add_pkcs7_padding=False,
            )
            res_v1_unpadded = img.decrypt_dat_bytes(v1_unpadded, self.aes, [None])
            self.assertEqual(res_v1_unpadded["bytes"], jpg)
            dat_unpadded = root / "unpadded_v2.dat"
            dat_unpadded.write_bytes(v2_unpadded)
            self.assertIn(len(png_body), img.peek_dat_payload_sizes(dat_unpadded))

            # 3. V1 PNG (fixed AES key + inferred PNG IEND XOR trailer)
            png = synthetic_png(1800, seed=11)
            v1_png = build_v2_or_v1_dat(
                self.aes, png, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A
            )
            res_v1 = img.decrypt_dat_bytes(v1_png, self.aes, [None])
            self.assertEqual(res_v1["encryption"], "v1")
            self.assertEqual(res_v1["bytes"], png)

            # 4. V2 aes_size == 0 full-XOR payload (no AES blocks) & xor_size == 0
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

            # 5. V2 GIF with alternate XOR tail byte (differs from default_xor)
            gif = synthetic_gif(1400, seed=13)
            alt_xor = (self.v2_xor ^ 0x33) & 0xFF
            v2_gif = build_v2_or_v1_dat(
                self.aes, gif, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=alt_xor,
                aes_size=1024, xor_size=64,
            )
            self.assertEqual(
                img.decrypt_dat_bytes(v2_gif, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)["bytes"],
                gif,
            )

            # 6. Legacy WeChat 3.x single-byte XOR & plain passthrough
            xor_jpg = bytes(v ^ 0xA7 for v in jpg)
            self.assertEqual(img.decrypt_dat_bytes(xor_jpg, self.aes, [None])["bytes"], jpg)
            self.assertEqual(img.decrypt_dat_bytes(jpg, self.aes, [None])["bytes"], jpg)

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

    def test_resolve_ffmpeg_ignores_cwd_hijack(self) -> None:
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
                with patch.dict(os.environ, {"PATH": f".{os.pathsep}relative_dir"}):
                    self.assertIsNone(img.resolve_ffmpeg())
                with patch.dict(os.environ, {"PATH": f".{os.pathsep}{trusted_bin}"}):
                    self.assertEqual(img.resolve_ffmpeg(), str(real_exe))
            finally:
                os.chdir(orig_cwd)

    def test_wxgf_segments_bounded_ffmpeg_and_real_subprocess_deadlines(self) -> None:
        wxgf = synthetic_wxgf()
        segments = img.extract_wxgf_hevc_segments(wxgf)
        self.assertEqual(len(segments), 2)
        self.assertGreater(len(segments[0]), len(segments[1]))

        # Excess VPS markers rejected without materializing unbounded slices
        flooded = b"wxgf" + (b"\x00\x00\x00\x01\x40\x01\xAA" * (img.MAX_WXGF_VPS_MARKERS + 5))
        with self.assertRaisesRegex(RuntimeError, "过多"):
            img.extract_wxgf_hevc_segments(flooded)

        # Within marker cap but > MAX_WXGF_SEGMENTS returns only top-K largest spans
        multi = b"wxgf" + b"".join(
            b"\x00\x00\x00\x01\x40\x01" + bytes([i]) * (20 + i * 10)
            for i in range(img.MAX_WXGF_SEGMENTS + 4)
        )
        top = img.extract_wxgf_hevc_segments(multi)
        self.assertEqual(len(top), img.MAX_WXGF_SEGMENTS)
        self.assertTrue(all(len(top[i]) >= len(top[i + 1]) for i in range(len(top) - 1)))

        # Mocked normal conversion + missing ffmpeg hint
        fake_png = synthetic_png(256, seed=99)
        captured_inputs: list[bytes] = []

        def fake_bounded(ffmpeg, stream, **kwargs):
            captured_inputs.append(stream)
            return 0, fake_png, b"", False, False

        with patch.object(img, "resolve_ffmpeg", return_value="C:\\bin\\ffmpeg.exe"), \
             patch.object(img, "_run_ffmpeg_bounded", side_effect=fake_bounded):
            self.assertEqual(img.convert_wxgf_to_png(wxgf), fake_png)
        self.assertEqual(captured_inputs[0], segments[0])

        with patch.object(img, "resolve_ffmpeg", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "--raw-wxgf"):
                img.convert_wxgf_to_png(wxgf)

        # Real subprocess tests: (a) stdout closed early while staying alive,
        # (b) descendant retaining stdout pipe, (c) oversized stdout killed mid-stream
        def run_python_helper(code: str, *, max_bytes: int = 100_000, timeout: float = 0.4):
            orig_popen = img.subprocess.Popen

            def patched_popen(cmd, **kwargs):
                return orig_popen([sys.executable, "-c", code], **kwargs)

            t0 = time.monotonic()
            with patch.object(img.subprocess, "Popen", side_effect=patched_popen):
                res = img._run_ffmpeg_bounded("ignored", b"x", max_output_bytes=max_bytes, timeout=timeout)
            return res, time.monotonic() - t0

        # (a) Closed stdout early, process stays alive past deadline
        (_, _, _, oversized_a, timed_out_a), dt_a = run_python_helper(
            "import sys, time; sys.stdout.close(); time.sleep(5)", timeout=0.35
        )
        self.assertTrue(timed_out_a)
        self.assertFalse(oversized_a)
        self.assertLess(dt_a, 2.5)

        # (b) Descendant inherits stdout pipe and sleeps past deadline
        (_, _, _, oversized_b, timed_out_b), dt_b = run_python_helper(
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)']); sys.exit(0)",
            timeout=0.4,
        )
        self.assertTrue(timed_out_b)
        self.assertFalse(oversized_b)
        self.assertLess(dt_b, 2.5)

        # (c) Oversized stdout killed mid-stream
        (_, out_c, _, oversized_c, timed_out_c), dt_c = run_python_helper(
            "import sys; chunk = b'A' * 65536\nwhile True:\n try: sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n except OSError: break",
            max_bytes=120_000,
            timeout=3.0,
        )
        self.assertTrue(oversized_c)
        self.assertFalse(timed_out_c)
        self.assertLessEqual(len(out_c), 120_000)
        self.assertLess(dt_c, 2.5)

    def test_output_safety_blocks_junctions_namespaces_and_dual_account_overrides(self) -> None:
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
            dat_file.write_bytes(
                build_v2_or_v1_dat(self.aes, jpg, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            )

            # 1. Extended-length namespace rejected
            with self.assertRaises(ValueError):
                wc.assert_safe_output(account_a, Path("\\\\?\\" + str(root / "ext_out")))
            with self.assertRaises(ValueError):
                wc.assert_safe_output(Path("\\\\?\\" + str(account_a)), account_a / "sub_out")

            # 2. Live and dangling Windows directory junctions rejected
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
            junc_target.rmdir()  # live_junc is now dangling
            with self.assertRaisesRegex(ValueError, "重解析点|目录联接"):
                wc.assert_safe_output(account_a, live_junc)
            with self.assertRaisesRegex(ValueError, "重解析点|目录联接"):
                wc.assert_safe_output(account_a, live_junc / "child")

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

            # 4. Direct mode rejects irrelevant snapshot flags
            with self.assertRaisesRegex(ValueError, "不支持快照筛选参数"):
                img.dispatch(
                    Namespace(
                        dat=str(dat_file),
                        decrypted_dir=None,
                        conversation_id="alice",
                        out_dir=str(root / "bad_flags"),
                        kvcomm_dir=str(kvcomm),
                    )
                )

            # 5. Reserved Windows filenames are safely prefixed
            reserved_name = img._safe_dat_filename(Path("_CON.dat"), "jpg")
            self.assertFalse(os.path.isreserved(reserved_name))

    def test_snapshot_matching_integrity_ambiguity_and_partial_write_cleanup(self) -> None:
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
            later_ym = "2027-01"
            img_dir = account_dir / "msg" / "attach" / chat_hash / ym / "Img"
            later_dir = account_dir / "msg" / "attach" / chat_hash / later_ym / "Img"
            img_dir.mkdir(parents=True)
            later_dir.mkdir(parents=True)

            # Target image actually downloaded in a later month (exact MD5)
            real_mid = synthetic_jpeg(1600, seed=71)
            real_hd = synthetic_png(3000, seed=72)
            real_md5 = hashlib.md5(real_mid).hexdigest()
            for suffix, payload in ((".dat", real_mid), ("_h.dat", real_hd)):
                p = later_dir / f"realstem0001{suffix}"
                p.write_bytes(
                    build_v2_or_v1_dat(self.aes, payload, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
                )
                os.utime(p, (send_time + 86400 * 20, send_time + 86400 * 20))

            # Distractor in message month: same-size thumbnail + MD5-contradicted mid + 0-byte stub
            wrong_mid = synthetic_jpeg(1600, seed=88)
            wrong_thumb = synthetic_jpeg(500, seed=89)
            for suffix, payload in ((".dat", wrong_mid), ("_t.dat", wrong_thumb)):
                p = img_dir / f"wrongstem001{suffix}"
                p.write_bytes(
                    build_v2_or_v1_dat(self.aes, payload, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
                )
                os.utime(p, (send_time, send_time))
            stub = img_dir / "emptystub001.dat"
            stub.write_bytes(b"")
            os.utime(stub, (send_time, send_time))

            xml = (
                f'<msg><img aeskey="DO_NOT_LEAK" md5="{real_md5}" '
                f'length="{len(real_mid)}" hdlength="{len(real_hd)}" '
                f'cdnthumblength="{len(wrong_thumb)}" /></msg>'
            )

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
            # Two shards both contain local_id=7 to test ambiguity detection!
            for shard_name, t_val in (("message_0.db", send_time), ("message_1.db", send_time + 60)):
                with writable(db / "message" / shard_name) as c:
                    c.execute("CREATE TABLE Name2Id(user_name)")
                    c.execute("INSERT INTO Name2Id VALUES('alice')")
                    c.execute(
                        f"CREATE TABLE {table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)"
                    )
                    c.execute(f"INSERT INTO {table} VALUES(7,700,1,?,1,3,?,NULL)", (t_val, xml))
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, source_db), encoding="utf-8")

            # 1. Ambiguous --local-id across shards is rejected with guidance to use --message-id
            with self.assertRaisesRegex(ValueError, "--message-id"):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=7,
                        list_only=False,
                        dat=None,
                        out_dir=str(root / "ambig_out"),
                        kvcomm_dir=str(kvcomm),
                    )
                )

            # 2. Exact --message-id beats same-month wrong _t.dat via cross-month exact_md5
            #    and labels HD sibling promotion honestly as exact_md5_sibling
            out_best = root / "out_best"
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
                        out_dir=str(out_best),
                        kvcomm_dir=str(kvcomm),
                        prefer="best",
                    )
                )
            self.assertEqual(rc, 0)
            item = json.loads(stdout.getvalue())["images"][0]
            self.assertEqual(item["match_method"], "exact_md5_sibling")
            self.assertEqual(item["variant"], "hd")
            self.assertEqual(Path(item["output_path"]).read_bytes(), real_hd)

            # 3. Removing later-month files must NOT resurrect wrongstem001 via wrongstem001_t.dat
            for f in later_dir.glob("*.dat"):
                f.unlink()
            with self.assertRaisesRegex(RuntimeError, "未找到"):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        message_id=f"message_0.db:{table}:7",
                        list_only=False,
                        dat=None,
                        out_dir=str(root / "must_not_match"),
                        kvcomm_dir=str(kvcomm),
                        prefer="best",
                    )
                )
            self.assertFalse((root / "must_not_match").exists())

            # 4. Untrusted UNC manifest source is ignored safely in --list without probing network
            (snap / "snapshot_manifest.json").write_text(
                manifest_with_dbs(db, r"\\untrusted.invalid\share\db_storage"), encoding="utf-8"
            )
            list_out = io.StringIO()
            with redirect_stdout(list_out):
                rc = q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        list_only=True,
                        dat=None,
                    )
                )
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(list_out.getvalue())["local_attach_dir_present"])

            # 5. Partial batch write failure cleans truncated file from published directory
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, source_db), encoding="utf-8")
            (later_dir / "realstem0001.dat").write_bytes(
                build_v2_or_v1_dat(self.aes, real_mid, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            )
            orig_open = Path.open
            write_calls = [0]

            def fail_second_write(self_path, mode="r", *a, **kw):
                handle = orig_open(self_path, mode, *a, **kw)
                if mode == "xb":
                    write_calls[0] += 1
                    if write_calls[0] == 2:
                        orig_write = handle.write

                        def partial_then_fail(buf):
                            orig_write(buf[:16])
                            raise OSError("simulated disk full")

                        handle.write = partial_then_fail
                return handle

            out_partial = root / "out_partial"
            partial_out = io.StringIO()
            with patch.object(Path, "open", fail_second_write), redirect_stdout(partial_out):
                rc = q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        limit=2,
                        list_only=False,
                        dat=None,
                        out_dir=str(out_partial),
                        kvcomm_dir=str(kvcomm),
                        prefer="mid",
                    )
                )
            self.assertEqual(rc, 1)
            published_files = list(out_partial.iterdir())
            self.assertEqual(len(published_files), 1)
            self.assertEqual(published_files[0].read_bytes(), real_mid)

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
