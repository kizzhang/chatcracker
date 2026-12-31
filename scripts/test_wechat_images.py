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
import tempfile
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
    body = bytes((i * 17 + seed) % 251 for i in range(max(32, size - 16)))
    return b"\x89PNG\r\n\x1a\n" + body + b"IEND\xaeB`\x82"


def synthetic_wxgf() -> bytes:
    # Header intentionally includes a decoy 00 00 00 01 before two HEVC VPS streams:
    # a tiny alpha-mask stream followed by a larger primary RGB stream.
    header = b"wxgf" + b"\x00" * 12 + b"\x00\x00\x00\x01\x99\x99" + b"\x00" * 10
    alpha_stream = b"\x00\x00\x00\x01\x40\x01" + b"\x11" * 48
    rgb_stream = b"\x00\x00\x00\x01\x40\x01" + b"\x22" * 512
    return header + alpha_stream + rgb_stream


def manifest_with_dbs(db_dir: Path, source: Path) -> str:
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

    def test_detect_image_format_avoids_short_bmp_false_positive(self) -> None:
        self.assertEqual(img.detect_image_format(b"\x89PNG\r\n\x1a\n1234"), "png")
        self.assertEqual(img.detect_image_format(b"\xff\xd8\xff\xe0\x00\x10JFIF"), "jpg")
        self.assertEqual(img.detect_image_format(b"GIF89a\x01\x00"), "gif")
        self.assertEqual(img.detect_image_format(b"RIFF\x10\x00\x00\x00WEBP"), "webp")
        self.assertEqual(img.detect_image_format(b"wxgf\x00\x00\x00\x00"), "wxgf")
        self.assertEqual(img.detect_image_format(b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), "bmp")
        # Non-zero BMP reserved bytes must not match as BMP
        self.assertIsNone(img.detect_image_format(b"BM\x36\x00\x00\x00\xde\xad\xbe\xef\x36\x00\x00\x00"))
        self.assertIsNone(img.detect_image_format(b"RIFF\x10\x00\x00\x00WAVE"))

    def test_extract_image_meta_redacts_secrets_and_rejects_doctype(self) -> None:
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

    def test_v2_v1_legacy_xor_and_plain_round_trips(self) -> None:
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
            box = [None]
            res = img.decrypt_dat_bytes(v2_jpg, self.aes, box, account_dir=account_dir, kvcomm_dir=kvcomm)
            self.assertEqual(res["encryption"], "v2")
            self.assertEqual(res["output_format"], "jpg")
            self.assertEqual(res["bytes"], jpg)
            self.assertEqual(res["orig_md5"], hashlib.md5(jpg).hexdigest())

            # 2. V2 PNG (unpadded multiple-of-16 AES section whose final byte is 0x01)
            png_body = b"\x89PNG\r\n\x1a\n" + b"A" * 1015 + b"\x01" + b"B" * 200 + b"IEND\xaeB`\x82"
            v2_unpadded = build_v2_or_v1_dat(
                self.aes,
                png_body,
                magic=img.DAT_V2_MAGIC,
                key16=self.v2_key,
                xor_byte=self.v2_xor,
                aes_size=1024,
                xor_size=len(png_body) - 1024,
                add_pkcs7_padding=False,
            )
            res_unpadded = img.decrypt_dat_bytes(v2_unpadded, self.aes, [None], account_dir=account_dir, kvcomm_dir=kvcomm)
            self.assertEqual(res_unpadded["bytes"], png_body)

            # 3. V1 PNG (fixed AES key + inferred PNG IEND XOR trailer)
            png = synthetic_png(1800, seed=11)
            v1_png = build_v2_or_v1_dat(
                self.aes, png, magic=img.DAT_V1_MAGIC, key16=img.DAT_V1_KEY, xor_byte=0x5A
            )
            res_v1 = img.decrypt_dat_bytes(v1_png, self.aes, [None])
            self.assertEqual(res_v1["encryption"], "v1")
            self.assertEqual(res_v1["output_format"], "png")
            self.assertEqual(res_v1["bytes"], png)

            # 4. Legacy WeChat 3.x single-byte XOR
            xor_jpg = bytes(v ^ 0xA7 for v in jpg)
            res_xor = img.decrypt_dat_bytes(xor_jpg, self.aes, [None])
            self.assertEqual(res_xor["encryption"], "legacy_xor")
            self.assertEqual(res_xor["bytes"], jpg)

            # 5. Plain image passthrough
            res_plain = img.decrypt_dat_bytes(jpg, self.aes, [None])
            self.assertEqual(res_plain["encryption"], "plain")
            self.assertEqual(res_plain["bytes"], jpg)

    def test_v2_failure_never_leaks_uin_or_key_material(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root, uin="987654321")
            wrong_account = root / "wxid_other999_beef"
            wrong_account.mkdir()
            v2_jpg = build_v2_or_v1_dat(
                self.aes,
                synthetic_jpeg(),
                magic=img.DAT_V2_MAGIC,
                key16=self.v2_key,
                xor_byte=self.v2_xor,
            )
            with self.assertRaises(RuntimeError) as caught:
                img.decrypt_dat_bytes(v2_jpg, self.aes, [None], account_dir=wrong_account, kvcomm_dir=kvcomm)
            msg = str(caught.exception)
            self.assertNotIn("987654321", msg)
            self.assertNotIn(self.v2_key.decode("ascii"), msg)
            self.assertNotIn("wxid_other999", msg)

    def test_wxgf_prefers_largest_hevc_rgb_segment_over_alpha_plane(self) -> None:
        wxgf = synthetic_wxgf()
        segments = img.extract_wxgf_hevc_segments(wxgf)
        self.assertEqual(len(segments), 2)
        self.assertGreater(len(segments[0]), len(segments[1]))
        self.assertTrue(segments[0].startswith(b"\x00\x00\x00\x01\x40\x01\x22"))

        fake_png = synthetic_png(256, seed=99)
        captured_inputs: list[bytes] = []

        def fake_run(cmd, input=None, **kwargs):
            captured_inputs.append(input)
            return subprocess.CompletedProcess(cmd, 0, stdout=fake_png, stderr=b"")

        with patch.object(img.shutil, "which", return_value="ffmpeg.exe"), \
             patch.object(img.subprocess, "run", side_effect=fake_run):
            out = img.convert_wxgf_to_png(wxgf)
        self.assertEqual(out, fake_png)
        self.assertEqual(captured_inputs[0], segments[0])

        with patch.object(img.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "--raw-wxgf"):
                img.convert_wxgf_to_png(wxgf)

    def test_dat_mode_end_to_end_and_output_safety(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            kvcomm = self.make_kvcomm(root)
            account_dir = root / self.account_folder
            chat_hash = hashlib.md5(b"alice").hexdigest()
            img_dir = account_dir / "msg" / "attach" / chat_hash / "2026-12" / "Img"
            img_dir.mkdir(parents=True)

            wxgf = synthetic_wxgf()
            dat_file = img_dir / "deadbeef00112233.dat"
            dat_file.write_bytes(
                build_v2_or_v1_dat(self.aes, wxgf, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
            )
            before_bytes = dat_file.read_bytes()

            # Reject output inside account dir
            with self.assertRaises(ValueError):
                img.dispatch(
                    Namespace(
                        dat=str(dat_file),
                        decrypted_dir=None,
                        out_dir=str(account_dir / "leak_out"),
                        kvcomm_dir=str(kvcomm),
                        raw_wxgf=True,
                    )
                )

            # Successful --raw-wxgf direct decrypt (auto-infers account_dir from dat path)
            out_dir = root / "dat_out"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = img.dispatch(
                    Namespace(
                        dat=str(dat_file),
                        decrypted_dir=None,
                        out_dir=str(out_dir),
                        kvcomm_dir=str(kvcomm),
                        raw_wxgf=True,
                    )
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertTrue(payload["success"] and payload["complete"] and not payload["keys_persisted"])
            self.assertNotIn(self.uin, stdout.getvalue())
            self.assertNotIn(self.v2_key.decode("ascii"), stdout.getvalue())
            out_file = Path(payload["images"][0]["output_path"])
            self.assertEqual(out_file.read_bytes(), wxgf)
            self.assertEqual(dat_file.read_bytes(), before_bytes)

            # Reject existing output directory on retry
            with self.assertRaises(FileExistsError):
                img.dispatch(
                    Namespace(
                        dat=str(dat_file),
                        decrypted_dir=None,
                        out_dir=str(out_dir),
                        kvcomm_dir=str(kvcomm),
                        raw_wxgf=True,
                    )
                )

    def test_snapshot_list_and_decrypt_with_variant_preference(self) -> None:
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

            hd_png = synthetic_png(3000, seed=21)
            mid_jpg = synthetic_jpeg(1600, seed=22)
            thumb_jpg = synthetic_jpeg(600, seed=23)
            stem = "abcdef0123456789"
            for suffix, payload in (("_h.dat", hd_png), (".dat", mid_jpg), ("_t.dat", thumb_jpg)):
                p = img_dir / f"{stem}{suffix}"
                p.write_bytes(
                    build_v2_or_v1_dat(self.aes, payload, magic=img.DAT_V2_MAGIC, key16=self.v2_key, xor_byte=self.v2_xor)
                )
                os.utime(p, (send_time, send_time))

            mid_md5 = hashlib.md5(mid_jpg).hexdigest()
            xml = (
                f'<msg><img aeskey="DO_NOT_LEAK" md5="{mid_md5}" '
                f'length="{len(mid_jpg)}" hdlength="{len(hd_png)}" '
                f'cdnthumblength="{len(thumb_jpg)}" /></msg>'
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
            with writable(db / "message/message_0.db") as c:
                c.execute("CREATE TABLE Name2Id(user_name)")
                c.execute("INSERT INTO Name2Id VALUES('alice')")
                c.execute(
                    f"CREATE TABLE {table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)"
                )
                c.execute(f"INSERT INTO {table} VALUES(7,700,1,?,1,3,?,NULL)", (send_time, xml))
                c.execute(f"INSERT INTO {table} VALUES(8,800,1,?,2,1,'普通文本',NULL)", (send_time + 5,))
            (snap / "snapshot_manifest.json").write_text(manifest_with_dbs(db, source_db), encoding="utf-8")

            # 1. --list mode returns only image message with redacted metadata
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
            listed = json.loads(list_out.getvalue())
            self.assertTrue(listed["success"] and listed["local_attach_dir_present"])
            self.assertEqual(listed["count"], 1)
            self.assertEqual(listed["images"][0]["local_id"], 7)
            self.assertEqual(listed["images"][0]["image_meta"]["md5"], mid_md5)
            self.assertNotIn("DO_NOT_LEAK", list_out.getvalue())

            # 2. Decrypt with --prefer best picks HD PNG via exact MD5 match
            out_best = root / "out_best"
            dec_out = io.StringIO()
            with redirect_stdout(dec_out):
                rc = q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=7,
                        list_only=False,
                        dat=None,
                        out_dir=str(out_best),
                        kvcomm_dir=str(kvcomm),
                        prefer="best",
                        raw_wxgf=False,
                    )
                )
            self.assertEqual(rc, 0)
            res_best = json.loads(dec_out.getvalue())
            self.assertTrue(res_best["success"] and res_best["complete"])
            item = res_best["images"][0]
            self.assertEqual(item["match_method"], "exact_md5")
            self.assertEqual(item["variant"], "hd")
            self.assertEqual(item["output_format"], "png")
            self.assertEqual(Path(item["output_path"]).read_bytes(), hd_png)

            # 3. Decrypt with --prefer thumb picks thumbnail JPG
            out_thumb = root / "out_thumb"
            dec_thumb = io.StringIO()
            with redirect_stdout(dec_thumb):
                rc = q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=7,
                        list_only=False,
                        dat=None,
                        out_dir=str(out_thumb),
                        kvcomm_dir=str(kvcomm),
                        prefer="thumb",
                        raw_wxgf=False,
                    )
                )
            self.assertEqual(rc, 0)
            item_thumb = json.loads(dec_thumb.getvalue())["images"][0]
            self.assertEqual(item_thumb["variant"], "thumb")
            self.assertEqual(Path(item_thumb["output_path"]).read_bytes(), thumb_jpg)

            # 4. Refuse writing inside the immutable snapshot directory
            with self.assertRaises(ValueError):
                q.dispatch(
                    Namespace(
                        command="image",
                        decrypted_dir=str(snap),
                        conversation_id="alice",
                        local_id=7,
                        list_only=False,
                        dat=None,
                        out_dir=str(snap / "nested_images"),
                        kvcomm_dir=str(kvcomm),
                        prefer="best",
                    )
                )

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
