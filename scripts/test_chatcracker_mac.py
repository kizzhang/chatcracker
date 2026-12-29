"""Synthetic regression tests for ChatCracker macOS; no real account data accessed."""
from __future__ import annotations

from argparse import Namespace
from contextlib import closing, contextmanager, redirect_stdout
import ctypes
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest
import unittest.mock

if sys.platform != 'darwin':
    raise unittest.SkipTest('macOS only')

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import macos_crypto as crypto
import macos_memory as memory
import wechat_mac_backend as backend
import wechat_mac_queries as queries


@contextmanager
def writable(path: Path):
    with closing(sqlite3.connect(path)) as connection:
        with connection:
            yield connection


def manifest_with_dbs(db: Path, include_sha: bool = True) -> str:
    dbs = []
    for p in sorted(db.rglob('*.db')):
        item = {'relative_path': p.relative_to(db).as_posix()}
        if include_sha:
            item['snapshot_sha256'] = backend.sha256_file(p)
        dbs.append(item)
    return json.dumps({
        'format': 'wechat-local-snapshot-v1',
        'platform': 'macos',
        'success': True,
        'failed': 0,
        'complete': True,
        'wal_processed': True,
        'cross_database_atomic': False,
        'databases': dbs,
    })


class ChatCrackerMacTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.salt = bytes(range(16))
        self.mkey = hashlib.pbkdf2_hmac('sha512', self.key, bytes(x ^ 0x3A for x in self.salt), 2, 32)
        self.aes = crypto.CommonCryptoAes256(self.key)

    def tearDown(self):
        self.aes.close()

    def make_encrypted_page(self, number: int, plain_override: bytes = None):
        if plain_override is not None:
            assert len(plain_override) == 4096
            plain = plain_override[:4016]
        else:
            plain = bytes((i + number) % 251 for i in range(4016))
        iv = hashlib.sha256(struct.pack('<I', number)).digest()[:16]
        payload = plain[16:] if number == 1 else plain
        ct = self.aes.encrypt(iv, payload)
        data = (self.salt if number == 1 else b'') + ct + iv
        mac = hmac.new(
            self.mkey,
            data[16 if number == 1 else 0 :] + struct.pack('<I', number),
            hashlib.sha512,
        ).digest()
        expected_plain = (backend.MAGIC + plain[16:] if number == 1 else plain) + bytes(80)
        return data + mac, expected_plain

    def encrypt_sqlite_file(self, plain_db: Path, encrypted_db: Path):
        raw = plain_db.read_bytes()
        assert len(raw) % 4096 == 0 and len(raw) >= 4096
        out = bytearray()
        for idx in range(len(raw) // 4096):
            chunk = raw[idx * 4096 : (idx + 1) * 4096]
            enc_page, _ = self.make_encrypted_page(idx + 1, plain_override=chunk)
            out.extend(enc_page)
        encrypted_db.parent.mkdir(parents=True, exist_ok=True)
        encrypted_db.write_bytes(bytes(out))

    def make_wal(self, commit_at=2, frames=3):
        commits = (commit_at,) if isinstance(commit_at, int) else commit_at
        header = struct.pack('>IIII', 0x377F0682, 3007000, 4096, 0) + b'GEN12345'
        state = backend.checksum(header, '<')
        out = header + struct.pack('>II', *state)
        for number in range(1, frames + 1):
            page, _ = self.make_encrypted_page(number)
            frame = struct.pack('>II', number, number if number in commits else 0) + b'GEN12345'
            state = backend.checksum(frame[:8] + page, '<', state)
            out += frame + struct.pack('>II', *state) + page
        return out

    def make_shm(self, frames=2, salt=b'GEN12345'):
        head = bytearray(40)
        struct.pack_into('<IIIBBHII', head, 0, 3007000, 0, 1, 1, 0, 4096, frames, frames)
        head[32:40] = salt
        header = bytes(head) + struct.pack('<II', *backend.checksum(head, '<'))
        return header * 2

    def make_wal_index(self, frames=2, salt=b'GEN12345'):
        return backend.wal_index_state(self.make_shm(frames, salt))

    def test_commoncrypto_aes256_and_page_auth(self):
        crypto.commoncrypto_aes256_self_test()
        page, expected = self.make_encrypted_page(1)
        self.assertTrue(backend.verify(self.key, page))
        self.assertFalse(backend.verify(bytes(reversed(self.key)), page))
        self.assertEqual(backend.page_decrypt(self.aes, page, 1), expected)
        corrupt = bytearray(page)
        corrupt[100] ^= 1
        self.assertFalse(backend.page_auth(bytes(corrupt), 1, self.mkey))
        page2, expected2 = self.make_encrypted_page(2)
        self.assertEqual(backend.page_decrypt(self.aes, page2, 2), expected2)
        self.assertFalse(backend.page_auth(page2, 3, self.mkey))

    def test_wal_committed_boundary_and_stale_generation(self):
        wal = self.make_wal()
        frames, info = backend.committed_wal(wal, self.aes, self.mkey)
        self.assertEqual(len(frames), 2)
        self.assertEqual(info['uncommitted_frames_ignored'], 1)
        self.assertEqual(info['committed_pages'], 2)
        self.assertEqual(len(backend.committed_wal(wal, self.aes, self.mkey, self.make_wal_index(2))[0]), 2)
        self.assertEqual(backend.committed_wal(wal, self.aes, self.mkey, self.make_wal_index(0))[0], [])
        with self.assertRaises(RuntimeError):
            backend.committed_wal(wal, self.aes, self.mkey, self.make_wal_index(3))
        corrupt = bytearray(wal)
        corrupt[40:48] = b'OLD12345'
        with self.assertRaises(RuntimeError):
            backend.committed_wal(bytes(corrupt), self.aes, self.mkey)
        fully_stale = bytearray(wal)
        for off in range(40, len(wal), 4120):
            fully_stale[off : off + 8] = b'OLD12345'
        self.assertEqual(backend.committed_wal(bytes(fully_stale), self.aes, self.mkey)[0], [])
        with self.assertRaises(RuntimeError):
            backend.committed_wal(bytes(wal) + bytes(100), self.aes, self.mkey)

    def test_stale_wal_index_generation_refused(self):
        wal = self.make_wal(commit_at=(2, 3))
        self.assertEqual(len(backend.committed_wal(wal, self.aes, self.mkey, self.make_wal_index(3))[0]), 3)
        for frames in (0, 2):
            with self.assertRaises(RuntimeError):
                backend.committed_wal(wal, self.aes, self.mkey, self.make_wal_index(frames, b'OLD12345'))

    def test_mach_vm_self_memory_scan_recovers_key(self):
        page1, _ = self.make_encrypted_page(1)
        literal = f"x'{self.key.hex()}{self.salt.hex()}'".encode('ascii')
        # Keep buffer alive in our own process memory and scan via Mach VM APIs!
        keepalive = ctypes.create_string_buffer(b'PREFIX_' + literal + b'_SUFFIX')
        addr = ctypes.addressof(keepalive)
        task = memory.open_task(os.getpid())
        try:
            read_back = memory.read_task_memory(task, addr, len(keepalive.raw))
            self.assertIsNotNone(read_back)
            self.assertIn(literal, read_back)
            keys = {}
            tested = set()
            memory.scan_candidates_in_blob(read_back, {'contact/contact.db': page1}, keys, tested)
            self.assertEqual(keys['contact/contact.db'], (self.key, self.salt))
        finally:
            memory.close_task(task)

    def test_raw_salt_neighborhood_scan_recovers_key(self):
        page1, _ = self.make_encrypted_page(1)
        # Simulate SQLCipher cipher_ctx storing raw 32-byte key near 16-byte salt
        blob = b'\x00' * 32 + self.key + b'\xaa' * 16 + self.salt + b'\x00' * 32
        keys = {}
        tested = set()
        memory.scan_raw_salt_neighborhood(blob, {'message/message_0.db': page1}, keys, tested)
        self.assertEqual(keys['message/message_0.db'], (self.key, self.salt))

    def test_keys_stdin_supports_json_and_hex_lines(self):
        with tempfile.TemporaryDirectory() as raw:
            p = Path(raw) / 'contact.db'
            page1, _ = self.make_encrypted_page(1)
            p.write_bytes(page1)
            files = {'contact/contact.db': p}
            # JSON dict format
            payload = json.dumps({'contact/contact.db': f"x'{self.key.hex()}{self.salt.hex()}'"})
            found = memory.load_and_verify_keys_from_stdin(files, raw_input=payload)
            self.assertEqual(found['contact/contact.db'], (self.key, self.salt))
            # Plain line hex format
            found2 = memory.load_and_verify_keys_from_stdin(files, raw_input=self.key.hex() + '\n')
            self.assertEqual(found2['contact/contact.db'], (self.key, self.salt))

    def test_redaction_and_zstd_handling(self):
        for sample in (
            'aeskey="secret123"',
            '<filekey>secret123</filekey>',
            '?token=secret123',
            '&amp;token=secret123',
            '{"authkey":"secret123"}',
        ):
            self.assertNotIn('secret123', queries.redact(sample))
        self.assertEqual(queries.decode_content(b'\xff\x00')[1], 'binary_unresolved')
        # Fake zstd magic frame — fails closed if no zstd backend, otherwise unresolved
        if crypto.detect_zstd_backend() == 'none':
            with self.assertRaises(RuntimeError):
                queries.decode_content(b'\x28\xb5\x2f\xfd\x00\x00')
        else:
            text, status = queries.decode_content(b'\x28\xb5\x2f\xfd\x00\x00')
            self.assertEqual(text, '')
            self.assertEqual(status, 'zstd_unresolved')
        # Real Zstd round-trip when zstandard backend is installed
        if crypto.detect_zstd_backend() == 'zstandard':
            import zstandard
            sample = '会议安排：下周三确认方案 👋 aeskey="secret123"'
            compressed = zstandard.ZstdCompressor().compress(sample.encode('utf-8'))
            decoded, dstatus = queries.decode_content(compressed)
            self.assertEqual(dstatus, 'zstd')
            self.assertIn('会议安排：下周三确认方案 👋', decoded)
            self.assertNotIn('secret123', decoded)
            self.assertIn('[REDACTED]', decoded)

    def test_missing_zstd_backend_fails_closed(self):
        with unittest.mock.patch.object(crypto, 'decompress_zstd', return_value=(None, 'zstd_unavailable')):
            with self.assertRaises(RuntimeError):
                queries.decode_content(b'\x28\xb5\x2f\xfd' + b'\x00' * 8)

    def test_end_to_end_decrypt_inspect_and_queries(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            plain_src = root / 'plain_src'
            enc_src = root / 'db_storage'
            out_dir = root / 'snapshot_out'

            # Build real SQLite DBs with 4096-byte pages and 80-byte reserve (exact SQLCipher 4 layout)
            def init_db(path: Path, statements):
                path.parent.mkdir(parents=True, exist_ok=True)
                with writable(path) as conn:
                    conn.execute('PRAGMA page_size = 4096')
                    conn.execute('CREATE TABLE _init(x)')
                    conn.execute('DROP TABLE _init')
                # Set SQLite header byte 20 (reserved space per page) to 80 and adjust
                # empty page-1 cell_content_area (bytes 105..106) to 4096-80=4016.
                raw_header = bytearray(path.read_bytes())
                raw_header[20] = 80
                struct.pack_into('>H', raw_header, 105, 4096 - 80)
                path.write_bytes(bytes(raw_header))
                with writable(path) as conn:
                    for stmt, params in statements:
                        conn.execute(stmt, params)
                self.assertEqual(path.stat().st_size % 4096, 0)

            init_db(
                plain_src / 'contact/contact.db',
                [
                    ('CREATE TABLE contact(username,nick_name,remark)', ()),
                    ('INSERT INTO contact VALUES(?,?,?)', ('wxid_alice', 'Alice', '爱丽丝')),
                    ('INSERT INTO contact VALUES(?,?,?)', ('wxid_bob', 'Bob', '')),
                ],
            )
            init_db(
                plain_src / 'session/session.db',
                [
                    ('CREATE TABLE SessionTable(username)', ()),
                    ('INSERT INTO SessionTable VALUES(?)', ('wxid_alice',)),
                ],
            )
            alice_table = 'Msg_' + hashlib.md5(b'wxid_alice').hexdigest()
            bob_table = 'Msg_' + hashlib.md5(b'wxid_bob').hexdigest()
            init_db(
                plain_src / 'message/message_0.db',
                [
                    ('CREATE TABLE Name2Id(user_name)', ()),
                    ('INSERT INTO Name2Id(rowid,user_name) VALUES(?,?)', (1, 'wxid_alice')),
                    (
                        f'CREATE TABLE {alice_table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)',
                        (),
                    ),
                    (
                        f'INSERT INTO {alice_table} VALUES(1,1001,1,1700000100,1700000100,1,?,NULL)',
                        ('周三前确认方案，aeskey="topsecret"',),
                    ),
                ],
            )
            init_db(
                plain_src / 'message/biz_message_0.db',
                [
                    ('CREATE TABLE Name2Id(user_name)', ()),
                    ('INSERT INTO Name2Id(rowid,user_name) VALUES(?,?)', (9, 'wxid_bob')),
                    (
                        f'CREATE TABLE {bob_table}(local_id,server_id,real_sender_id,create_time,sort_seq,local_type,message_content,compress_content)',
                        (),
                    ),
                    (
                        f'INSERT INTO {bob_table} VALUES(2,2002,9,1700000200,1700000200,1,?,NULL)',
                        ('周三会议纪要已发出',),
                    ),
                ],
            )

            # Encrypt each DB using SQLCipher 4 page layout (note: page 1 reserve byte 20 stays 0 in plain SQLite,
            # while page_decrypt zeroes bytes[4016:4096], which is empty free space on tiny pages).
            for db_file in sorted(plain_src.rglob('*.db')):
                rel = db_file.relative_to(plain_src)
                self.encrypt_sqlite_file(db_file, enc_src / rel)

            # Decrypt via snapshot() using stdin key verification
            stdin_backup = sys.stdin
            buf = io.StringIO()
            try:
                sys.stdin = io.StringIO(self.key.hex())
                args = Namespace(
                    db_dir=str(enc_src),
                    out_dir=str(out_dir),
                    timeout=30,
                    verbose=False,
                    keys_stdin=True,
                )
                with redirect_stdout(buf):
                    rc = backend.snapshot(args)
                self.assertEqual(rc, 0)
            finally:
                sys.stdin = stdin_backup

            result = json.loads(buf.getvalue())
            self.assertTrue(result['success'])
            self.assertTrue(result['complete'])
            self.assertEqual(result['database_count'], 4)

            # Inspect snapshot
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = queries.run_inspect(out_dir)
            self.assertEqual(rc, 0)
            inspected = json.loads(buf.getvalue())
            self.assertTrue(inspected['success'])
            self.assertEqual(len(inspected['databases']), 4)

            # Query sessions
            buf = io.StringIO()
            with redirect_stdout(buf):
                queries.query_sessions(Namespace(keyword=None, limit=50), out_dir)
            sess = json.loads(buf.getvalue())
            self.assertEqual(sess['count'], 2)
            self.assertEqual(sess['sessions'][0]['conversation_id'], 'wxid_bob')

            # Search across shards with global ordering & redaction
            buf = io.StringIO()
            with redirect_stdout(buf):
                queries.query_messages(
                    Namespace(keyword='周三', conversation_id=None, since=None, until=None, limit=50),
                    out_dir,
                )
            searched = json.loads(buf.getvalue())
            self.assertEqual(searched['count'], 2)
            self.assertEqual(searched['messages'][0]['sender_name'], 'Bob')
            self.assertEqual(searched['messages'][1]['sender_name'], '爱丽丝')
            self.assertNotIn('topsecret', searched['messages'][1]['text'])
            self.assertIn('[REDACTED]', searched['messages'][1]['text'])

    def test_safe_output_rejects_overlap_and_user_symlink(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            src = root / 'db_storage'
            src.mkdir()
            with self.assertRaises(ValueError):
                backend.assert_safe_output(src, src / 'sub')
            with self.assertRaises(ValueError):
                backend.assert_safe_output(src, root)
            existing = root / 'existing'
            existing.mkdir()
            with self.assertRaises(FileExistsError):
                backend.assert_safe_output(src, existing)
            real_target = root / 'real_dir'
            real_target.mkdir()
            link_dir = root / 'link_dir'
            link_dir.symlink_to(real_target)
            with self.assertRaises(ValueError):
                backend.assert_safe_output(src, link_dir / 'out')


if __name__ == '__main__':
    unittest.main()
