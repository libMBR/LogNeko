import hashlib
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

from shared.storage import archive_mtime_ns, init_storage, open_archive, read_archive


class ZstandardSegments(unittest.TestCase):
    relative = Path('edge/segment.jsonl.zst')
    first = b'{"record_index":0}\n'
    raw = first + b'{"record_index":1}\n' * 100

    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.state / self.relative
        self.path.parent.mkdir()
        self.data = zstd.ZstdCompressor(level=9, write_checksum=True, write_content_size=True).compress(self.raw)

    def test_read_and_verify_segment_metadata(self):
        self.path.write_bytes(self.data)
        raw_hash = hashlib.sha256(self.raw).hexdigest()
        compressed_hash = hashlib.sha256(self.data).hexdigest()
        size = len(self.data)
        self.assertEqual(read_archive(self.state, self.relative, raw_hash, compressed_hash, size), self.raw)
        self.assertEqual(archive_mtime_ns(self.state, self.relative), self.path.stat().st_mtime_ns)
        for wrong in ({'raw_hash': compressed_hash}, {'compressed_hash': raw_hash}, {'compressed_size': size + 1}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                read_archive(self.state, self.relative, **wrong)

    def test_seek_uses_uncompressed_offsets(self):
        self.path.write_bytes(self.data)
        with open_archive(self.state, self.relative.as_posix()) as stream:
            self.assertEqual(stream.readline(), self.first)
            self.assertEqual(stream.seek(-5, os.SEEK_END), len(self.raw) - 5)
            self.assertEqual(stream.read(), self.raw[-5:])
            self.assertEqual(stream.seek(0), 0)
            self.assertEqual(stream.read(), self.raw)

    def assert_invalid(self, data):
        self.path.write_bytes(data)
        with self.assertRaises(ValueError):
            read_archive(self.state, self.relative)
        with self.assertRaises(ValueError):
            with open_archive(self.state, self.relative):
                self.fail('Invalid segment yielded a stream')

    def test_require_one_complete_frame_with_content_size_and_checksum(self):
        data = self.data
        damaged = {
            'invalid header': b'not a frame',
            'truncated': data[:-1],
            'trailing bytes': data + b'x',
            'second frame': data + data,
            'bad checksum': data[:-1] + bytes([data[-1] ^ 1]),
            'missing checksum': zstd.ZstdCompressor(write_checksum=False).compress(self.raw),
            'unknown size': zstd.ZstdCompressor(write_checksum=True, write_content_size=False).compress(self.raw),
        }
        for reason, frame in damaged.items():
            with self.subTest(reason=reason):
                self.assert_invalid(frame)

    def test_content_size_limit(self):
        self.path.write_bytes(self.data)
        with patch('shared.storage.MAX_LOG', len(self.raw)):
            self.assertEqual(read_archive(self.state, self.relative), self.raw)
        with patch('shared.storage.MAX_LOG', len(self.raw) - 1):
            self.assert_invalid(self.data)

    def test_segment_paths_must_be_safe_regular_files(self):
        self.path.write_bytes(self.data)
        with self.assertRaises(ValueError):
            read_archive(self.state, 'edge/../edge/segment.jsonl.zst')
        (self.state / 'dir.jsonl.zst').mkdir()
        with self.assertRaises(ValueError):
            with open_archive(self.state, 'dir.jsonl.zst'):
                self.fail('Directory yielded a stream')


class NginxFrames(unittest.TestCase):
    parts = (b'first\r\ninvalid\n', b'\nsecond\n', b'last\nno terminator')

    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.enterContext(closing(sqlite3.connect(self.state / 'traffic.sqlite3')))
        init_storage(self.db)
        self.archive(self.parts)

    def archive(self, parts, *, compressor=None, digest=None):
        self.raw = b''.join(parts)
        self.digest = digest or hashlib.sha256(self.raw).hexdigest()
        self.relative = f'raw/nginx/web/2026/01/02/{self.digest}.log.zst'
        self.path = self.state / self.relative
        self.path.parent.mkdir(parents=True, exist_ok=True)
        compressor = compressor or zstd.ZstdCompressor(level=9, write_checksum=True, write_content_size=True)
        first = 0
        with self.db, self.path.open('wb') as file:
            self.db.execute('DELETE FROM nginx_frame WHERE path=?', (self.relative,))
            for ordinal, raw in enumerate(parts):
                data = compressor.compress(raw)
                records = raw.count(b'\n') + (not raw.endswith(b'\n'))
                self.db.execute('INSERT INTO nginx_frame VALUES (?,?,?,?,?,?,?,?,?)',
                                (self.relative, ordinal, file.tell(), len(data), len(raw), first, records,
                                 hashlib.sha256(data).hexdigest(), hashlib.sha256(raw).hexdigest()))
                file.write(data)
                first += records

    def test_byte_and_record_seeks_include_blank_and_unterminated_lines(self):
        lines = self.raw.splitlines(keepends=True)
        with open_archive(self.state, Path(self.relative), db=self.db) as stream:
            self.assertFalse(self.db.in_transaction)
            self.assertEqual(list(stream), lines)
            for index in reversed(range(len(lines))):
                start = sum(map(len, lines[:index]))
                self.assertEqual(stream.seek_record(index), start)
                self.assertEqual(stream.tell(), start)
                self.assertEqual(stream.readline(), lines[index])
            self.assertEqual(stream.seek(-2, os.SEEK_CUR), len(lines[0]) - 2)
            self.assertEqual(stream.read(12), self.raw[len(lines[0]) - 2:len(lines[0]) + 10])
            self.assertEqual(stream.seek(-4, os.SEEK_END), len(self.raw) - 4)
            self.assertEqual(stream.read(), self.raw[-4:])
            self.assertEqual(stream.seek(0), 0)
            self.assertEqual(stream.read(), self.raw)
            for missing in (-1, len(lines)):
                with self.assertRaises(ValueError):
                    stream.seek_record(missing)

    def test_seeks_skip_corrupt_frames_but_scans_detect_them(self):
        with self.path.open('r+b') as file:
            file.write(b'bad')
        with open_archive(self.state, self.relative) as stream:
            stream.seek_record(5)
            self.assertEqual(stream.readline(), b'no terminator')
            stream.seek(len(self.parts[0]))
            self.assertEqual(stream.read(), b''.join(self.parts[1:]))
            stream.seek(0)
            with self.assertRaises(ValueError):
                stream.readline()

    def test_full_rotation_metadata_and_per_frame_limits(self):
        data = self.path.read_bytes()
        compressed = hashlib.sha256(data).hexdigest()
        with patch('shared.storage.MAX_LOG', max(map(len, self.parts))):
            self.assertEqual(read_archive(self.state, self.relative, self.digest, compressed, len(data)), self.raw)
        with patch('shared.storage.MAX_LOG', max(map(len, self.parts)) - 1), self.assertRaises(ValueError):
            read_archive(self.state, self.relative)
        for wrong in ({'raw_hash': compressed}, {'compressed_hash': self.digest}, {'compressed_size': len(data) + 1}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                read_archive(self.state, self.relative, **wrong)
        self.archive(self.parts, digest='0' * 64)
        with self.assertRaises(ValueError):
            read_archive(self.state, self.relative)

    def test_caller_transaction_sees_index_corruption(self):
        for change in ('ordinal=3', 'offset=offset+1', 'first_record=first_record+1', 'bytes=bytes-1',
                       'raw_bytes=raw_bytes+1', 'records=1', 'compressed_hash=raw_hash', 'raw_hash=compressed_hash'):
            with self.subTest(change=change):
                self.db.execute(f'UPDATE nginx_frame SET {change} WHERE ordinal=2')
                with self.assertRaises(ValueError):
                    read_archive(self.state, self.relative, db=self.db)
                self.assertTrue(self.db.in_transaction)
                self.db.rollback()
        with self.db:
            self.db.execute('DELETE FROM nginx_frame')
        with self.assertRaises(ValueError):
            read_archive(self.state, self.relative)

    def test_require_complete_lines_and_checked_frames(self):
        self.archive((b'broken', b' line\n'))
        with self.assertRaises(ValueError):
            read_archive(self.state, self.relative)
        for compressor in (zstd.ZstdCompressor(write_checksum=False),
                           zstd.ZstdCompressor(write_checksum=True, write_content_size=False)):
            self.archive(self.parts, compressor=compressor)
            with self.assertRaises(ValueError):
                read_archive(self.state, self.relative)

    def test_oversize_frame_must_contain_a_single_line(self):
        with patch('shared.nginx_frames.FRAME_BYTES', 4):
            with self.assertRaises(ValueError):
                read_archive(self.state, self.relative)
            self.archive((b'long line\n', b'last line'))
            self.assertEqual(read_archive(self.state, self.relative), self.raw)

    def test_empty_rotation_requires_empty_digest(self):
        self.archive(())
        with open_archive(self.state, self.relative) as stream:
            self.assertEqual(stream.read(), b'')
            with self.assertRaises(ValueError):
                stream.seek_record(0)
        self.archive((), digest='0' * 64)
        with self.assertRaises(ValueError):
            read_archive(self.state, self.relative)

    def test_unsafe_paths_and_unindexed_trailing_bytes(self):
        with self.assertRaises(ValueError):
            read_archive(self.state, 'raw/../' + self.relative)
        with self.path.open('ab') as file:
            file.write(b'x')
        with self.assertRaises(ValueError):
            read_archive(self.state, self.relative)
        self.path.unlink()
        self.path.mkdir()
        with self.assertRaises(ValueError):
            with open_archive(self.state, self.relative):
                self.fail('Directory yielded a stream')
