import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

from shared.storage import archive_mtime_ns, open_archive, read_archive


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
