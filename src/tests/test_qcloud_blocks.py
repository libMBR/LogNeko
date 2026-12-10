import gzip
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

import shared.archive as archive
from shared.qcloud_blocks import compact_qcloud, prune_storage
from shared.qcloud_parts import partition_qcloud
from shared.storage import archive_mtime_ns, is_packed, open_archive, read_archive


def sha(data):
    return hashlib.sha256(data).hexdigest()


def line(stamp, host=b'cdn.example.net', ending=b'\n', uri=b'/item'):
    return (stamp + b' 192.0.2.1 ' + host + b' ' + uri + b' 12 1 2 200 "referer" 1 "agent" '
            b'"cookie" GET HTTP/1.1 hit' + ending)


class QcloudBlocks(unittest.TestCase):
    account = '123456'

    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = archive.database(self.state)
        self.addCleanup(self.db.close)

    def add(self, raw, tag='mainland', stored='2028-03-02'):
        data = gzip.compress(raw, mtime=37)
        digest = sha(raw)
        path, parts, _ = partition_qcloud(self.state, self.account, digest, raw, data, tag=tag)
        archives = {path: data, **{alias: child for _, alias, child in parts}}
        for relative, compressed in archives.items():
            destination = self.state / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(compressed)
        with self.db:
            self.db.execute('INSERT INTO batch VALUES (\'qcloud\',?,?,?,?,?,?,?,?)',
                            (tag, digest, stored, path, sha(data), len(data), 17, 3))
            self.db.executemany('INSERT INTO qcloud_part VALUES (?,?,?,?,?)',
                                ((tag, digest, day, alias, sha(gzip.decompress(child))) for day, alias, child in parts))
        return path, {relative: gzip.decompress(compressed) for relative, compressed in archives.items()}

    def pack(self, **kwargs):
        return compact_qcloud(self.db, self.state, self.account, **kwargs)

    def block_paths(self):
        return {path for path, in self.db.execute('SELECT path FROM qcloud_block')}

    def test_exact_receipt_aliases_groups_and_seek_across_spans(self):
        first = line(b'20280229235959', b'A.Example.net', ending=b'\r\n')
        midnight = line(b'20280301000000', b'b.example.net')
        malformed = b'20280229000000 192.0.2.1 a.example.net malformed\n'
        undated = b'\x00\xff\n'
        last = line(b'20280229235959', b'A.Example.net', ending=b'')
        raw = first + midnight + malformed + undated + last
        relative, expected = self.add(raw)
        audit = self.db.execute('SELECT * FROM batch').fetchall()
        limit = len(first) + len(malformed)
        result = self.pack(block_bytes=limit)
        self.assertEqual((result['batches'], result['refs'], result['records'], result['raw_bytes']), (1, 3, 5, len(raw)))
        self.assertEqual(self.db.execute('SELECT * FROM batch').fetchall(), audit)
        total = 0
        groups = set()
        for path, host, day, stored, size, raw_size in self.db.execute(
                'SELECT path,host,day,stored_day,bytes,raw_bytes FROM qcloud_block'):
            data = (self.state / path).read_bytes()
            params = zstd.get_frame_parameters(data)
            self.assertTrue(params.has_checksum)
            self.assertEqual((len(data), params.content_size), (size, raw_size))
            self.assertLessEqual(raw_size, limit)
            self.assertEqual(len(zstd.ZstdDecompressor().decompress(data)), raw_size)
            self.assertTrue(path.startswith(f'raw/qcloud/{self.account}/{host}/{day.replace("-", "/")}/{stored}--'))
            groups.add((host, day, stored))
            total += raw_size
        self.assertEqual(total, len(raw))
        self.assertEqual(groups, {('a.example.net', '2028-02-29', '2028-03-02'),
                                  ('b.example.net', '2028-03-01', '2028-03-02'),
                                  ('_unassigned', '_unassigned', '2028-03-02')})
        for path, data in expected.items():
            self.assertFalse((self.state / path).exists())
            self.assertTrue(is_packed(self.db, path))
            self.assertGreater(archive_mtime_ns(self.state, path), 0)
            self.assertEqual(read_archive(self.state, path, sha(data), 'old gzip hash', 1, db=self.db), data)
        with open_archive(self.state, relative) as stream:
            self.assertEqual(stream.readline(), first)
            self.assertEqual(stream.seek(-2, os.SEEK_CUR), len(first) - 2)
            self.assertEqual(stream.read(5), b'\r\n202')
            self.assertEqual(stream.seek(-len(last), os.SEEK_END), len(raw) - len(last))
            self.assertEqual(list(stream), [last])
            self.assertEqual(stream.seek(0), 0)
            self.assertEqual(list(stream), [first, midnight, malformed, undated, last])
        path_29, = self.db.execute("SELECT path FROM qcloud_part WHERE day='2028-02-29'").fetchone()
        self.assertEqual(read_archive(self.state, path_29), first + malformed + last)

    def test_single_day_alias_and_duplicates_share_blocks_but_keep_occurrences(self):
        repeated = line(b'20280229000000')
        first, _ = self.add(repeated * 2)
        second, _ = self.add(repeated + line(b'20280229000001'))
        self.assertEqual(self.pack()['refs'], 2)
        self.assertEqual(self.db.execute('SELECT path FROM batch ORDER BY path').fetchall(),
                         self.db.execute('SELECT path FROM qcloud_part ORDER BY path').fetchall())
        self.assertEqual(self.db.execute('SELECT records,raw_bytes FROM qcloud_block').fetchall(),
                         [(4, len(repeated) * 4)])
        self.assertEqual(read_archive(self.state, first), repeated * 2)
        self.assertEqual(read_archive(self.state, second), repeated + line(b'20280229000001'))

    def test_empty_and_unterminated_receipts_have_independent_stream_boundaries(self):
        first = line(b'20280229000000', ending=b'')
        second = line(b'20280229000001', ending=b'')
        empty_path, _ = self.add(b'')
        first_path, _ = self.add(first)
        second_path, _ = self.add(second)
        self.assertEqual(self.pack()['blocks'], 1)
        for path, data in ((empty_path, b''), (first_path, first), (second_path, second)):
            with open_archive(self.state, path) as stream:
                self.assertEqual(stream.readline(), data)
                self.assertEqual(stream.read(), b'')
        self.assertTrue(is_packed(self.db, empty_path))
        self.assertEqual(archive_mtime_ns(self.state, empty_path), 0)

    def test_new_partition_alias_reuses_already_packed_receipt_spans(self):
        first = line(b'20280229235959')
        second = line(b'20280301000000', ending=b'')
        receipt, _ = self.add(first + second)
        part = self.db.execute("SELECT * FROM qcloud_part WHERE day='2028-03-01'").fetchone()
        with self.db:
            self.db.execute('DELETE FROM qcloud_part')
        self.pack()
        blocks = self.block_paths()
        with self.db:
            self.db.execute('INSERT INTO qcloud_part VALUES (?,?,?,?,?)', part)
        result = self.pack()
        self.assertEqual((result['refs'], result['blocks']), (1, 0))
        self.assertEqual(self.block_paths(), blocks)
        self.assertEqual(read_archive(self.state, receipt), first + second)
        self.assertEqual(read_archive(self.state, part[3]), second)
        self.assertFalse((self.state / part[3]).exists())

    def test_packed_corruption_never_falls_back_to_physical_gzip(self):
        raw = line(b'20280229000000')
        relative, _ = self.add(raw)
        self.pack()
        block, = self.block_paths()
        frame = (self.state / block).read_bytes()
        (self.state / relative).write_bytes(gzip.compress(raw))
        self.assertEqual(read_archive(self.state, relative), raw)
        with self.assertRaises(ValueError):
            read_archive(self.state, relative, sha(b'other'))
        with self.db:
            self.db.execute('UPDATE qcloud_block SET raw_hash=?', (sha(b'wrong'),))
        with self.assertRaises(ValueError):
            read_archive(self.state, relative)
        with self.db:
            self.db.execute('UPDATE qcloud_block SET raw_hash=?', (sha(raw),))
        modified = frame[:-1] + bytes([frame[-1] ^ 1])
        (self.state / block).write_bytes(modified)
        os.utime(self.state / block, None)
        with self.assertRaises(ValueError):
            read_archive(self.state, relative)
        for damaged in (frame[:-1], modified, frame + frame):
            with self.subTest(size=len(damaged)):
                (self.state / block).write_bytes(damaged)
                with self.db:
                    self.db.execute('UPDATE qcloud_block SET compressed_hash=?,bytes=?', (sha(damaged), len(damaged)))
                with self.assertRaises(ValueError):
                    read_archive(self.state, relative)
        (self.state / block).unlink()
        with self.assertRaises(FileNotFoundError):
            read_archive(self.state, relative)

    def test_invalid_index_and_spans_are_rejected_before_yield(self):
        raw = line(b'20280229000000') + line(b'20280229000001')
        relative, _ = self.add(raw)
        self.pack()
        mutations = (
            ("UPDATE qcloud_block SET codec='unknown'", "UPDATE qcloud_block SET codec='zstd'"),
            ('UPDATE qcloud_span SET offset=1', 'UPDATE qcloud_span SET offset=0'),
            ('UPDATE qcloud_span SET ordinal=1', 'UPDATE qcloud_span SET ordinal=0'),
            ('UPDATE qcloud_ref SET raw_bytes=raw_bytes+1', 'UPDATE qcloud_ref SET raw_bytes=raw_bytes-1'),
        )
        for corrupt, repair in mutations:
            with self.subTest(corrupt=corrupt):
                with self.db:
                    self.db.execute(corrupt)
                with self.assertRaises(ValueError):
                    with open_archive(self.state, relative):
                        self.fail('Corrupt archive yielded a stream')
                with self.db:
                    self.db.execute(repair)
        with patch('shared.storage.MAX_LOG', len(raw) - 1), self.assertRaises(ValueError):
            read_archive(self.state, relative)
        self.assertEqual(read_archive(self.state, relative), raw)

    def test_dry_run_and_input_verification_do_not_publish(self):
        first = line(b'20280229235959')
        raw = first + line(b'20280301000000')
        relative, paths = self.add(raw)
        with self.db:
            for table in ('qcloud_span', 'qcloud_ref', 'qcloud_block'):
                self.db.execute(f'DROP TABLE IF EXISTS {table}')
        schema = self.db.execute('SELECT name,sql FROM sqlite_master ORDER BY name').fetchall()
        report = self.pack(dry_run=True)
        self.assertEqual((report['batches'], report['refs'], report['blocks']), (1, 3, 2))
        self.assertEqual(self.db.execute('SELECT name,sql FROM sqlite_master ORDER BY name').fetchall(), schema)
        self.assertEqual(self.db.execute('SELECT * FROM archive_gc').fetchall(), [])
        self.assertEqual(list(self.state.rglob('*.zst')), [])
        self.assertEqual(read_archive(self.state, relative), raw)
        part = next(path for path in paths if paths[path] == first)
        (self.state / part).write_bytes(gzip.compress(b'wrong partition'))
        self.assertEqual(self.pack(dry_run=True)['errors'], 1)
        self.assertEqual(self.pack()['errors'], 1)
        self.assertFalse(is_packed(self.db, relative))
        (self.state / part).write_bytes(gzip.compress(first))
        with self.db:
            self.db.execute('UPDATE batch SET compressed_hash=?', (sha(b'wrong gzip'),))
        self.assertEqual(self.pack(dry_run=True)['errors'], 1)
        self.assertEqual(self.pack()['batches'], 0)
        self.assertTrue((self.state / relative).exists())
        self.assertEqual(list(self.state.rglob('*.zst')), [])

    def test_oversized_line_is_retained_as_legacy_archive(self):
        raw = line(b'20280229000000')
        relative, _ = self.add(raw)
        result = self.pack(block_bytes=len(raw) - 1)
        self.assertEqual((result['batches'], result['errors']), (0, 1))
        self.assertEqual(read_archive(self.state, relative), raw)
        self.assertTrue((self.state / relative).exists())
        self.assertEqual(self.block_paths(), set())

    def test_retry_after_interruption_before_index_publication(self):
        raw = line(b'20280229000000')
        relative, _ = self.add(raw)
        save = archive.save

        def interrupted(path, data):
            save(path, data)
            raise OSError('interrupted after frame write')

        with patch.object(archive, 'save', interrupted), self.assertRaises(OSError):
            self.pack()
        self.assertFalse(is_packed(self.db, relative))
        self.assertEqual(read_archive(self.state, relative), raw)
        abandoned = {path for path, in self.db.execute('SELECT path FROM archive_gc')}
        self.assertEqual(abandoned, {path.relative_to(self.state).as_posix() for path in self.state.rglob('*.zst')})
        self.assertEqual(len(abandoned), 1)
        self.assertEqual(self.pack()['batches'], 1)
        self.assertEqual(read_archive(self.state, relative), raw)
        self.assertTrue(abandoned.isdisjoint(self.block_paths()))
        self.assertFalse(any((self.state / path).exists() for path in abandoned))

    def test_retry_after_index_publication_before_gzip_retirement(self):
        raw = line(b'20280229000000')
        relative, _ = self.add(raw)
        gc = archive.archive_gc

        def interrupted(db, state):
            if is_packed(db, relative):
                raise OSError('interrupted before gzip cleanup')
            gc(db, state)

        with patch.object(archive, 'archive_gc', interrupted), self.assertRaises(OSError):
            self.pack()
        self.assertTrue(is_packed(self.db, relative))
        self.assertTrue((self.state / relative).exists())
        blocks = self.block_paths()
        self.assertEqual(read_archive(self.state, relative), raw)
        self.assertEqual(self.pack()['batches'], 0)
        self.assertEqual(self.block_paths(), blocks)
        self.assertFalse((self.state / relative).exists())
        self.assertEqual(self.db.execute('SELECT * FROM archive_gc').fetchall(), [])

    def test_late_receipts_and_pruning_follow_storage_day(self):
        old_raw = line(b'20280229000000')
        shared_raw = old_raw + line(b'20280229000001')
        old, _ = self.add(old_raw)
        shared, _ = self.add(shared_raw)
        self.pack()
        blocks = self.block_paths()
        self.assertEqual(len(blocks), 1)
        late_raw = line(b'20280229000002')
        late, _ = self.add(late_raw, stored='2028-03-03')
        self.assertEqual(self.pack()['batches'], 1)
        new = self.block_paths() - blocks
        self.assertEqual(len(new), 1)
        self.assertEqual(self.pack()['blocks'], 0)

        def expire(path):
            with self.db:
                self.db.execute('UPDATE batch SET path=NULL WHERE path=?', (path,))
                prune_storage(self.db)
            archive.archive_gc(self.db, self.state)

        expire(old)
        self.assertEqual(self.block_paths(), blocks | new)
        self.assertFalse(is_packed(self.db, old))
        self.assertEqual(read_archive(self.state, shared), shared_raw)
        expire(shared)
        self.assertEqual(self.block_paths(), new)
        self.assertFalse(any((self.state / path).exists() for path in blocks))
        self.assertEqual(read_archive(self.state, late), late_raw)
        expire(late)
        for table in ('qcloud_ref', 'qcloud_span', 'qcloud_block', 'archive_gc'):
            self.assertEqual(self.db.execute(f'SELECT * FROM {table}').fetchall(), [])
        self.assertEqual(list(self.state.rglob('*.zst')), [])

    def test_legacy_reader_and_path_bounds(self):
        fake_state = self.state / 'legacy'
        fake_state.mkdir()
        data = b'a\r\nb'
        compressed = gzip.compress(data)
        (fake_state / 'archive.gz').write_bytes(compressed)
        self.assertEqual(read_archive(fake_state, Path('archive.gz'), sha(data), sha(compressed), len(compressed)), data)
        self.assertEqual(list(fake_state.iterdir()), [fake_state / 'archive.gz'])
        with open_archive(fake_state, 'archive.gz') as stream:
            self.assertEqual(stream.readline(), b'a\r\n')
            self.assertEqual(stream.seek(-1, os.SEEK_END), 3)
            self.assertEqual(stream.read(), b'b')
        with patch('shared.storage.MAX_LOG', len(data) - 1), open_archive(fake_state, 'archive.gz') as stream:
            self.assertEqual(stream.readline(), b'a\r\n')
            with self.assertRaises(ValueError):
                stream.read(1)
        with patch('shared.storage.MAX_LOG', len(data) - 1), self.assertRaises(ValueError):
            read_archive(fake_state, 'archive.gz')
        with self.assertRaises(ValueError):
            read_archive(fake_state, '../outside.gz')
        with self.assertRaises(ValueError):
            read_archive(fake_state, r'..\outside.gz')
        (fake_state / 'archive.gz').write_bytes(compressed[:-2])
        with self.assertRaises((ValueError, OSError)):
            read_archive(fake_state, 'archive.gz')
