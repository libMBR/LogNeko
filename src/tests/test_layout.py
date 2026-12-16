import gzip
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

import shared.archive as traffic
from shared.layout import edge_segment_path, migrate_layout, raw_batch_path, unclassified_path


EVENT_DAY = '2028-02-29'
RECEIPT_DAY = '2028-03-01'
TAG = 'eo-mainland'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class TrafficLayout(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)

    def put(self, relative, data):
        path = self.state / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def batch(self, source, tag, raw, *, nested=False, packed=False):
        digest = sha(raw)
        data = gzip.compress(raw, mtime=17)
        if packed:
            old = Path('raw', 'teo', tag, 'unclassified', RECEIPT_DAY, digest + '.gz')
            new = unclassified_path(tag, RECEIPT_DAY, digest)
        else:
            old = Path('raw', source, tag, digest + '.gz')
            new = raw_batch_path(source, tag, RECEIPT_DAY, digest)
        if nested:
            old = new
        with self.db:
            self.db.execute('''INSERT INTO batch (source,tag,hash,stored_day,path,compressed_hash,bytes,rows,invalid)
                VALUES (?,?,?,?,?,?,?,?,?)''', (source, tag, digest, RECEIPT_DAY, old.as_posix(), sha(data),
                                               len(data), 1, int(packed)))
            if packed:
                self.db.execute('INSERT INTO edge_packed VALUES (?,?,?,?,?)', (tag, digest, 1, 1, RECEIPT_DAY))
        self.put(old, data)
        return old, new, data

    def segment(self, batch_hash, record, *, codec='gz'):
        raw = json.dumps(dict(_archive='edgeone-day-v1', batch_hash=batch_hash, record_index=0,
                              record=record), separators=(',', ':'), ensure_ascii=False).encode() + b'\n'
        digest = sha(raw)
        data = (zstd.ZstdCompressor(write_checksum=True).compress(raw) if codec == 'zst'
                else gzip.compress(raw, mtime=37))
        old = Path('raw', 'teo', TAG, 'daily', EVENT_DAY, f'{RECEIPT_DAY}--{digest}.jsonl.{codec}')
        new = edge_segment_path(TAG, EVENT_DAY, RECEIPT_DAY, digest, codec=codec)
        with self.db:
            self.db.execute('''INSERT INTO edge_segment VALUES (?,?,?,?,?,?,?,?,?)''',
                            (TAG, digest, EVENT_DAY, RECEIPT_DAY, old.as_posix(), sha(data), len(data), len(raw), 1))
            self.db.execute('INSERT INTO edge_member VALUES (?,?,?)', (TAG, batch_hash, digest))
        self.put(old, data)
        return old, new, data

    def snapshot(self):
        paths = {path.relative_to(self.state): path.read_bytes() if path.is_file() else None
                 for path in (self.state / 'raw').rglob('*')}
        return tuple(self.db.iterdump()), paths

    def archive_metadata(self):
        # Preserve all stored values except for the two locator columns that move.
        return ([row[:4] + row[5:] for row in self.db.execute('SELECT * FROM batch ORDER BY source,tag,hash')],
                [row[:4] + row[5:] for row in self.db.execute('SELECT * FROM edge_segment ORDER BY tag,hash')],
                *[self.db.execute(f'SELECT * FROM {table}').fetchall()
                  for table in ('edge_member', 'edge_packed', 'edge_seen', 'daily')])

    def units(self):
        day = date.fromisoformat(EVENT_DAY)
        return traffic.archive_units(self.db, (day, day))

    def test_date_paths_use_calendar_dates_and_constrain_components(self):
        digest = 'a' * 64
        self.assertEqual(raw_batch_path('nginx', 'edge', RECEIPT_DAY, digest).as_posix(),
                         f'raw/nginx/edge/2028/03/01/{digest}.gz')
        self.assertEqual(edge_segment_path(TAG, EVENT_DAY, RECEIPT_DAY, digest).as_posix(),
                         f'raw/teo/{TAG}/daily/2028/02/29/{RECEIPT_DAY}--{digest}.jsonl.gz')
        self.assertEqual(edge_segment_path(TAG, EVENT_DAY, RECEIPT_DAY, digest, codec='zst').as_posix(),
                         f'raw/teo/{TAG}/daily/2028/02/29/{RECEIPT_DAY}--{digest}.jsonl.zst')
        for codec in ('zstd', '.gz', 'zst/other', '', None):
            with self.subTest(codec=codec), self.assertRaises(ValueError):
                edge_segment_path(TAG, EVENT_DAY, RECEIPT_DAY, digest, codec=codec)
        self.assertEqual(unclassified_path(TAG, RECEIPT_DAY, digest).as_posix(),
                         f'raw/teo/unclassified/{TAG}/{digest}.gz')
        for invalid in ('2028-2-29', '20280229', '2028-W09-2', '2027-02-29', '2028-01-01T00:00:00',
                        '2028/02/29', '0000-01-01', '2028-01-01\n', date(2028, 2, 29)):
            with self.subTest(invalid=invalid):
                for call in (lambda: raw_batch_path('nginx', 'edge', invalid, digest),
                             lambda: edge_segment_path(TAG, EVENT_DAY, invalid, digest),
                             lambda: edge_segment_path(TAG, invalid, RECEIPT_DAY, digest),
                             lambda: unclassified_path(TAG, invalid, digest)):
                    with self.assertRaises(ValueError):
                        call()
        for invalid in ('../edgeone', 'x/y', '/outside', '..', 'C:\\outside'):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    raw_batch_path('nginx', invalid, RECEIPT_DAY, digest)

    def test_move_zstd_segment_verifies_both_hashes_and_preserves_encoding(self):
        old, new, data = self.segment(sha(b'batch'), {'RequestID': 'kept'}, codec='zst')
        other = zstd.ZstdCompressor(write_checksum=True).compress(b'other content')
        for encoded, compressed in ((data, sha(other)), (other, sha(other)), (data[:-1], sha(data[:-1]))):
            self.put(old, encoded)
            with self.db:
                self.db.execute('UPDATE edge_segment SET compressed_hash=?, bytes=?', (compressed, len(encoded)))
            before = self.snapshot()
            report = migrate_layout(self.db, self.state)
            self.assertEqual((report['errors'], report['moved']), (1, 0))
            self.assertEqual(self.snapshot(), before)

        self.put(old, data)
        with self.db:
            self.db.execute('UPDATE edge_segment SET compressed_hash=?, bytes=?', (sha(data), len(data)))
        metadata = self.archive_metadata()
        report = migrate_layout(self.db, self.state)
        self.assertEqual((report['errors'], report['moved'], report['bytes']), (0, 1, len(data)))
        self.assertFalse((self.state / old).exists())
        self.assertEqual((self.state / new).read_bytes(), data)
        self.assertEqual(self.db.execute('SELECT path FROM edge_segment').fetchone(), (new.as_posix(),))
        self.assertEqual(self.archive_metadata(), metadata)
        self.assertEqual(migrate_layout(self.db, self.state)['moved'], 0)

    def test_move_mixed_layout_preserves_bytes_provenance_index_and_prune(self):
        origin = self.batch('nginx', 'edge', b'archived origin request\n')
        canonical = self.batch('qcloud', 'overseas', b'archived CDN request\n', nested=True)
        pending = self.batch('teo', TAG, b'{"RequestID":"pending"}')
        record = {'RequestID': 'kept', 'relativePath': 'vendor/a.json', 'vendor': [False, '原样', 1]}
        raw = json.dumps(record, ensure_ascii=False).encode() + b'\ninvalid JSON\n'
        quarantine = self.batch('teo', TAG, raw, packed=True)
        packed = self.segment(sha(raw), record)
        with self.db:
            self.db.execute('''INSERT INTO batch (source,tag,hash,stored_day,bytes,rows,invalid)
                VALUES ('nginx','edge',?,?,12,3,0)''', (sha(b'expired'), RECEIPT_DAY))
            self.db.execute('INSERT INTO edge_seen VALUES (?,?,?)', (TAG, 'kept', EVENT_DAY))
            self.db.execute('''INSERT INTO daily (day,source,tag,profile,host,requests,sent_bytes,errors)
                VALUES (?,'teo',?,'CN','example.net',1,123,1)''', (EVENT_DAY, TAG))
            self.db.execute('INSERT INTO archive_gc VALUES (?)', (canonical[0].as_posix(),))
        metadata = self.archive_metadata()
        units = self.units()
        self.assertCountEqual([row[4] for row in units],
                              [item[0].as_posix() for item in (origin, canonical, pending, packed)])
        retained = (self.state / canonical[0]).stat()
        planned = (origin, pending, quarantine, packed)
        report = migrate_layout(self.db, self.state)
        self.assertEqual(report, dict(files=5, source_files=4, target_files=4, moved=4,
                                      bytes=sum(len(item[2]) for item in planned), missing=0, errors=0))
        self.assertEqual(self.archive_metadata(), metadata)
        self.assertEqual([row[:4] for row in self.units()], [row[:4] for row in units])
        for old, new, data in planned:
            self.assertFalse((self.state / old).exists())
            self.assertEqual((self.state / new).read_bytes(), data)
        current = (self.state / canonical[1]).stat()
        self.assertEqual((current.st_ino, current.st_mtime_ns), (retained.st_ino, retained.st_mtime_ns))
        relative, = self.db.execute('SELECT path FROM edge_segment').fetchone()
        self.assertEqual(relative, packed[1].as_posix())
        self.assertEqual(list(traffic.edge_archive_objects(gzip.decompress(packed[2]), relative)), [record])
        self.assertEqual(json.loads(gzip.decompress(packed[2]))['batch_hash'], sha(raw))
        self.assertEqual(self.db.execute('SELECT path FROM archive_gc').fetchall(), [])

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return (cls.fromisoformat(RECEIPT_DAY).replace(tzinfo=traffic.CST)
                        + timedelta(days=traffic.retention_days() + 1)).astimezone(tz)

        with patch.object(traffic, 'datetime', Clock):
            traffic.prune(self.db, self.state)
        self.assertEqual(self.units(), [])
        self.assertEqual(list((self.state / 'raw').rglob('*.gz')), [])
        self.assertEqual(self.db.execute('SELECT hash,records,unclassified FROM edge_packed').fetchall(),
                         [(sha(raw), 1, 1)])
        self.assertEqual(self.db.execute('SELECT requests,sent_bytes,errors FROM daily').fetchall(), [(1, 123, 1)])

    def test_dry_run_keeps_schema_files_and_gc_unchanged(self):
        _, _, data = self.batch('nginx', 'edge', b'original')
        self.batch('nginx', 'origin', b'already migrated', nested=True)
        orphan = 'raw/teo/test/unclassified/2028/03/01/orphan.gz'
        self.put(orphan, b'not indexed')
        with self.db:
            self.db.execute('INSERT INTO archive_gc VALUES (?)', (orphan,))
        before = self.snapshot()
        uri = (self.state / 'traffic.sqlite3').as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True)) as readonly:
            report = migrate_layout(readonly, self.state, dry_run=True)
        self.assertEqual(report, dict(files=2, source_files=1, target_files=1, moved=0,
                                      bytes=len(data), missing=0, errors=0))
        self.assertEqual(self.snapshot(), before)

    def test_reuses_verified_target_but_rejects_different_encoding(self):
        old, new, data = self.batch('nginx', 'edge', b'logged bytes')
        destination = self.put(new, gzip.compress(b'logged bytes', mtime=19))
        before = self.snapshot()
        report = migrate_layout(self.db, self.state)
        self.assertEqual((report['errors'], report['moved']), (1, 0))
        self.assertEqual(self.snapshot(), before)
        destination.write_bytes(data)
        inode = destination.stat().st_ino
        self.assertEqual(migrate_layout(self.db, self.state)['moved'], 1)
        self.assertEqual(destination.stat().st_ino, inode)
        self.assertEqual(destination.read_bytes(), data)
        self.assertFalse((self.state / old).exists())

    def test_missing_or_corrupt_source_blocks_all_writes(self):
        old, new, data = self.batch('nginx', 'edge', b'archive identity')
        self.batch('qcloud', 'mainland', b'other migration candidate')
        orphan = 'raw/nginx/origin/old.gz'
        self.put(orphan, b'orphan')
        with self.db:
            self.db.execute('INSERT INTO archive_gc VALUES (?)', (orphan,))
        path = self.state / old
        path.unlink()
        before = self.snapshot()
        report = migrate_layout(self.db, self.state)
        self.assertEqual((report['missing'], report['errors'], report['moved']), (1, 0, 0))
        self.assertEqual(self.snapshot(), before)
        for modified, accept_compressed in ((data[:-1], False), (data[:-1] + b'\x01', False),
                                            (gzip.compress(b'wrong data', mtime=21), True)):
            with self.subTest(accept_compressed=accept_compressed, size=len(modified)):
                path.write_bytes(modified)
                if accept_compressed:
                    with self.db:
                        self.db.execute('UPDATE batch SET bytes=?, compressed_hash=? WHERE source=\'nginx\'',
                                        (len(modified), sha(modified)))
                before = self.snapshot()
                report = migrate_layout(self.db, self.state)
                self.assertEqual((report['missing'], report['errors'], report['moved']), (0, 1, 0))
                self.assertEqual(self.snapshot(), before)
                self.assertFalse((self.state / new).exists())

    def test_restart_after_staging_failure_and_retired_file_gc(self):
        old, new, data = self.batch('nginx', 'edge', b'original archive')

        def authorize(action, table, column, _database, _trigger):
            if action == sqlite3.SQLITE_UPDATE and table == 'batch' and column == 'path':
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.db.set_authorizer(authorize)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                migrate_layout(self.db, self.state)
        finally:
            self.db.set_authorizer(None)
        self.assertEqual(self.db.execute('SELECT path FROM batch').fetchall(), [(old.as_posix(),)])
        self.assertEqual(self.db.execute('SELECT path FROM archive_gc').fetchall(), [(new.as_posix(),)])
        self.assertEqual((self.state / old).read_bytes(), data)
        self.assertEqual((self.state / new).read_bytes(), data)
        traffic.archive_gc(self.db, self.state)
        self.assertFalse((self.state / new).exists())
        self.assertEqual((self.state / old).read_bytes(), data)

        with patch.object(traffic, 'archive_gc', side_effect=OSError('interrupted before cleanup')):
            with self.assertRaises(OSError):
                migrate_layout(self.db, self.state)
        self.assertEqual(self.db.execute('SELECT path FROM batch').fetchall(), [(new.as_posix(),)])
        self.assertEqual(self.db.execute('SELECT path FROM archive_gc').fetchall(), [(old.as_posix(),)])
        self.assertEqual((self.state / old).read_bytes(), data)
        self.assertEqual(migrate_layout(self.db, self.state)['moved'], 0)
        self.assertFalse((self.state / old).exists())
        self.assertEqual((self.state / new).read_bytes(), data)
        self.assertEqual(self.db.execute('SELECT path FROM archive_gc').fetchall(), [])

    def test_rejects_index_and_gc_traversal(self):
        old, new, data = self.batch('nginx', 'edge', b'archive')
        outside = self.put('outside.gz', data)
        with self.db:
            self.db.execute('UPDATE batch SET path=?', ('raw/../outside.gz',))
            self.db.execute('INSERT INTO archive_gc VALUES (?)', ('raw/../outside.gz',))
        report = migrate_layout(self.db, self.state)
        self.assertEqual((report['errors'], report['moved']), (2, 0))
        self.assertEqual(outside.read_bytes(), data)
        self.assertEqual((self.state / old).read_bytes(), data)
        self.assertFalse((self.state / new).exists())

    def test_rejects_symlinked_archive_parent_before_gc(self):
        old, new, data = self.batch('nginx', 'edge', b'archive')
        outside = self.put('outside/file.gz', data)
        link = self.state / 'raw' / 'escape'
        try:
            link.symlink_to(outside.parent, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest('directory symlinks unavailable')
        with self.db:
            self.db.execute('INSERT INTO archive_gc VALUES (?)', ('raw/escape/file.gz',))
        report = migrate_layout(self.db, self.state)
        self.assertEqual((report['errors'], report['moved']), (1, 0))
        self.assertEqual(outside.read_bytes(), data)
        self.assertEqual((self.state / old).read_bytes(), data)
        self.assertFalse((self.state / new).exists())


if __name__ == '__main__':
    unittest.main()
