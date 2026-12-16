import gzip
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import zstandard as zstd

from shared.archive import database
from shared.edge_migration import migrate_edge_segments


FEED = 'eo-mainland'
EVENT = '2028-02-29'
RECEIPT = '2028-03-01'
STAMP = '2028-02-28T17:45:00Z'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def envelope(batch, index, record, *, ending=b'\n'):
    return json.dumps(dict(_archive='edgeone-day-v1', batch_hash=batch, record_index=index,
                           record=record), ensure_ascii=False).encode() + ending


def record(host, identifier):
    return dict(RequestHost=host, RequestID=identifier, RequestTime=STAMP, vendor=['原样', False])


def destination(domain, digest, *, codec='gz'):
    return f'raw/teo/{domain}/daily/2028/02/29/{RECEIPT}--{digest}.jsonl.{codec}'


class EdgeSegmentMigration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.db = database(self.state)
        self.addCleanup(self.db.close)

    def put(self, relative, data):
        path = self.state / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def batch(self, *records, tag=FEED):
        raw = b''.join(json.dumps(item, ensure_ascii=False).encode() + b'\n' for item in records)
        digest = sha(raw)
        data = gzip.compress(raw, mtime=47)
        unknown = records.count(None)
        count = len(records) - unknown
        path = None
        if unknown:
            path = f'raw/edgeone/{tag}/unclassified/{RECEIPT}/{digest}.gz'
            self.put(path, data)
        with self.db:
            self.db.execute('INSERT INTO batch VALUES (?,?,?,?,?,?,?,?,?)',
                            ('teo', tag, digest, RECEIPT, path, sha(data), len(data), count, unknown))
            self.db.execute('INSERT INTO edge_packed VALUES (?,?,?,?,?)', (tag, digest, count, unknown, RECEIPT))
        return digest

    def segment(self, lines, members, *, source='teo', tag=FEED, codec='gz'):
        raw = b''.join(lines)
        digest = sha(raw)
        data = (zstd.ZstdCompressor(write_checksum=True).compress(raw) if codec == 'zst'
                else gzip.compress(raw, mtime=83))
        path = f'raw/{source}/{tag}/daily/{EVENT}/{RECEIPT}--{digest}.jsonl.{codec}'
        with self.db:
            self.db.execute('INSERT INTO edge_segment VALUES (?,?,?,?,?,?,?,?,?)',
                            (tag, digest, EVENT, RECEIPT, path, sha(data), len(data), len(raw), len(lines)))
            self.db.executemany('INSERT INTO edge_member VALUES (?,?,?)', ((tag, batch, digest) for batch in members))
        self.put(path, data)
        return path, digest, data

    def snapshot(self):
        return (tuple(self.db.iterdump()),
                {path.relative_to(self.state): path.read_bytes()
                 for path in (self.state / 'raw').rglob('*') if path.is_file()})

    def test_split_keeps_exact_envelopes_membership_and_ingest_receipts(self):
        first, second = record('a.Example.org', 'first'), record('assets.example.co.uk', 'second')
        third, probe = record('b.example.org', 'third'), dict(RequestTime=STAMP, RequestID='probe')
        batch_a, batch_b = self.batch(first, None, second), self.batch(third, probe)
        a = envelope(batch_a, 0, first, ending=b'\r\n')
        b = envelope(batch_a, 2, second)
        c = envelope(batch_b, 0, third)
        d = envelope(batch_b, 1, probe)
        old, _, _ = self.segment((a, b, c, d), (batch_a, batch_b))
        with self.db:
            self.db.execute('INSERT INTO edge_seen VALUES (?,?,?)', (FEED, 'first', EVENT))
            self.db.execute('''INSERT INTO daily (day,source,tag,profile,host,requests,sent_bytes,errors)
                VALUES (?,'teo',?,'CN','a.example.org',1,51,1)''', (EVENT, FEED))
        tables = ('batch', 'edge_packed', 'edge_seen', 'daily')
        rows_before = [self.db.execute(f'SELECT * FROM {table}').fetchall() for table in tables]
        original, = self.db.execute('SELECT path FROM batch WHERE path IS NOT NULL').fetchone()
        original_data = (self.state / original).read_bytes()
        before = self.snapshot()
        uri = (self.state / 'traffic.sqlite3').as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True)) as readonly:
            plan = migrate_edge_segments(readonly, self.state, dry_run=True)
        self.assertEqual((plan['source_files'], plan['target_files'], plan['split'], plan['records'],
                          plan['moved'], plan['errors']), (1, 3, 1, 4, 0, 0))
        self.assertEqual(self.snapshot(), before)

        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['moved'], result['missing'], result['errors']), (1, 0, 0))
        self.assertFalse((self.state / old).exists())
        self.assertEqual((self.state / original).read_bytes(), original_data)
        self.assertEqual([self.db.execute(f'SELECT * FROM {table}').fetchall() for table in tables], rows_before)
        children, memberships = [], []
        for domain, lines, batches in (('example.org', (a, c), (batch_a, batch_b)),
                                       ('example.co.uk', (b,), (batch_a,)),
                                       ('unclassified', (d,), (batch_b,))):
            raw = b''.join(lines)
            digest = sha(raw)
            relative = destination(domain, digest)
            data = (self.state / relative).read_bytes()
            self.assertEqual(gzip.decompress(data), raw)
            children.append((FEED, digest, EVENT, RECEIPT, relative, sha(data), len(data), len(raw), len(lines)))
            memberships.extend((FEED, batch, digest) for batch in batches)
        self.assertCountEqual(self.db.execute('SELECT * FROM edge_segment'), children)
        self.assertCountEqual(self.db.execute('SELECT * FROM edge_member'), memberships)
        before = self.snapshot()
        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['moved'], result['split'], result['errors']), (0, 0, 0))
        self.assertEqual(self.snapshot(), before)

    def test_move_legacy_segments_verbatim_to_shared_domain_locator(self):
        req = record('www.example.net', 'legacy')
        batches = [self.batch(req, tag=tag) for tag in (FEED, 'eo-overseas')]
        old, digest, data = self.segment((envelope(batches[0], 0, req),), (batches[0],), source='edgeone')
        second, _, _ = self.segment((envelope(batches[1], 0, req),), (batches[1],), tag='eo-overseas')
        memberships = list(self.db.execute('SELECT * FROM edge_member ORDER BY tag'))

        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['moved'], result['target_files'], result['split'], result['errors']), (2, 1, 0, 0))
        path = destination('example.net', digest)
        self.assertEqual((self.state / path).read_bytes(), data)
        self.assertFalse((self.state / old).exists())
        self.assertFalse((self.state / second).exists())
        self.assertEqual(list(self.db.execute('SELECT tag,hash,path,compressed_hash FROM edge_segment ORDER BY tag')),
                         [(tag, digest, path, sha(data)) for tag in (FEED, 'eo-overseas')])
        self.assertEqual(list(self.db.execute('SELECT * FROM edge_member ORDER BY tag')), memberships)

    def test_identical_content_in_different_codecs_retains_each_encoding(self):
        item = record('www.example.net', 'shared')
        expected = []
        for tag, codec in ((FEED, 'gz'), ('eo-overseas', 'zst')):
            batch = self.batch(item, tag=tag)
            _, digest, data = self.segment((envelope(batch, 0, item),), (batch,), tag=tag, codec=codec)
            expected.append((tag, digest, destination('example.net', digest, codec=codec), sha(data), len(data)))
        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['moved'], result['target_files'], result['errors']), (2, 2, 0))
        self.assertCountEqual(self.db.execute('SELECT tag,hash,path,compressed_hash,bytes FROM edge_segment'), expected)
        for _, _, path, compressed, _ in expected:
            self.assertEqual(sha((self.state / path).read_bytes()), compressed)

    def test_zstd_split_verifies_staged_child_and_publishes_checksummed_frames(self):
        first, second = record('a.example.org', 'first'), record('b.example.net', 'second')
        batch = self.batch(first, second)
        a, b = envelope(batch, 0, first, ending=b'\r\n'), envelope(batch, 1, second)
        old, _, _ = self.segment((a, b), (batch,), codec='zst')
        staged = destination('example.org', sha(a), codec='zst')
        self.put(staged, gzip.compress(a, mtime=0))
        before = self.snapshot()
        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['errors'], result['moved'], result['first_issue']['path']), (1, 0, staged))
        self.assertEqual(self.snapshot(), before)

        existing = zstd.ZstdCompressor(level=1, write_checksum=True).compress(a)
        self.put(staged, existing)
        before = self.snapshot()
        plan = migrate_edge_segments(self.db, self.state, dry_run=True)
        self.assertEqual((plan['split'], plan['target_files'], plan['errors']), (1, 2, 0))
        self.assertEqual(self.snapshot(), before)
        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['moved'], result['split'], result['errors']), (1, 1, 0))
        self.assertFalse((self.state / old).exists())
        self.assertEqual((self.state / staged).read_bytes(), existing)
        expected = []
        for domain, raw in (('example.org', a), ('example.net', b)):
            path = destination(domain, sha(raw), codec='zst')
            data = (self.state / path).read_bytes()
            params = zstd.get_frame_parameters(data)
            self.assertTrue(params.has_checksum)
            self.assertEqual(params.content_size, len(raw))
            self.assertEqual(zstd.ZstdDecompressor().decompress(data), raw)
            expected.append((FEED, sha(raw), EVENT, RECEIPT, path, sha(data), len(data), len(raw), 1))
        self.assertCountEqual(self.db.execute('SELECT * FROM edge_segment'), expected)
        self.assertCountEqual(self.db.execute('SELECT * FROM edge_member'), [(FEED, batch, sha(raw)) for raw in (a, b)])
        result = migrate_edge_segments(self.db, self.state)
        self.assertEqual((result['moved'], result['errors']), (0, 0))

    def test_bad_partition_blocks_all_writes(self):
        valid = record('a.example.org', 'first')
        later = dict(record('a.example.net', 'later'), RequestTime='2028-02-29T17:45:00Z')
        for item, tag in ((valid, FEED), (later, 'later-feed')):
            batch = self.batch(item, tag=tag)
            path, _, _ = self.segment((envelope(batch, 0, item),), (batch,), tag=tag)
        before = self.snapshot()
        for dry_run in (True, False):
            report = migrate_edge_segments(self.db, self.state, dry_run=dry_run)
            self.assertEqual((report['files'], report['errors'], report['moved']), (2, 1, 0))
            self.assertEqual(report['first_issue']['path'], path)
            self.assertEqual(self.snapshot(), before)

    def test_failed_split_publication_keeps_parent_and_reuses_staged_children(self):
        first, second = record('a.example.org', 'first'), record('b.example.net', 'second')
        batch = self.batch(first, second)
        a, b = envelope(batch, 0, first), envelope(batch, 1, second)
        old, digest, data = self.segment((a, b), (batch,))
        targets = [destination('example.org', sha(a)), destination('example.net', sha(b))]

        def deny_delete(action, table, _column, _database, _trigger):
            return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_DELETE and table == 'edge_segment' else sqlite3.SQLITE_OK

        self.db.set_authorizer(deny_delete)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                migrate_edge_segments(self.db, self.state)
        finally:
            self.db.set_authorizer(None)
        self.assertEqual(self.db.execute('SELECT hash,path FROM edge_segment').fetchall(), [(digest, old)])
        self.assertEqual(self.db.execute('SELECT * FROM edge_member').fetchall(), [(FEED, batch, digest)])
        self.assertEqual((self.state / old).read_bytes(), data)
        self.assertCountEqual(self.db.execute('SELECT path FROM archive_gc'), ((path,) for path in targets))
        staged = [(self.state / path).read_bytes() for path in targets]

        report = migrate_edge_segments(self.db, self.state)
        self.assertEqual((report['moved'], report['errors']), (1, 0))
        self.assertFalse((self.state / old).exists())
        self.assertEqual([(self.state / path).read_bytes() for path in targets], staged)
        self.assertEqual(self.db.execute('SELECT path FROM archive_gc').fetchall(), [])


if __name__ == '__main__':
    unittest.main()
