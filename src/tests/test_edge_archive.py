import gzip
import hashlib
import json
import sqlite3
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

import shared.archive as traffic
TAG = 'eo-mainland'
PRIOR_DAY = '2028-05-31'
RECEIPT_DAY = '2028-06-01'
BEFORE_MIDNIGHT = '2028-05-31T15:59:59.999999Z'
AT_MIDNIGHT = '2028-05-31T16:00:00Z'


def edge_record(request_id, stamp=BEFORE_MIDNIGHT):
    return dict(RequestID=request_id, RequestTime=stamp, RequestHost='example.net',
                EdgeResponseBytes='0009', EdgeResponseStatusCode=200, EdgeCacheStatus='hit',
                VendorExtra={'规则': ['观察', None, False, 0, 1.0, {'active': True}]})


def encode(obj):
    # JSON comparison distinguishes vendor numbers, booleans and strings.
    return json.dumps(obj, ensure_ascii=False, sort_keys=True).encode()


class EdgeArchive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        self.now = datetime(2028, 6, 1, 12, tzinfo=traffic.CST)

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return self.now.astimezone(tz)

        clock = patch.object(traffic, 'datetime', Clock)
        clock.start()
        self.addCleanup(clock.stop)

    def ingest(self, raw, tag=TAG, source='teo'):
        compressed = gzip.compress(raw, mtime=0)
        self.assertTrue(traffic.ingest(self.db, self.state, source, tag, compressed))
        return hashlib.sha256(raw).hexdigest(), compressed

    def batch_path(self, digest):
        path, = self.db.execute('SELECT path FROM batch WHERE source=? AND tag=? AND hash=?',
                                ('teo', TAG, digest)).fetchone()
        return path

    def units(self, day=PRIOR_DAY, **filters):
        day = date.fromisoformat(day)
        return traffic.archive_units(self.db, (day, day), **filters)

    def read_raw(self, path):
        return zstd.ZstdDecompressor().decompress((self.state / path).read_bytes())

    def metrics(self):
        return (self.db.execute('SELECT * FROM daily ORDER BY day,source,tag,host').fetchall(),
                self.db.execute('SELECT * FROM edge_seen ORDER BY tag,request_id').fetchall())

    def test_request_time_partitions_cst_days_and_preserves_provenance(self):
        prior = [edge_record('z-before', BEFORE_MIDNIGHT),
                 edge_record('plus-before', '2028-06-01T00:59:59.999999+09:00'),
                 edge_record('minus-before', '2028-05-31T11:59:59.999999-04:00')]
        current = [edge_record('z-at', AT_MIDNIGHT),
                   edge_record('plus-at', '2028-06-01T01:00:00+09:00'),
                   edge_record('minus-at', '2028-05-31T12:00:00-04:00')]
        for row in prior:
            row.update(LogTime=AT_MIDNIGHT, EdgeEndTime=AT_MIDNIGHT)
        for row in current:
            row.update(LogTime=BEFORE_MIDNIGHT, EdgeEndTime=BEFORE_MIDNIGHT)
        batches = ([prior[0], current[0], prior[1]], [current[1], prior[2], current[2], prior[0]])
        expected = {PRIOR_DAY: [], RECEIPT_DAY: []}
        receipts = []
        for batch in batches:
            digest, data = self.ingest(encode(batch))
            receipts.append((digest, data, self.batch_path(digest)))
            for index, row in enumerate(batch):
                day = PRIOR_DAY if row in prior else RECEIPT_DAY
                expected[day].append(encode({'_archive': 'edgeone-day-v1', 'batch_hash': digest,
                                             'record_index': index, 'record': row}))
        metrics = self.metrics()
        self.assertEqual(self.db.execute('SELECT day,requests,sent_bytes FROM daily ORDER BY day').fetchall(),
                         [(PRIOR_DAY, 3, 27), (RECEIPT_DAY, 3, 27)])
        self.assertEqual(len(metrics[1]), 6)

        stats = traffic.archive_edgeone(self.db, self.state)
        self.assertEqual((stats['batches'], stats['records'], stats['unclassified']), (2, 7, 0))
        snapshots = {}
        for day, wanted in expected.items():
            found = []
            for source, tag, identity, receipt_day, path in self.units(day):
                self.assertEqual((source, tag, receipt_day), ('teo', TAG, RECEIPT_DAY))
                self.assertTrue(identity.startswith('daily:'))
                raw = self.read_raw(path)
                digest = hashlib.sha256(raw).hexdigest()
                self.assertEqual(Path(path), Path('raw', 'teo', 'example.net', 'daily', *day.split('-'),
                                                  f'{receipt_day}--{digest}.jsonl.zst'))
                envelopes = [json.loads(line) for line in raw.splitlines()]
                found.extend(encode(envelope) for envelope in envelopes)
                self.assertEqual(list(map(encode, traffic.edge_archive_objects(raw, path))),
                                 [encode(envelope['record']) for envelope in envelopes])
                snapshots[path] = (self.state / path).read_bytes()
            self.assertCountEqual(found, wanted)
        self.assertEqual(stats['segments'], len(snapshots))
        self.assertEqual(self.units('2028-06-02'), [])
        self.assertEqual(self.metrics(), metrics)
        for digest, data, original in receipts:
            self.assertFalse((self.state / original).exists())
            self.assertEqual(self.db.execute('SELECT compressed_hash FROM batch WHERE source=? AND tag=? AND hash=?',
                                             ('teo', TAG, digest)).fetchone(),
                             (hashlib.sha256(data).hexdigest(),))
            self.assertFalse(traffic.ingest(self.db, self.state, 'teo', TAG, data))
        self.assertEqual(traffic.archive_edgeone(self.db, self.state),
                         dict(batches=0, records=0, unclassified=0, segments=0))
        paths = {unit[4] for day in expected for unit in self.units(day)}
        self.assertEqual({path: (self.state / path).read_bytes() for path in paths}, snapshots)
        self.assertEqual(self.metrics(), metrics)

    def test_collection_keeps_partial_windows_queryable_until_full_or_next_day(self):
        with patch.object(traffic, 'EDGE_ARCHIVE_WINDOW', 3):
            for marker in ('a', 'b'):
                self.ingest(encode(edge_record(marker)))
            self.ingest(encode(edge_record('overseas')), tag='eo-overseas')
            self.assertEqual(traffic.archive_edgeone(self.db, self.state, flush=False)['batches'], 0)
            self.assertCountEqual([json.loads(gzip.decompress((self.state / u[4]).read_bytes()))['RequestID']
                                   for u in self.units()], ['a', 'b', 'overseas'])
            for marker in ('c', 'd'):
                self.ingest(encode(edge_record(marker)))
            metrics = self.metrics()
            self.assertEqual(traffic.archive_edgeone(self.db, self.state, flush=False)['batches'], 3)
            self.assertCountEqual([Path(u[4]).suffix for u in self.units()], ['.zst', '.gz', '.gz'])
            self.now += timedelta(days=1)
            self.assertEqual(traffic.archive_edgeone(self.db, self.state, flush=False)['batches'], 2)
            self.assertCountEqual([r['RequestID'] for u in self.units()
                                   for r in traffic.edge_archive_objects(self.read_raw(u[4]), u[4])],
                                  ['a', 'b', 'c', 'd', 'overseas'])
            self.assertEqual(self.metrics(), metrics)

    def test_mixed_json_lines_keep_quarantine_and_archive_valid_records(self):
        before = edge_record('before')
        after = edge_record('after')
        missing = edge_record('missing')
        del missing['RequestTime']
        # Other aware timestamps do not classify a record without an aware RequestTime.
        invalid = [edge_record('naive', '2028-05-31T15:59:59'), missing,
                   edge_record('invalid', 'not a time')]
        for row in invalid:
            row.update(LogTime=BEFORE_MIDNIGHT, EdgeEndTime=BEFORE_MIDNIGHT)
        raw = b'\n'.join([b'', encode(before), b'', *map(encode, invalid), b'invalid JSON', encode(after), b''])
        digest, data = self.ingest(raw)
        invalid_digest, invalid_data = self.ingest(b'invalid JSON only\n')
        original = self.batch_path(digest)
        self.assertEqual(list(traffic.edge_archive_objects(raw, original)), [before, *invalid, None, after])
        self.assertIn(('teo', TAG, digest, RECEIPT_DAY, original), self.units())
        self.assertIn(('teo', TAG, invalid_digest, RECEIPT_DAY, self.batch_path(invalid_digest)),
                      self.units(include_empty=True))

        stats = traffic.archive_edgeone(self.db, self.state)
        self.assertEqual((stats['batches'], stats['records'], stats['unclassified']), (2, 2, 5))
        self.assertFalse((self.state / original).exists())
        for batch_hash, compressed in [(digest, data), (invalid_digest, invalid_data)]:
            quarantine = Path('raw', 'teo', 'unclassified', TAG, batch_hash + '.gz')
            self.assertEqual(self.state / self.batch_path(batch_hash), self.state / quarantine)
            self.assertEqual((self.state / quarantine).read_bytes(), compressed)
        units = self.units()
        self.assertEqual(self.units(include_empty=True), units)
        self.assertTrue(all(unit[2].startswith('daily:') for unit in units))
        envelopes = [json.loads(line) for unit in units for line in self.read_raw(unit[4]).splitlines()]
        self.assertCountEqual([(item['batch_hash'], item['record_index'], encode(item['record'])) for item in envelopes],
                              [(digest, 0, encode(before)), (digest, 5, encode(after))])

    def test_units_combine_pending_batches_and_filter_source_tag_and_event_day(self):
        raw = encode(edge_record('packed'))
        self.ingest(raw)
        self.ingest(raw, tag='eo-overseas')
        self.ingest(encode(edge_record('next-day', AT_MIDNIGHT)))
        traffic.archive_edgeone(self.db, self.state)
        packed = self.units(source='teo', tag=TAG)
        self.assertEqual(len(packed), 1)
        self.assertEqual(Path(packed[0][4]).parent.parts[-3:], tuple(PRIOR_DAY.split('-')))
        self.assertEqual(list(traffic.edge_archive_objects(self.read_raw(packed[0][4]), packed[0][4])),
                         [edge_record('packed')])

        pending, _ = self.ingest(encode(edge_record('pending')))
        origin, _ = self.ingest(b'[31/May/2028:23:59:59 +0800] example.net GET / HTTP/1.1 200 9 0.001 127.0.0.1 "-" "Browser"\n',
                                source='nginx', tag='edge')
        pending_unit = ('teo', TAG, pending, RECEIPT_DAY, self.batch_path(pending))
        overseas, = self.units(tag='eo-overseas')
        self.assertEqual(overseas[:2], ('teo', 'eo-overseas'))
        self.assertTrue(overseas[2].startswith('daily:'))
        origin_unit, = self.units(source='nginx')
        self.assertEqual(origin_unit[:4], ('nginx', 'edge', origin, RECEIPT_DAY))
        self.assertCountEqual(self.units(source='teo', tag=TAG), [*packed, pending_unit])
        self.assertCountEqual(self.units(source='teo'), [*packed, pending_unit, overseas])
        self.assertCountEqual(self.units(), [*packed, pending_unit, overseas, origin_unit])
        self.assertEqual(self.units(source='nginx', tag=TAG), [])
        next_day = self.units(RECEIPT_DAY, source='teo', tag=TAG)
        self.assertEqual(len(next_day), 2)  # The pending batch still uses its receipt-day lookup window.
        self.assertIn(pending_unit, next_day)
        self.assertTrue(all(Path(unit[4]).parent.parts[-3:] == tuple(RECEIPT_DAY.split('-'))
                            for unit in next_day if unit != pending_unit))

    def test_daily_decoder_rejects_modified_expanded_bytes_and_invalid_envelope(self):
        self.ingest(encode([edge_record('first'), edge_record('content-marker')]))
        traffic.archive_edgeone(self.db, self.state)
        unit, = self.units()
        path = unit[4]
        raw = self.read_raw(path)
        modified = raw.replace(b'content-marker', b'changed-marker')
        self.assertNotEqual(raw, modified)
        (self.state / path).write_bytes(zstd.ZstdCompressor(write_checksum=True).compress(modified))
        with self.assertRaises(ValueError):
            next(traffic.edge_archive_objects(self.read_raw(path), path))

        malformed = b'{"record":{}}\n'
        malformed_path = f'{RECEIPT_DAY}--{hashlib.sha256(malformed).hexdigest()}.jsonl.gz'
        with self.assertRaises(ValueError):
            list(traffic.edge_archive_objects(malformed, malformed_path))

    def test_prune_expires_parts_and_quarantine_by_receipt_day(self):
        paths = {}
        for marker in ('older', 'newer'):
            receipt = self.now.date().isoformat()
            raw = encode([edge_record(marker), edge_record('naive', '2028-05-31T15:59:59')])
            digest, data = self.ingest(raw)
            paths[receipt] = (digest, data, marker)
            self.now += timedelta(days=1)
        traffic.archive_edgeone(self.db, self.state)
        units = {unit[3]: unit for unit in self.units()}
        self.assertEqual(set(units), set(paths))
        self.assertEqual(len(self.units()), 2)
        archived = {receipt: self.state / unit[4] for receipt, unit in units.items()}
        quarantine = {receipt: self.state / self.batch_path(digest) for receipt, (digest, _, _) in paths.items()}
        daily = self.metrics()[0]
        self.assertEqual(sum(row[5] for row in daily), 2)
        older, newer = sorted(paths)

        self.now += timedelta(days=traffic.retention_days() - 1)
        traffic.prune(self.db, self.state)
        self.assertEqual(self.units(), [units[newer]])
        self.assertFalse(archived[older].exists())
        self.assertFalse(quarantine[older].exists())
        _, data, marker = paths[newer]
        self.assertEqual(quarantine[newer].read_bytes(), data)
        survivor = units[newer][4]
        self.assertEqual(list(traffic.edge_archive_objects(self.read_raw(survivor), survivor)), [edge_record(marker)])
        self.assertEqual(self.metrics()[0], daily)

        self.now += timedelta(days=1)
        traffic.prune(self.db, self.state)
        self.assertEqual(self.units(), [])
        self.assertFalse(archived[newer].exists())
        self.assertFalse(quarantine[newer].exists())
        self.assertEqual(self.metrics()[0], daily)

    def test_locator_transaction_failure_keeps_original_and_retry_recovers(self):
        record = edge_record('keep')
        digest, data = self.ingest(encode([record, edge_record('invalid', 'bad')]))
        original = self.state / self.batch_path(digest)
        legacy = self.units()
        metrics = self.metrics()
        denied = []

        def authorize(action, table, _column, _database, _trigger):
            if action == sqlite3.SQLITE_INSERT and table == 'edge_packed':
                denied.append(table)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.db.set_authorizer(authorize)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                traffic.archive_edgeone(self.db, self.state)
        finally:
            self.db.set_authorizer(None)
        self.assertTrue(denied)
        self.assertEqual(self.units(), legacy)
        self.assertEqual(original.read_bytes(), data)
        self.assertEqual(self.db.execute('SELECT path FROM edge_segment').fetchall(), [])
        self.assertEqual(self.metrics(), metrics)

        self.db.close()
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        staged = [self.state / path for path, in self.db.execute('SELECT path FROM archive_gc')]
        self.assertCountEqual([path.relative_to(self.state).parts[:4] for path in staged],
                              [('raw', 'teo', 'example.net', 'daily'), ('raw', 'teo', 'unclassified', TAG)])
        self.assertTrue(all(path.is_file() for path in staged))

        stats = traffic.archive_edgeone(self.db, self.state)
        self.assertEqual((stats['batches'], stats['records'], stats['segments']), (1, 1, 1))
        unit, = self.units()
        self.assertTrue(unit[2].startswith('daily:'))
        self.assertEqual(list(traffic.edge_archive_objects(self.read_raw(unit[4]), unit[4])), [record])
        quarantine = self.state / self.batch_path(digest)
        self.assertEqual(quarantine.read_bytes(), data)
        self.assertEqual({p for p in (self.state / 'raw').rglob('*') if p.is_file()}, {self.state / unit[4], quarantine})
        self.assertEqual(self.db.execute('SELECT path FROM archive_gc').fetchall(), [])
        self.assertEqual(self.metrics(), metrics)


if __name__ == '__main__':
    unittest.main()
