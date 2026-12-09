import csv
import gzip
import json
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import shared.archive as traffic
from server import collector
class TotalBytes(unittest.TestCase):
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

    def edge(self, identity, **fields):
        return dict(RequestID=identity, RequestTime=self.now.isoformat(), RequestHost='example.net',
                    EdgeResponseStatusCode=200, EdgeResponseBytes=10) | fields

    def nginx(self, **fields):
        row = dict(schema='traffic-nginx-v1', time_iso8601=self.now.isoformat(), msec='', host='example.net',
                   request_method='GET', request_uri='/resource', status=503, bytes_sent=11, request_time='0.01',
                   http_user_agent='Browser', request_id='origin', eo_log_uuid='') | fields
        return json.dumps(row).encode() + b'\n'

    def cdn(self):
        return (f'{self.now:%Y%m%d%H%M%S} 203.0.113.1 example.net /asset 66 70 0 408 '
                '"-" 0 "Browser" - GET HTTP/1.1 hit\n').encode()

    def store(self, source, tag, raw):
        with redirect_stdout(StringIO()):
            return traffic.ingest(self.db, self.state, source, tag, gzip.compress(raw, mtime=0), account_id='123456')

    def ingest(self, *rows, tag='eo-mainland'):
        return self.store('teo', tag, json.dumps(rows).encode())

    def legacy_schema(self):
        with self.db:
            self.db.execute('DROP TABLE byte_accounted')
            for column in ('request_bytes', 'total_bytes', 'request_bytes_known'):
                self.db.execute(f'ALTER TABLE daily DROP COLUMN {column}')

    def totals(self):
        return self.db.execute('''SELECT day,source,host,requests,sent_bytes,errors,
            request_bytes,total_bytes,request_bytes_known FROM daily ORDER BY day,source,host''').fetchall()

    def test_optional_sizes_preserve_core_records_and_zero_is_known(self):
        invalid = (None, -1, '-1', True, 1.0, 0.5, '1e2', '１２', '+2', '1' * 5000,
                   2**63, str(2**63), [], {}, float('inf'), float('nan'))
        rows = [self.edge(str(i), RequestBytes=value) for i, value in enumerate(invalid)]
        rows.extend((self.edge('missing'), self.edge('zero', RequestBytes=0), self.edge('decimal', RequestBytes='42')))
        raw = json.dumps(rows).encode()
        baseline = list(traffic.edge_rows(raw, with_errors=True))
        sized = list(traffic.edge_rows(raw, with_errors=True, with_size=True))
        self.assertEqual([row[:-1] for row in sized], baseline)
        self.assertEqual([row[-1] for row in sized], [None] * (len(invalid) + 1) + [0, 42])
        self.store('teo', 'eo-mainland', raw)
        self.assertEqual(self.totals(), [(self.now.date().isoformat(), 'teo', 'example.net',
                                        len(rows), 10 * len(rows), 0, 42, 10 * len(rows) + 42, 2)])
        self.assertEqual(self.db.execute('SELECT rows,invalid FROM batch').fetchone(), (len(rows), 0))

    def test_legacy_baseline_backfill_across_sources_and_expired_input(self):
        self.store('nginx', 'edge', self.nginx(request_length='500', request_id='expired'))
        with self.db:
            self.db.execute('UPDATE batch SET path=NULL')
        self.store('nginx', 'edge', self.nginx(request_length='25') + self.nginx(request_length='-'))
        self.store('qcloud', 'mainland', self.cdn())
        parsed, = traffic.cdn_rows(self.cdn())
        self.assertEqual(list(traffic.cdn_rows(self.cdn(), with_size=True)), [(*parsed, None)])
        self.legacy_schema()
        day = self.now.date().isoformat()
        with closing(traffic.database(self.state)) as db:
            self.assertEqual(self.totals(), [(day, 'nginx', 'example.net', 3, 33, 3, 0, 33, 0),
                                            (day, 'qcloud', 'example.net', 1, parsed[2], 1, 0, parsed[2], 0)])
            audit = {table: db.execute(f'SELECT * FROM {table}').fetchall()
                     for table in ('batch', 'edge_seen', 'error_policy', 'error_coverage')}
            preview = traffic.recount_bytes(db, self.state, dry_run=True)
            self.assertEqual(self.totals()[0][-3:], (0, 33, 0))
            self.assertEqual(traffic.recount_bytes(db, self.state), preview)
            self.assertEqual(traffic.recount_bytes(db, self.state), preview)
            self.assertEqual((preview['requests'], preview['covered_requests'], preview['request_bytes_known'],
                              preview['unknown_requests'], preview['request_bytes'], preview['total_bytes']),
                             (4, 3, 1, 3, 25, parsed[2] + 58))
            self.assertEqual(preview['sources']['nginx']['request_bytes_known'], 1)
            self.assertEqual(self.totals()[0], (day, 'nginx', 'example.net', 3, 33, 3, 25, 58, 1))
            for table, rows in audit.items():
                self.assertEqual(db.execute(f'SELECT * FROM {table}').fetchall(), rows)

    def test_packed_recount_matches_receipts_and_survives_raw_pruning(self):
        prior = (self.now.replace(hour=0) - timedelta(microseconds=1)).isoformat()
        event = self.edge('prior', RequestTime=prior, RequestBytes=5)
        socket = self.edge('socket', RequestProtocol='WebSocket', LogTime='first', RequestBytes=7)
        unknown = self.edge('optional', RequestBytes=float('nan'))
        self.assertTrue(self.ingest(event, socket, self.edge('-', RequestBytes=0)))
        self.assertFalse(self.ingest(event, socket, self.edge('-', RequestBytes=0)))
        with patch.object(traffic, 'EDGE_SEGMENT_RAW', 1):
            self.assertEqual(traffic.archive_edgeone(self.db, self.state)['segments'], 3)
        self.ingest(event | {'RequestBytes': 1000}, socket | {'RequestBytes': 2000},
                    socket | {'LogTime': 'second', 'RequestBytes': 11}, unknown)
        self.legacy_schema()
        with closing(traffic.database(self.state)):
            pass
        self.ingest(self.edge('new', RequestBytes=3))
        preview = traffic.recount_bytes(self.db, self.state, dry_run=True)
        self.assertEqual(self.totals()[-1][-3:], (3, 53, 1))
        self.assertEqual(traffic.recount_bytes(self.db, self.state), preview)
        self.assertEqual(self.totals(), [
            (prior[:10], 'teo', 'example.net', 1, 10, 0, 5, 15, 1),
            (self.now.date().isoformat(), 'teo', 'example.net', 5, 50, 0, 21, 71, 4),
        ])
        self.assertEqual(preview['sources']['teo']['segments'], 3)
        self.assertEqual((preview['covered_requests'], preview['request_bytes_known'], preview['unknown_requests']),
                         (6, 5, 1))
        before = self.totals()
        self.now += timedelta(days=traffic.retention_days() + 1)
        traffic.prune(self.db, self.state)
        result = traffic.recount_bytes(self.db, self.state)
        self.assertEqual((result['covered_requests'], result['request_bytes_known'], result['total_bytes']),
                         (0, 5, 86))
        self.assertEqual(self.totals(), before)

    def test_conflicting_same_day_replays_remain_unknown(self):
        first = self.edge('replay', RequestBytes=20)
        self.ingest(first, first, self.edge('first-only', RequestBytes=2))
        others = self.edge('second-only', RequestBytes=3)
        self.ingest(first | {'RequestBytes': 999}, others, others)
        traffic.archive_edgeone(self.db, self.state)
        self.legacy_schema()
        for order in ('OFF', 'ON'):
            self.db.execute(f'PRAGMA reverse_unordered_selects={order}')
            stats = traffic.recount_bytes(self.db, self.state, dry_run=True)
            self.assertEqual((stats['covered_requests'], stats['request_bytes'], stats['request_bytes_known'],
                              stats['unknown_requests']), (3, 5, 2, 1))
        self.assertEqual(traffic.recount_bytes(self.db, self.state), stats)
        self.assertEqual(self.totals()[0][-3:], (5, 35, 2))
        self.assertEqual(traffic.recount_errors(self.db, self.state)['covered_requests'], 3)

    def test_corrupt_provenance_rolls_back_schema_and_counters(self):
        self.store('nginx', 'edge', self.nginx(request_length='25'))
        self.ingest(self.edge('packed', RequestBytes=12))
        traffic.archive_edgeone(self.db, self.state)
        self.legacy_schema()
        before = self.db.execute('SELECT * FROM daily').fetchall()
        with self.db:
            self.db.execute('DELETE FROM edge_member')
        with self.assertRaisesRegex(ValueError, 'EdgeOne batch membership'):
            traffic.recount_bytes(self.db, self.state)
        self.assertEqual(self.db.execute('SELECT * FROM daily').fetchall(), before)
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='byte_accounted'").fetchone())
        self.assertFalse(self.db.in_transaction)

    def test_recount_cli_preview_preserves_unversioned_errors(self):
        self.store('nginx', 'edge', self.nginx(request_length='25', status=404))
        with self.db:
            self.db.execute('DROP TABLE error_policy')
            self.db.execute('DROP TABLE error_coverage')
            self.db.execute('UPDATE daily SET errors=99')
        self.legacy_schema()
        output = StringIO()
        with patch.object(sys, 'argv', ['traffic.py', '--state', str(self.state), 'recount-bytes', '--dry-run']), \
                redirect_stdout(output):
            collector.main()
        self.assertEqual(json.loads(output.getvalue())['request_bytes'], 25)
        self.assertEqual(self.db.execute('SELECT errors FROM daily').fetchone(), (99,))
        self.assertTrue({'error_policy', 'error_coverage', 'byte_accounted'}.isdisjoint(
            row[0] for row in self.db.execute('SELECT name FROM sqlite_master')))
        self.assertFalse((self.state / 'reports').exists())

    def test_combined_overflow_rolls_back_ingest_and_backfill(self):
        limit = 2**63 - 1
        overflow = self.edge('oversized-total', EdgeResponseBytes=1, RequestBytes=limit)
        with self.assertRaisesRegex(ValueError, 'signed 64-bit integer limit'):
            self.ingest(overflow)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM edge_seen').fetchone(), (0,))
        self.ingest(self.edge('max', EdgeResponseBytes=2, RequestBytes=limit - 2))
        audit = {table: self.db.execute(f'SELECT * FROM {table}').fetchall()
                 for table in ('daily', 'batch', 'edge_seen', 'byte_accounted')}
        with self.assertRaisesRegex(ValueError, 'signed 64-bit integer limit'):
            self.ingest(self.edge('other', RequestHost='other.example.net'), self.edge('too-much'))
        for table, rows in audit.items():
            self.assertEqual(self.db.execute(f'SELECT * FROM {table}').fetchall(), rows)
        self.ingest(self.edge('max-other-feed', EdgeResponseBytes=2, RequestBytes=limit - 2), tag='alt-mainland')
        traffic.report(self.db, self.state)
        with (self.state / 'reports/daily.csv').open(newline='') as stream:
            daily, = csv.DictReader(stream)
        self.assertEqual(daily['total_bytes'], str(2 * limit))
        with patch.object(traffic, 'request_size', return_value=None):
            self.ingest(overflow, tag='historical')
        self.legacy_schema()
        with self.assertRaisesRegex(ValueError, 'signed 64-bit integer limit'):
            traffic.recount_bytes(self.db, self.state)
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='byte_accounted'").fetchone())
