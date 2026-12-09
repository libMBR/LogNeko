import gzip
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import shared.archive as traffic
from client.merge import MergedView


class ErrorCounts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        self.today = datetime.now(traffic.CST).replace(hour=0, minute=0, second=0, microsecond=0)

    def edge(self, request_id, status, exception='no_exception', **fields):
        return dict(RequestID=request_id, RequestHost='EXAMPLE.NET.', EdgeResponseBytes=10,
                    EdgeResponseStatusCode=status, EdgeException=exception,
                    RequestTime=self.today.astimezone(timezone.utc).isoformat()) | fields

    def store(self, source, tag, raw):
        with redirect_stdout(StringIO()):
            traffic.ingest(self.db, self.state, source, tag, gzip.compress(raw), account_id='123456')

    def ingest(self, *records, tag='eo-mainland'):
        self.store('teo', tag, json.dumps(records).encode())

    def unversion(self):
        with self.db:
            self.db.execute('UPDATE daily SET errors=s4xx+s5xx')
            self.db.execute('DROP TABLE error_coverage')
            self.db.execute('DROP TABLE error_policy')

    def cdn(self, *statuses):
        return ''.join(f'{self.today:%Y%m%d%H%M%S} 203.0.113.1 example.net /cdn 66 70 0 {status} '
                       '"-" 0 "Browser" - GET HTTP/1.1 hit\n' for status in statuses).encode()

    def daily(self):
        return self.db.execute('SELECT day,tag,host,requests,s2xx,s4xx,s5xx,errors FROM daily ORDER BY day,tag,host').fetchall()

    def test_severe_status_and_explicit_timeout_union(self):
        timeout = 'edge_response_exception.timeout'
        accepted = [self.edge('a', 200, timeout), self.edge('b', 0, timeout), self.edge('c', 504, timeout),
                    self.edge('d', 0), self.edge('e', 200, 'timeout'), self.edge('f', 429),
                    self.edge('g', 200, 'edge_response_exception.connect_timeout'),
                    self.edge('h', 408), self.edge('i', 404), self.edge('j', 499),
                    self.edge('k', 404, timeout), self.edge('l', 200, '.timeout')]
        raw = json.dumps(accepted).encode()
        ordinary = list(traffic.edge_rows(raw))
        flagged = list(traffic.edge_rows(raw, with_errors=True))
        self.assertEqual([row[:-1] for row in flagged], ordinary)
        self.assertEqual([row[-1] for row in flagged],
                         [True, True, True, True, False, False, False, True, False, False, True, False])
        self.ingest(*accepted)
        self.assertEqual(self.daily(), [(self.today.date().isoformat(), 'eo-mainland', 'example.net', 12, 4, 5, 1, 6)])
        for source in ('nginx', 'qcloud'):
            self.assertTrue(traffic.response_error(source, 0, accepted[1]))
            self.assertFalse(traffic.response_error(source, 200, accepted[0]))
            self.assertTrue(traffic.response_error(source, 504, accepted[2]))
            self.assertTrue(traffic.response_error(source, 408))
            for status in (404, 429, 499):
                self.assertFalse(traffic.response_error(source, status, accepted[0]))

    def test_old_schema_initializes_once_and_old_reader_has_status_baseline(self):
        day = self.today.date().isoformat()
        self.ingest(self.edge('a', 504), self.edge('b', 200, 'edge_response_exception.timeout'), self.edge('c', 404))
        self.unversion()
        with closing(sqlite3.connect((self.state / 'traffic.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
            self.assertEqual(traffic.daily_error_column(db), 's5xx')
        with self.db:
            self.db.execute('ALTER TABLE daily DROP COLUMN errors')
        with closing(sqlite3.connect((self.state / 'traffic.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
            view = MergedView(db, self.state, (self.today.date(), self.today.date()), '', False)
            list(view.scan())
            self.assertEqual(view.error_totals, {'example.net': 1})
        with closing(traffic.database(self.state)) as db:
            self.assertEqual(self.daily(), [(day, 'eo-mainland', 'example.net', 3, 1, 1, 1, 1)])
            self.assertEqual(db.execute('SELECT unverified_requests FROM error_coverage').fetchone(), (3,))
            self.ingest(self.edge('d', 408))
            self.assertEqual(db.execute('SELECT unverified_requests FROM error_coverage').fetchone(), (3,))
        with closing(traffic.database(self.state)) as db:
            self.assertEqual(db.execute('SELECT errors FROM daily').fetchone(), (2,))
            self.assertEqual(traffic.daily_error_column(db), 'errors')

    def test_recount_packed_pending_receipts_and_websocket_identity(self):
        yesterday = self.today - timedelta(days=1)
        before_midnight = (self.today - timedelta(seconds=1)).astimezone(timezone.utc).isoformat()
        old = self.edge('a', 200, 'edge_response_exception.timeout', RequestTime=before_midnight)
        ws = self.edge('socket', 0, 'edge_response_exception.timeout', RequestProtocol='WebSocket', LogTime='first')
        no_id = self.edge('-', 200, 'edge_response_exception.timeout')
        self.ingest(old, ws, no_id, self.edge('status', 504, 'edge_response_exception.timeout'))
        self.assertEqual(traffic.archive_edgeone(self.db, self.state)['segments'], 2)
        self.ingest(old, ws, ws | {'LogTime': 'second'}, no_id, self.edge('ordinary', 0),
                    self.edge('bad-host', 0, 'edge_response_exception.timeout', RequestHost='bad host'),
                    self.edge('bad-day', 0, 'edge_response_exception.timeout',
                              RequestTime=(self.today + timedelta(days=2)).isoformat()))
        self.ingest(old, tag='eo-overseas')
        before = self.daily()
        self.assertEqual(before, [
            (yesterday.date().isoformat(), 'eo-mainland', 'example.net', 1, 1, 0, 0, 1),
            (yesterday.date().isoformat(), 'eo-overseas', 'example.net', 1, 1, 0, 0, 1),
            (self.today.date().isoformat(), 'eo-mainland', 'example.net', 6, 2, 0, 1, 6),
        ])
        audit = {name: self.db.execute(f'SELECT * FROM {name}').fetchall()
                 for name in ('edge_seen', 'batch', 'edge_segment', 'edge_member', 'edge_packed')}
        self.unversion()
        for _ in range(2):
            stats = traffic.recount_errors(self.db, self.state)
            self.assertEqual((stats['covered_requests'], stats['unverified_requests'], stats['errors']), (8, 0, 8))
            self.assertEqual(stats['sources']['teo']['segments'], 2)
            self.assertEqual(self.daily(), before)
            for name, rows in audit.items():
                self.assertEqual(self.db.execute(f'SELECT * FROM {name}').fetchall(), rows)
        traffic.archive_edgeone(self.db, self.state)
        self.assertEqual(traffic.recount_errors(self.db, self.state)['errors'], 8)
        self.assertEqual(self.daily(), before)

    def test_split_batch_keeps_first_record_even_when_segments_scan_out_of_order(self):
        self.ingest(self.edge('id', 404), self.edge('id', 408), self.edge('other', 408))
        with patch.object(traffic, 'EDGE_SEGMENT_RAW', 1):
            self.assertEqual(traffic.archive_edgeone(self.db, self.state)['segments'], 3)
        self.unversion()
        for order in ('OFF', 'ON'):
            self.db.execute(f'PRAGMA reverse_unordered_selects={order}')
            stats = traffic.recount_errors(self.db, self.state)
            self.assertEqual((stats['covered_requests'], stats['errors']), (2, 1))

    def test_quarantined_original_recovers_unserializable_record_without_recounting_segments(self):
        self.ingest(self.edge('original', 408, VendorField=float('nan')), self.edge('packed', 503))
        traffic.archive_edgeone(self.db, self.state)
        self.unversion()
        stats = traffic.recount_errors(self.db, self.state)
        self.assertEqual((stats['covered_requests'], stats['errors']), (2, 2))

    def test_corrupt_or_missing_retained_archive_rolls_back_first_migration(self):
        self.ingest(self.edge('packed', 200, 'edge_response_exception.timeout'))
        traffic.archive_edgeone(self.db, self.state)
        self.ingest(self.edge('pending', 504), self.edge('client', 404))
        self.store('qcloud', 'overseas', self.cdn(404, 408))
        self.unversion()
        before = self.db.execute('SELECT * FROM daily').fetchall()
        paths = self.db.execute('SELECT path FROM edge_segment UNION ALL SELECT path FROM batch WHERE path IS NOT NULL').fetchall()
        for index, (relative,) in enumerate(paths):
            path = self.state / relative
            packed = path.read_bytes()
            if index == 0:
                path.unlink()
            else:
                path.write_bytes(packed[:-1] + bytes([packed[-1] ^ 1]))
            with self.assertRaisesRegex(ValueError, 'Cannot recount archive'):
                traffic.recount_errors(self.db, self.state)
            self.assertEqual(self.db.execute('SELECT * FROM daily').fetchall(), before)
            self.assertEqual(traffic.daily_error_column(self.db), 's5xx')
            self.assertFalse(self.db.in_transaction)
            path.write_bytes(packed)

    def test_valid_archive_with_inconsistent_batch_receipt_is_rejected(self):
        self.store('qcloud', 'mainland', self.cdn(408, 429) + b'invalid\n')
        with self.db:
            self.db.execute('UPDATE batch SET rows=1, invalid=2')
        with self.assertRaisesRegex(ValueError, 'does not match the retained batch receipt'):
            traffic.recount_errors(self.db, self.state)

    def test_same_receipt_day_uses_batch_acceptance_for_a_changed_replay(self):
        self.ingest(self.edge('id', 200))
        self.ingest(self.edge('id', 200, 'edge_response_exception.timeout'), self.edge('new', 404))
        before = self.daily()
        stats = traffic.recount_errors(self.db, self.state)
        self.assertEqual((stats['covered_requests'], stats['errors']), (2, 0))
        self.assertEqual(self.daily(), before)

    def test_equivalent_replay_still_has_to_fit_the_recorded_batch_slots(self):
        duplicate = self.edge('duplicate', 408)
        self.ingest(duplicate, duplicate, self.edge('original', 404))
        self.ingest(duplicate, self.edge('other', 404), self.edge('other', 404))
        self.unversion()
        stats = traffic.recount_errors(self.db, self.state)
        self.assertEqual((stats['covered_requests'], stats['errors']), (3, 1))
        with self.db:
            self.db.execute('UPDATE batch SET rows=CASE rows WHEN 1 THEN 0 ELSE 3 END')
        with self.assertRaisesRegex(ValueError, 'does not match the retained batch receipt'):
            traffic.recount_errors(self.db, self.state)

    def test_unversioned_migration_across_sources_with_partial_coverage_and_dry_run(self):
        nginx = ''.join(f'[{self.today:%d/%b/%Y:%H:%M:%S %z}] Example.NET. GET /legacy HTTP/2.0 '
                        f'{status:03d} 71 0.001 127.0.0.1 "-" "Browser"\n' for status in (0, 404))
        structured = dict(schema='traffic-nginx-v1', time_iso8601=self.today.isoformat(), msec='',
                          host='example.net', request_method='GET', request_uri='/json', bytes_sent=42,
                          request_time='0.1', http_user_agent='Browser', request_id='json', eo_log_uuid='')
        nginx += ''.join(json.dumps(structured | {'status': status}) + '\n' for status in (408, 503, 499))
        self.store('nginx', 'edge', nginx.encode() + b'invalid\n')
        self.store('qcloud', 'mainland', self.cdn(500, 404))
        with self.db:
            self.db.execute("UPDATE batch SET path=NULL WHERE source='qcloud'")
        self.store('qcloud', 'mainland', self.cdn(0, 408, 429))
        self.ingest(self.edge('timeout', 404, 'origin.timeout'), self.edge('plain', 404),
                    self.edge('http', 503, 'origin.timeout'))
        self.unversion()
        before = self.db.execute('SELECT * FROM daily').fetchall()
        stats = traffic.recount_errors(self.db, self.state, dry_run=True)
        self.assertEqual(self.db.execute('SELECT * FROM daily').fetchall(), before)
        self.assertEqual(traffic.daily_error_column(self.db), 's5xx')
        self.assertEqual(traffic.recount_errors(self.db, self.state), stats)
        self.assertEqual(traffic.recount_errors(self.db, self.state), stats)
        self.assertEqual((stats['requests'], stats['covered_requests'], stats['unverified_requests'], stats['errors']),
                         (13, 11, 2, 8))
        after = self.db.execute('SELECT * FROM daily').fetchall()
        error_index = next(row[0] for row in self.db.execute('PRAGMA table_info(daily)') if row[1] == 'errors')
        self.assertEqual([row[:error_index] + row[error_index + 1:] for row in after],
                         [row[:error_index] + row[error_index + 1:] for row in before])
        self.assertEqual({row[1]: row[error_index] for row in after}, {'qcloud': 3, 'nginx': 3, 'teo': 2})
        self.assertEqual(self.db.execute('SELECT source,unverified_requests FROM error_coverage').fetchall(), [('qcloud', 2)])

    def test_expired_raw_preserves_only_versioned_severe_counts(self):
        self.ingest(self.edge('old', 200, 'edge_response_exception.timeout'), self.edge('status', 504),
                    self.edge('no', 404), self.edge('also-no', 499))
        with self.db:
            self.db.execute('UPDATE batch SET path=NULL')
        stats = traffic.recount_errors(self.db, self.state)
        self.assertEqual((stats['covered_requests'], stats['unverified_requests'], stats['errors']), (0, 0, 2))
        self.unversion()
        stats = traffic.recount_errors(self.db, self.state)
        self.assertEqual((stats['covered_requests'], stats['unverified_requests'], stats['errors']), (0, 4, 1))
        self.assertEqual(self.daily()[0][-1], 1)
