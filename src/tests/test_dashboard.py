import gzip
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date, datetime, timedelta
from io import StringIO
from pathlib import Path

import shared.archive as traffic
from client.dashboard import (
    DashboardStats, RecentRequest, ScanProgress, load_dashboard, recent_requests, traffic_series,
)


class TrafficDashboard(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        self.today = datetime.now(traffic.CST).date()
        self.dates = (self.today - timedelta(days=2), self.today)

    def daily(self, day, source, host, requests, sent_bytes, cache_hits=0, errors=0, *, inbound=0, known=0):
        self.db.execute('''INSERT INTO daily (day,source,tag,profile,host,requests,sent_bytes,
            s2xx,s3xx,s4xx,s5xx,monitor,cache_hits,errors,request_bytes,total_bytes,request_bytes_known)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (day.isoformat(), source, 'feed', 'Intl', host, requests, sent_bytes,
             requests, 0, 0, 0, 0, cache_hits, errors, inbound, sent_bytes + inbound, known))

    @staticmethod
    def edge(stamp, path='/asset', **changes):
        return dict(RequestID='request-' + path, RequestTime=stamp.isoformat(),
                    RequestHost='example.net', RequestMethod='GET', RequestUrl=path,
                    RequestUA='Browser', RequestProtocol='HTTP/2.0', EdgeCacheStatus='miss',
                    ClientIP='192.0.2.1', EdgeResponseStatusCode=200,
                    EdgeResponseBytes=100) | changes

    def store_batch(self, source, tag, stored_day, raw, *, mtime_ns=1, rows=1, corrupt=False):
        digest = hashlib.sha256(raw).hexdigest()
        relative = Path('raw') / source / tag / f'{digest}.gz'
        path = self.state / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        packed = gzip.compress(raw)
        if corrupt:
            packed = packed[:-4]
        path.write_bytes(packed)
        os.utime(path, ns=(mtime_ns, mtime_ns))
        self.db.execute('INSERT INTO batch VALUES (?,?,?,?,?,?,?,?,?)',
                        (source, tag, digest, stored_day.isoformat(), relative.as_posix(),
                         hashlib.sha256(packed).hexdigest(), len(packed), rows, 0))
        return path

    def test_period_totals_cache_scope_exact_hosts_and_sparse_days(self):
        first = self.dates[0]
        self.daily(first, 'teo', 'example.com', 2, 100, 1, inbound=20, known=2)
        self.daily(first, 'nginx', 'example.com', 3, 200, 97, 1, inbound=30, known=2)
        self.daily(first + timedelta(days=1), 'qcloud', 'a.example.com', 4, 400, 3, 2)
        self.daily(self.today, 'teo', 'z.example.com', 1, 50, 0, 3, inbound=75, known=1)
        self.daily(self.today, 'qcloud', 'b.example.com', 1, 400, 0)
        self.daily(first - timedelta(days=1), 'teo', 'outside.example.com', 50, 9000, 50, 50)

        stats = load_dashboard(self.db, self.dates)

        self.assertEqual(stats, DashboardStats(
            total_bytes=1275, requests=11, cache_hits=4, cache_requests=8, errors=6,
            daily_bytes=((first, 350), (first + timedelta(days=1), 400), (self.today, 525)),
            top_hosts=(('a.example.com', 400, True), ('b.example.com', 400, True), ('example.com', 350, True),
                       ('z.example.com', 125, False)), request_bytes_known=5))
        self.assertTrue(stats.traffic_lower_bound)

    def test_legacy_daily_schema_marks_traffic_and_errors_as_lower_bounds(self):
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('''CREATE TABLE daily (day TEXT, source TEXT, tag TEXT, profile TEXT, host TEXT,
            requests INTEGER, sent_bytes INTEGER, s2xx INTEGER, s3xx INTEGER, s4xx INTEGER,
            s5xx INTEGER, monitor INTEGER, cache_hits INTEGER)''')
        db.execute('INSERT INTO daily VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                   (self.today.isoformat(), 'nginx', 'edge', 'CN', 'legacy.example',
                    1, 12, 0, 0, 2, 1, 0, 0))
        stats = load_dashboard(db, (self.today, self.today))
        self.assertEqual(stats.errors, 1)
        self.assertTrue(stats.error_lower_bound)
        self.assertEqual((stats.total_bytes, stats.request_bytes_known), (12, 0))
        self.assertTrue(stats.traffic_lower_bound)
        self.assertEqual(stats.top_hosts, (('legacy.example', 12, True),))

    def test_traffic_series_uses_contiguous_buckets_without_expanding_days(self):
        start = date(2025, 1, 1)
        self.assertEqual(traffic_series((start, start + timedelta(days=4)),
                                        ((start + timedelta(days=1), 5),
                                         (start + timedelta(days=4), 11)), 2), (5, 11))
        self.assertEqual(traffic_series((date.min, date.max),
                                        ((date.min, 3), (date.max, 4)), 4), (3, 0, 0, 4))
        self.assertEqual(traffic_series((start, start + timedelta(days=1)), (), 10), (0, 0))

    def test_recent_requests_prioritize_receipt_then_mtime_and_skip_bad_or_empty_archives(self):
        newer = self.today
        older = self.today - timedelta(days=1)
        first_stamp = datetime.combine(self.today, datetime.min.time(), traffic.CST) + timedelta(hours=10)
        second_stamp = first_stamp + timedelta(hours=1)
        later_stamp = first_stamp + timedelta(hours=12)
        rows_new_a = [self.edge(first_stamp, '/first?token=hidden', EdgeException='origin.read.timeout')]
        rows_new_b = [self.edge(second_stamp, 'http://another.example/absolute?token=hidden#fragment',
                                EdgeException='origin.timeout'),
                      self.edge(second_stamp + timedelta(days=2), '/outside-period')]
        rows_old = [self.edge(later_stamp, '/receipt-priority')]
        self.store_batch('teo', 'new-a', newer, json.dumps(rows_new_a).encode(),
                         mtime_ns=1_700_000_000_000_000_000)
        self.store_batch('teo', 'new-b', newer, json.dumps(rows_new_b).encode(),
                         mtime_ns=1_700_000_001_000_000_000)
        self.store_batch('teo', 'old', older, json.dumps(rows_old).encode(),
                         mtime_ns=1_800_000_000_000_000_000)
        self.store_batch('teo', 'broken', newer,
                         json.dumps([self.edge(later_stamp, '/corrupt')]).encode(),
                         mtime_ns=1_700_000_002_000_000_000, corrupt=True)
        self.store_batch('teo', 'empty', newer, b'[]',
                         mtime_ns=1_700_000_003_000_000_000, rows=0)
        self.store_batch('teo', 'missing', newer,
                         json.dumps([self.edge(later_stamp, '/missing')]).encode()).unlink()

        progress = ScanProgress()
        found = [item for item in recent_requests(self.db, self.state, self.dates, limit=6, progress=progress)
                 if item is not None]

        self.assertEqual([item.path for item in found], ['/absolute', '/first', '/receipt-priority'])
        self.assertEqual([item.host for item in found], ['example.net'] * 3)
        self.assertEqual([item.stamp for item in found], [second_stamp, first_stamp, later_stamp])
        self.assertEqual([item.status for item in found], [200] * 3)
        self.assertEqual([item.method for item in found], ['GET'] * 3)
        self.assertTrue(all(isinstance(item, RecentRequest) for item in found))
        self.assertEqual([item.url for item in found], [
            'https://example.net/absolute', 'https://example.net/first', 'https://example.net/receipt-priority',
        ])
        self.assertEqual([(item.source, item.source_tag, item.client_ip, item.timed_out) for item in found], [
            ('teo', 'new-b', '192.0.x.x', True),
            ('teo', 'new-a', '192.0.x.x', False),
            ('teo', 'old', '192.0.x.x', False),
        ])
        self.assertEqual(progress, ScanProgress(records_parsed=4, files=5, failures=2))

        progress = ScanProgress()
        limited = [item for item in recent_requests(self.db, self.state, self.dates, limit=1, progress=progress)
                   if item is not None]
        self.assertEqual(limited, found[:1])
        self.assertEqual(progress, ScanProgress(records_parsed=2, files=3, failures=2))

    def test_recent_requests_normalize_nginx_and_cdn_paths(self):
        stamp = datetime.combine(self.today, datetime.min.time(), traffic.CST) + timedelta(hours=12)
        nginx = (f'[{stamp:%d/%b/%Y:%H:%M:%S %z}] example.net GET /nginx?q=secret#frag HTTP/2.0 '
                 '200 22 0.070 203.0.113.1 "-" "Browser/1"\n').encode()
        cdn = (f'{stamp:%Y%m%d%H%M%S} 2001:0DB8:43::3 example.net /cdn?q=secret#frag 66 70 0 200 '
               '"-" 0 "CDN browser" - GET HTTP/1.1 hit\n').encode()
        self.store_batch('nginx', 'edge', self.today, nginx, mtime_ns=1_700_000_000_000_000_000)
        self.store_batch('qcloud', 'mainland', self.today, cdn, mtime_ns=1_700_000_001_000_000_000)

        found = [item for item in recent_requests(self.db, self.state, (self.today, self.today), limit=6)
                 if item is not None]

        self.assertEqual([(item.stamp, item.host, item.status, item.method, item.path) for item in found], [
            (stamp, 'example.net', 200, 'GET', '/cdn'),
            (stamp, 'example.net', 200, 'GET', '/nginx'),
        ])
        self.assertEqual([(item.source, item.source_tag, item.client_ip) for item in found], [
            ('qcloud', 'mainland', '2001:db8::'),
            ('nginx', 'edge', '203.0.x.x'),
        ])

    def test_recent_nginx_uses_remote_address_and_ignores_forwarded_headers(self):
        stamp = datetime.combine(self.today, datetime.min.time(), traffic.CST) + timedelta(hours=12)
        row = dict(schema='traffic-nginx-v1', time_iso8601=stamp.isoformat(), msec='', host='example.net',
                   request_method='GET', request_uri='/missing', status=200, bytes_sent=90,
                   request_time='0.100', http_user_agent='Browser/1', request_id='local-1', eo_log_uuid='',
                   forwarded_for='198.51.100.5', eo_connecting_ip='192.0.2.7')
        rows = (row, row | {'remote_addr': '2001:0DB8:0000:0000:0000:0000:0000:1234',
                            'request_uri': '/present?secret=yes'})
        raw = b''.join(json.dumps(record).encode() + b'\n' for record in rows)
        self.store_batch('nginx', 'origin', self.today, raw)

        found = [item for item in recent_requests(self.db, self.state, self.dates) if item is not None]

        self.assertEqual([(item.url, item.client_ip, item.source, item.source_tag) for item in found], [
            ('https://example.net/present', '2001:db8::', 'nginx', 'origin'),
            ('https://example.net/missing', '-', 'nginx', 'origin'),
        ])

    def test_recent_url_keeps_the_archive_host_and_encodes_path_for_display(self):
        stamp = datetime.combine(self.today, datetime.min.time(), traffic.CST) + timedelta(hours=12)
        rows = [
            self.edge(stamp, 'http://elsewhere.example/private path?key=hidden', RequestHost='[2001:db8::1]'),
            self.edge(stamp, '//elsewhere.example/safe?key=hidden'),
            self.edge(stamp, '/invalid\x1b[7m'),
        ]
        self.store_batch('teo', 'feed', self.today, json.dumps(rows).encode())

        found = [item for item in recent_requests(self.db, self.state, self.dates) if item is not None]

        self.assertEqual([item.url for item in found], [
            '-', 'https://example.net//elsewhere.example/safe', 'https://[2001:db8::1]/private%20path',
        ])

    def test_packed_edge_segment_is_read_and_integrity_checked(self):
        stamp = datetime.combine(self.today, datetime.min.time(), traffic.CST) + timedelta(hours=8)
        row = self.edge(stamp, 'https://example.net/packed?x=1')
        with redirect_stdout(StringIO()):
            traffic.ingest(self.db, self.state, 'teo', 'feed', gzip.compress(json.dumps([row]).encode()))
            traffic.archive_edgeone(self.db, self.state)
        found = [item for item in recent_requests(self.db, self.state, (self.today, self.today), limit=1)
                 if item is not None]
        self.assertEqual([(item.path, item.host, item.stamp) for item in found],
                         [('/packed', 'example.net', stamp)])


if __name__ == '__main__':
    unittest.main()
