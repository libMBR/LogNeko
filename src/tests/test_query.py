import gzip
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import shared.archive as traffic
from client.filter import FilterError, Group, Rule
from client.merge import MergedView
from client.query import FilteredView


class FilteredTraffic(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        self.stamp = datetime.now(traffic.CST).replace(hour=12, minute=0, second=0, microsecond=0)
        self.dates = (self.stamp.date(), self.stamp.date())
        self.host = 'example.net'

    def edge(self, **changes):
        return dict(RequestID='one', RequestTime=self.stamp.isoformat(),
                    EdgeEndTime=(self.stamp + timedelta(seconds=1)).isoformat(),
                    RequestHost=self.host, RequestMethod='GET', RequestUrl='/asset?q=1',
                    RequestUA='Browser/1', RequestProtocol='HTTP/2.0', EdgeCacheStatus='miss',
                    OriginIP='203.0.113.20', OriginResponseStatusCode=200,
                    EdgeResponseStatusCode=200, EdgeResponseBytes=100) | changes

    def nginx(self, **changes):
        stamp = self.stamp + timedelta(seconds=1)
        row = dict(schema='traffic-nginx-v1', time_iso8601=stamp.isoformat(),
                   msec=f'{int(stamp.timestamp())}.000', host=self.host, request_method='GET',
                   request_uri='/asset?q=1', status=200, bytes_sent=90, request_time='0.100',
                   http_user_agent='Browser/1', request_id='local-1', eo_log_uuid='one') | changes
        return (json.dumps(row) + '\n').encode()

    def ingest(self, source, tag, data):
        if source == 'teo':
            data = json.dumps(data).encode()
        with redirect_stdout(StringIO()):
            traffic.ingest(self.db, self.state, source, tag, gzip.compress(data), account_id='123456')

    def view(self, tree, source='all', host='', base=None, db=None):
        return FilteredView(db or self.db, self.state, self.dates, source, host, tree, base)

    def run_scan(self, view):
        for _ in view.scan():
            pass
        self.assertTrue(view.done)
        return view

    def details(self, view, source, tag, **options):
        return [row for row in view.details(self.host, source, tag, **options) if row is not None]

    def test_nested_filters_aggregate_statuses_and_errors_in_read_only_snapshot(self):
        yesterday = self.stamp - timedelta(days=1)
        self.ingest('teo', 'eo-mainland', [
            self.edge(RequestID='timeout', EdgeException='origin.timeout', RequestBytes=20),
            self.edge(RequestID='zero', EdgeException='origin.timeout', EdgeResponseStatusCode=0, RequestBytes=0),
            self.edge(RequestID='404', EdgeResponseStatusCode=404),
            self.edge(RequestID='504', EdgeResponseStatusCode=504),
            self.edge(RequestID='302', EdgeResponseStatusCode=302),
            self.edge(RequestID='head', RequestMethod='HEAD', EdgeResponseStatusCode=504),
            self.edge(RequestID='other-host', RequestHost='other.test', EdgeResponseStatusCode=504),
            self.edge(RequestID='yesterday', RequestTime=yesterday.isoformat(), EdgeResponseStatusCode=504),
        ])
        self.ingest('nginx', 'edge', self.nginx(status=504))
        tree = Group('AND', (
            Rule('teo:RequestMethod', 'is', ('GET',)),
            Group('OR', (Rule('teo:EdgeResponseStatusCode', 'is', ('404 Not Found', '504')),
                         Rule('teo:EdgeException', 'contains', ('timeout',)))),
        ))
        before = self.db.execute('SELECT * FROM daily').fetchall()
        key = ('teo', 'eo-mainland', self.host)
        with closing(sqlite3.connect((self.state / 'traffic.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
            view = self.run_scan(self.view(tree, 'teo', 'EXAMPLE.NET', db=db))
        self.assertEqual(view.rows, [(*key, 4, 420, 1, 1, 2)])
        self.assertEqual(view.error_counts, {key: 3})
        self.assertEqual(view.files, 1)
        self.assertEqual([row[1] for row in self.details(view, *key[:2])], [200, 0, 404, 504])
        self.assertEqual([row[1] for row in self.details(view, *key[:2], error_only=True)], [200, 0, 504])
        self.assertEqual([row[1] for row in self.details(view, *key[:2], errors=True)], [504])
        self.assertEqual(self.db.execute('SELECT * FROM daily').fetchall(), before)

    def test_cache_rate_uses_matched_edge_records_and_ingest_hit_definition(self):
        self.ingest('teo', 'eo-mainland', [
            self.edge(RequestID='hit', EdgeCacheStatus='hit'),
            self.edge(RequestID='upper', EdgeCacheStatus='HIT'),
            self.edge(RequestID='other', RequestMethod='POST', EdgeCacheStatus='hit'),
        ])
        self.ingest('nginx', 'edge', self.nginx(upstream_cache_status='HIT'))
        rule = Rule('meta:Source', 'is_not', ('qcloud',))
        view = self.run_scan(self.view(Group('AND', (rule,))))
        self.assertEqual(view.cache_counts[('teo', 'eo-mainland', self.host)], (2, 3))
        self.assertEqual(view.cache_counts[('nginx', 'edge', self.host)], (0, 0))

    def test_merged_suppression_precedes_filter_and_reuses_correlations(self):
        edge = self.edge(EdgeResponseTime=213, RequestBytes=486)
        self.ingest('teo', 'eo-mainland', [edge])
        self.ingest('teo', 'eo-mainland', [edge, self.edge(RequestID='other', RequestUrl='/other')])
        self.ingest('nginx', 'edge', self.nginx(custom_header='secret', request_length=25))
        origin_rule = Rule('nginx:custom_header', 'is', ('secret',))
        nonmerged = self.run_scan(self.view(Group('AND', (origin_rule,))))
        self.assertEqual(nonmerged.rows, [('nginx', 'edge', self.host, 1, 115, 0, 0, 1)])
        self.assertIsNone(nonmerged.base)
        base = self.run_scan(MergedView(self.db, self.state, self.dates, '', False))
        merged = self.run_scan(self.view(Group('AND', (origin_rule,)), 'merged', base=base))
        self.assertIs(merged.base, base)
        self.assertEqual(merged.merged, 1)
        self.assertEqual(merged.rows, [])

        edge_rule = Rule('teo:RequestID', 'is', ('one',))
        self.assertEqual(base.cache_counts, {('merged', 'all', self.host): (0, 2)})
        for source, key in (('all', ('teo', 'eo-mainland')), ('merged', ('merged', 'all'))):
            with self.subTest(source=source):
                view = self.run_scan(self.view(Group('OR', (edge_rule,)), source))
                self.assertEqual(view.rows, [(*key, self.host, 1, 586, 0, 0, 1)])
                self.assertEqual(view.cache_counts, {(*key, self.host): (0, 1)})
                row, = self.details(view, *key)
                self.assertEqual(row[:10], (self.stamp, 200, 100, 'GET', '/asset', 'teo', 'eo-mainland',
                                            'miss', 213.0, 486))
                self.assertEqual(row[-1][:2], ('teo', 'eo-mainland'))
                self.assertIsInstance(row[-1][2], str)
                self.assertIn(row[-1][2], {batch[4] for batch in traffic.archive_units(self.db, self.dates)})
                self.assertEqual(row[-1][3], 0)
                if view.base is not None:
                    related, = view.base.related_references(row[-1])
                    origin, = self.details(nonmerged, 'nginx', 'edge')
                    self.assertEqual(related[0], origin[-1])
        default_rows = [row for row in base.details(self.host, False) if row is not None]
        self.assertEqual(default_rows[0], (self.stamp, 200, 100, 'GET', '/asset', 'teo', 'eo-mainland'))

    def test_legacy_fields_raw_records_and_missing_metadata(self):
        legacy = (f'[{self.stamp:%d/%b/%Y:%H:%M:%S %z}] {self.host} GET /raw HTTP/2.0 '
                  '403 50 0.070 203.0.113.1 "-" "Browser/1"\n').encode()
        cdn = (f'{self.stamp:%Y%m%d%H%M%S} 203.0.113.1 {self.host} /cdn 66 70 0 200 '
               '"-" 0 "CDN browser" - GET HTTP/1.1 hit\n').encode()
        self.ingest('nginx', 'edge', legacy + self.nginx())
        self.ingest('qcloud', 'mainland', cdn)
        tree = Group('OR', (
            Group('AND', (Rule('nginx:request_uri', 'is', ('/raw',)),
                          Rule('nginx:Raw record', 'contains', ('203.0.113.1',)))),
            Group('AND', (Rule('qcloud:Raw record', 'contains', ('CDN browser',)),
                          Rule('meta:Archive record', 'is', ('1',)))),
            Rule('nginx:remote_addr', 'is_not', ('blocked',)),
        ))
        view = self.run_scan(self.view(tree))
        self.assertCountEqual(view.rows, [('nginx', 'edge', self.host, 1, 50, 1, 0, 0),
                                          ('qcloud', 'mainland', self.host, 1, 66, 0, 0, 0)])
        legacy_row, = self.details(view, 'nginx', 'edge')
        cdn_row, = self.details(view, 'qcloud', 'mainland')
        self.assertEqual(legacy_row[8:10], (70.0, None))
        self.assertEqual(cdn_row[8:10], (None, None))
        self.assertEqual(legacy_row[-1][-1], 0)
        self.assertEqual(cdn_row[-1][-1], 0)
        # The completed request list has no dependency on reopening the archives.
        for row in (legacy_row, cdn_row):
            (self.state / row[-1][2]).unlink()
        self.assertEqual(self.details(view, 'nginx', 'edge'), [legacy_row])
        self.assertEqual(self.details(view, 'qcloud', 'mainland'), [cdn_row])

    def test_stale_archive_and_evaluation_failure_do_not_publish(self):
        self.ingest('teo', 'eo-mainland', [self.edge()])
        self.ingest('nginx', 'edge', self.nginx())
        tree = Group('AND', (Rule('meta:Archive record', 'is', ('1',)),))
        base = self.run_scan(MergedView(self.db, self.state, self.dates, '', False))
        view = self.view(tree, 'merged', base=base)
        batch, = traffic.archive_units(self.db, self.dates, 'nginx', 'edge')
        (self.state / batch[4]).unlink()
        with self.assertRaisesRegex(FilterError, 'Cannot read nginx/edge archive'):
            list(view.scan())
        self.assertFalse(view.done)
        self.assertEqual(view.failures, 1)
        self.assertEqual(view.rows, [])
        self.assertEqual(self.details(view, 'merged', 'all'), [])

        view = self.view(tree, 'teo')
        with patch.object(type(view._predicate), 'matches', side_effect=FilterError('Regex budget exhausted')):
            with self.assertRaisesRegex(FilterError, 'Regex budget exhausted'):
                list(view.scan())
        self.assertFalse(view.done)
        self.assertEqual(view.rows, [])
        self.assertEqual(view.error_counts, {})

    def test_cancellation_leaves_snapshot_scope_and_details_unpublished(self):
        self.ingest('teo', 'eo-mainland', [self.edge()])
        tree = Group('AND', (Rule('meta:Source', 'is', ('teo',)),))
        view = self.view(tree, 'teo')
        with closing(view.scan()) as steps:
            next(steps)
            next(steps)
        self.assertFalse(view.done)
        self.assertEqual(view.rows, [])
        self.assertEqual(self.details(view, 'teo', 'eo-mainland'), [])

        self.ingest('teo', 'eo-mainland', [self.edge(RequestID='new')])
        self.run_scan(view)
        self.assertEqual(view.rows, [('teo', 'eo-mainland', self.host, 1, 100, 0, 0, 0)])
