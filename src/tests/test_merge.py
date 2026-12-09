import gzip
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path

import shared.archive as traffic
from client.merge import MergedView


class MergedTraffic(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        self.stamp = datetime.now(traffic.CST).replace(hour=12, minute=0, second=0, microsecond=0)
        self.dates = (self.stamp.date(), self.stamp.date())

    def edge(self, **changes):
        row = dict(RequestID='edge-1', RequestTime=self.stamp.isoformat(),
                   EdgeEndTime=(self.stamp + timedelta(seconds=1)).isoformat(),
                   RequestHost='example.net', RequestMethod='GET', RequestUrl='/asset?q=1',
                   RequestUA='Browser/1', RequestProtocol='HTTP/2.0', EdgeCacheStatus='miss',
                   OriginIP='203.0.113.20', OriginResponseStatusCode=200,
                   EdgeResponseStatusCode=200, EdgeResponseBytes=100)
        return row | changes

    def nginx(self, stamp=None, host='example.net', uri='/asset?q=1', status=200,
              size=90, ua='Browser/1', duration='0.100'):
        stamp = stamp or self.stamp + timedelta(seconds=1)
        escaped = ''.join(f'\\x{ord(c):02X}' if c in '\\"' else c for c in ua)
        return (f'[{stamp:%d/%b/%Y:%H:%M:%S %z}] {host} GET {uri} HTTP/2.0 '
                f'{status} {size} {duration} 203.0.113.1 "-" "{escaped}"\n').encode()

    def nginx_json(self, stamp=None, **changes):
        stamp = stamp or self.stamp + timedelta(seconds=1)
        row = dict(schema='traffic-nginx-v1', time_iso8601=stamp.replace(microsecond=0).isoformat(),
                   msec=f'{int(stamp.timestamp())}.{stamp.microsecond:06d}', host='example.net',
                   request_method='GET', request_uri='/asset?q=1', status=200, bytes_sent=90,
                   request_time='0.100', http_user_agent='Browser/1', request_id='local-1',
                   eo_log_uuid='edge-1', remote_addr='203.0.113.1', peer_addr='203.0.113.2',
                   eo_connecting_ip='203.0.113.1')
        return (json.dumps(row | changes, ensure_ascii=False) + '\n').encode()

    def ingest(self, source, tag, raw):
        if source == 'teo':
            raw = json.dumps(raw).encode()
        with redirect_stdout(StringIO()):
            traffic.ingest(self.db, self.state, source, tag, gzip.compress(raw))

    def merged(self, *, host='', errors=False, dates=None, db=None):
        view = MergedView(db or self.db, self.state, dates or self.dates, host, errors)
        for _ in view.scan():
            pass
        self.assertTrue(view.done)
        return view

    def details(self, view, host='example.net', errors=False):
        return [row for row in view.details(host, errors) if row is not None]

    def archive_reference(self, source, tag, index=0):
        batch, = traffic.archive_units(self.db, self.dates, source, tag)
        return source, tag, batch[4], index

    def test_origin_copy_removed_using_origin_status_and_edge_bytes(self):
        edge = self.edge(OriginResponseStatusCode=504, EdgeCacheStatus=' MISS ', EdgeResponseTime=213,
                         RequestBytes=486)
        self.ingest('nginx', 'edge', self.nginx_json(status=504, request_length=200, eo_log_uuid=''))
        self.ingest('teo', 'eo-mainland', [edge])
        before = self.db.execute('SELECT * FROM daily').fetchall()
        with sqlite3.connect((self.state / 'traffic.sqlite3').as_uri() + '?mode=ro', uri=True) as db:
            view = self.merged(db=db)
            self.assertEqual(view.rows, [('merged', 'all', 'example.net', 1, 586, 0, 0, 1)])
            self.assertEqual(view.error_totals, {'example.net': 0})
            self.assertFalse(any(row for row in view.details('example.net', False, error_only=True)))
            self.assertEqual(view.merged, 1)
            rows = self.details(view)
            self.assertEqual([(r[1], r[2], r[4], r[5]) for r in rows], [(200, 100, '/asset', 'teo')])
            referenced, = (row for row in view.details('example.net', False, with_reference=True) if row)
            cached, = (row for row in view.details('example.net', False, with_cache=True) if row)
            both, = (row for row in view.details('example.net', False, with_cache=True, with_reference=True) if row)
            self.assertEqual(cached, (*rows[0], 'miss'))
            self.assertEqual(referenced[:-1], rows[0])
            self.assertEqual(both, (*cached, referenced[-1]))
            timed, = (row for row in view.details('example.net', False, with_duration=True) if row)
            sized, = (row for row in view.details('example.net', False, with_request_size=True) if row)
            metadata, = (row for row in view.details('example.net', False, with_cache=True, with_duration=True,
                                                     with_request_size=True, with_reference=True) if row)
            self.assertEqual(timed, (*rows[0], 213.0))
            self.assertEqual(sized, (*rows[0], 486))
            self.assertEqual(metadata, (*cached, 213.0, 486, referenced[-1]))
            edge_ref = referenced[-1]
            origin_ref = self.archive_reference('nginx', 'edge')
            self.assertEqual(view.related_references(edge_ref), [(origin_ref, 'Request correlation')])
            self.assertEqual(view.related_references(origin_ref), [(edge_ref, 'Request correlation')])
            self.assertEqual(self.merged(db=db, errors=True).rows, [])
        self.assertEqual(self.db.execute('SELECT * FROM daily').fetchall(), before)

    def test_merge_caps_each_direction_against_its_daily_bytes(self):
        self.ingest('teo', 'eo-mainland', [self.edge(RequestBytes=50)])
        self.ingest('nginx', 'edge', self.nginx_json(request_length=200) +
                    self.nginx_json(request_uri='/direct', bytes_sent=5, request_length=30))
        for sent, inbound, expected in ((40, 230, 180), (95, 10, 155)):
            with self.subTest(sent=sent, inbound=inbound):
                self.db.execute("UPDATE daily SET sent_bytes=?,request_bytes=?,total_bytes=? WHERE source='nginx'",
                                (sent, inbound, sent + inbound))
                view = self.merged()
                self.assertEqual((view.merged, view.rows[0][4]), (1, expected))

    def test_historical_origin_subtracts_only_what_the_snapshot_accounted(self):
        self.ingest('teo', 'eo-mainland', [self.edge(RequestBytes=50)])
        self.ingest('nginx', 'edge', self.nginx_json(request_length=200))
        with self.db:
            self.db.execute("DELETE FROM byte_accounted WHERE source='nginx'")
            self.db.execute("UPDATE daily SET request_bytes=0,total_bytes=sent_bytes,request_bytes_known=0 WHERE source='nginx'")
        self.ingest('nginx', 'edge', self.nginx_json(request_uri='/direct', request_length=30))
        snapshot = MergedView(self.db, self.state, self.dates, '', False)
        traffic.recount_bytes(self.db, self.state)
        for _ in snapshot.scan():
            pass
        expected = [('merged', 'all', 'example.net', 2, 270, 0, 0, 2)]
        self.assertEqual((snapshot.merged, snapshot.rows), (1, expected))
        self.assertEqual(self.merged().rows, expected)

    def test_timeout_details_include_200_and_zero_with_5xx_filter_still_distinct(self):
        self.ingest('teo', 'eo-mainland', [
            self.edge(RequestID='one', EdgeException='origin.timeout'),
            self.edge(RequestID='two', EdgeException='origin.timeout', EdgeResponseStatusCode=0),
            self.edge(RequestID='three', EdgeResponseStatusCode=504, EdgeException='origin.timeout'),
            self.edge(RequestID='four', EdgeResponseStatusCode=0),
        ])
        view = self.merged()
        self.assertEqual(view.error_totals, {'example.net': 4})
        self.assertEqual(sorted(row[1] for row in view.details('example.net', False, error_only=True) if row),
                         [0, 0, 200, 504])
        self.assertEqual([row[1] for row in self.details(view, errors=True)], [504])

    def test_hits_queries_nodes_and_unrelated_traffic_are_preserved(self):
        self.ingest('teo', 'eo-mainland', [self.edge(), self.edge(RequestID='hit', EdgeCacheStatus='hit')])
        self.ingest('nginx', 'edge', self.nginx() + self.nginx(uri='/asset?q=2'))
        self.ingest('nginx', 'origin', self.nginx())
        self.ingest('nginx', 'collector', self.nginx(host='direct.example.net', status=504))
        view = self.merged(host='EXAMPLE.NET')
        self.assertEqual(view.merged, 1)
        self.assertEqual(view.rows, [('merged', 'all', 'example.net', 4, 380, 0, 0, 0),
                                     ('merged', 'all', 'direct.example.net', 1, 90, 0, 1, 0)])
        self.assertEqual(len(self.details(view)), 4)
        self.assertEqual(self.merged(host='direct', errors=True).rows,
                         [('merged', 'all', 'direct.example.net', 1, 90, 0, 1, 0)])

    def test_ambiguous_pairs_are_kept_in_both_directions(self):
        for many_edges in (False, True):
            with self.subTest(many_edges=many_edges):
                host = 'many-edges.example.net' if many_edges else 'many-origins.example.net'
                rows = [self.edge(RequestHost=host, RequestID=host)]
                if many_edges:
                    rows.append(self.edge(RequestHost=host, RequestID=host + '-2'))
                self.ingest('teo', 'eo-mainland', rows)
                raw = self.nginx(host=host)
                self.ingest('nginx', 'edge', raw if many_edges else raw + raw)
                view = self.merged(host=host)
                self.assertEqual(view.merged, 0)
                self.assertEqual(view.rows[0][3], 3)
                self.assertEqual(len(self.details(view, host)), 3)
                for row in view.details(host, False, with_reference=True):
                    if row is not None:
                        self.assertEqual(view.related_references(row[-1]), [])

    def test_rebatched_edge_ids_and_nginx_escaping(self):
        ua = 'Browser "quoted" \\ value'
        edge = self.edge(RequestUrl='https://EXAMPLE.NET/asset', RequestUrlQueryString='q=1', RequestUA=ua)
        self.ingest('teo', 'eo-mainland', [edge])
        self.ingest('teo', 'eo-mainland', [edge, self.edge(RequestID='other', RequestUrl='/other')])
        self.ingest('nginx', 'edge', self.nginx(ua=ua))
        view = self.merged()
        self.assertEqual(view.records_parsed, 4)
        self.assertEqual((view.merged, view.rows[0][3:]), (1, (2, 200, 0, 0, 0)))
        self.assertEqual(len(self.details(view)), 2)
        self.assertEqual(view.records_parsed, 4)

    def test_mixed_nginx_formats_preserve_escaping_and_queries(self):
        ua = 'Browser "quoted" \\ value 雪'
        self.ingest('teo', 'eo-mainland', [
            self.edge(RequestID='legacy', RequestUrl='/legacy?q=1', RequestUA=ua),
            self.edge(RequestUA=ua),
        ])
        raw = self.nginx(host='Example.NET.', uri='/legacy?q=1', ua=ua)
        raw += self.nginx_json(host='EXAMPLE.Net.', http_user_agent=ua)
        raw += self.nginx_json(request_uri='/asset?q=2', http_user_agent=ua, upstream_cache_status=' Revalidated ')
        raw += self.nginx(host='unrelated.test') + self.nginx_json(host=None)
        self.ingest('nginx', 'edge', raw)
        view = self.merged(host='EXAMPLE.NET')
        self.assertEqual(view.merged, 2)
        self.assertEqual(view.rows, [('merged', 'all', 'example.net', 3, 290, 0, 0, 0)])
        rows = [row for row in view.details('example.net', False, with_cache=True) if row is not None]
        self.assertEqual(len(rows), 3)
        self.assertEqual([(r[4], r[7]) for r in rows if r[5] == 'nginx'], [('/asset', 'revalidated')])
        self.assertEqual(view.records_parsed, 5)

    def test_request_metadata_from_mixed_nginx_formats(self):
        raw = self.nginx(uri='/legacy', duration='0.125')
        raw += self.nginx_json(request_uri='/json', request_time='1.250', request_length='456')
        raw += self.nginx_json(request_uri='/invalid', request_time='-', request_length='-')
        self.ingest('nginx', 'edge', raw)
        self.ingest('teo', 'eo-mainland', [self.edge(RequestUrl='/edge')])
        view = self.merged()
        self.assertEqual(view.rows, [('merged', 'all', 'example.net', 4, 826, 0, 0, 1)])
        rows = view.details('example.net', False, with_duration=True, with_request_size=True)
        self.assertEqual({row[4]: row[7:] for row in rows if row},
                         {'/legacy': (125.0, None), '/json': (1250.0, 456),
                          '/invalid': (None, None), '/edge': (None, None)})

    def test_json_milliseconds_control_clock_slop_and_detail_time(self):
        end = self.stamp + timedelta(seconds=1, milliseconds=900)
        inside = self.stamp + timedelta(seconds=3, milliseconds=899)
        outside = self.stamp + timedelta(seconds=3, milliseconds=901)
        self.ingest('teo', 'eo-mainland', [
            self.edge(EdgeEndTime=end.isoformat()),
            self.edge(RequestID='outside', RequestUrl='/outside', EdgeEndTime=end.isoformat()),
        ])
        self.ingest('nginx', 'edge',
                    self.nginx_json(stamp=inside, request_time='2.100') +
                    self.nginx_json(stamp=outside, request_uri='/outside', request_time='2.100',
                                    eo_log_uuid='outside'))
        view = self.merged()
        self.assertEqual((view.merged, view.rows[0][3:]), (1, (3, 290, 0, 0, 0)))
        origins = [row for row in self.details(view) if row[5] == 'nginx']
        self.assertEqual(len(origins), 1)
        self.assertEqual((origins[0][0], origins[0][4]), (outside, '/outside'))

    def test_matching_incoming_uuid_preserves_ambiguous_origin_observations(self):
        self.ingest('teo', 'eo-mainland', [self.edge()])
        self.ingest('nginx', 'edge', self.nginx() + self.nginx_json())
        view = self.merged()
        self.assertEqual((view.merged, view.rows[0][3:]), (0, (3, 280, 0, 0, 0)))
        self.assertEqual(len(self.details(view)), 3)

    def test_eo_id_links_retry_attempts_and_suppressed_origin(self):
        self.ingest('teo', 'eo-mainland', [self.edge()])
        self.ingest('nginx', 'edge', self.nginx_json())
        self.ingest('nginx', 'origin',
                    self.nginx_json(host='EXAMPLE.NET.', status=503) +
                    self.nginx_json(request_uri='/asset?q=2', status=502) +
                    self.nginx_json(eo_log_uuid='', status=504) +
                    self.nginx_json(stamp=self.stamp + timedelta(minutes=5), status=500))
        view = self.merged()
        edge_ref = self.archive_reference('teo', 'eo-mainland')
        edge_node_ref = self.archive_reference('nginx', 'edge')
        origin_ref = self.archive_reference('nginx', 'origin')
        before = self.details(view)
        self.assertEqual((view.merged, view.records_parsed), (1, 6))
        self.assertEqual(view.rows, [('merged', 'all', 'example.net', 5, 460, 0, 4, 0)])
        self.assertEqual(view.error_totals, {'example.net': 4})
        self.assertEqual({(row[1], row[6]) for row in before},
                         {(200, 'eo-mainland'), (503, 'origin'), (502, 'origin'), (504, 'origin'), (500, 'origin')})
        basis = 'EO request ID'
        self.assertCountEqual(view.related_references(edge_ref), [(edge_node_ref, basis), (origin_ref, basis)])
        self.assertCountEqual(view.related_references(edge_node_ref), [(edge_ref, basis), (origin_ref, basis)])
        origin_path_ref = (*origin_ref[:2], Path(origin_ref[2]), origin_ref[3])
        self.assertCountEqual(view.related_references(origin_path_ref), [(edge_ref, basis), (edge_node_ref, basis)])
        for index in (1, 2, 3):
            self.assertEqual(view.related_references((*origin_ref[:3], index)), [])
        self.assertEqual(self.details(view), before)
        self.assertEqual((view.merged, view.records_parsed), (1, 6))
        self.assertEqual(view.rows, [('merged', 'all', 'example.net', 5, 460, 0, 4, 0)])
        self.assertEqual(view.error_totals, {'example.net': 4})

    def test_empty_ids_do_not_create_a_trace_group(self):
        self.ingest('teo', 'eo-mainland', [self.edge(RequestID='')])
        self.ingest('nginx', 'origin', self.nginx_json(eo_log_uuid='', status=503))
        view = self.merged()
        for source, tag in (('teo', 'eo-mainland'), ('nginx', 'origin')):
            self.assertEqual(view.related_references(self.archive_reference(source, tag)), [])

    def test_rebatched_eo_reference_uses_original_fields(self):
        edge = self.edge(EdgeEndTime='', LogTime=(self.stamp + timedelta(seconds=3)).isoformat())
        self.ingest('teo', 'eo-mainland', [edge])
        self.ingest('teo', 'eo-mainland', [edge, self.edge(RequestID='other')])
        self.ingest('nginx', 'origin', self.nginx_json(stamp=self.stamp + timedelta(seconds=4), status=503))
        view = self.merged()
        canonical, = (row[-1] for row in view.details('example.net', False, with_reference=True)
                      if row is not None and row[-1][0] == 'teo' and row[-1][3] == 0)
        duplicate_batch, = (batch for batch in traffic.archive_units(self.db, self.dates, 'teo')
                            if batch[4] != canonical[2])
        duplicate = ('teo', 'eo-mainland', duplicate_batch[4], 0)
        origin = self.archive_reference('nginx', 'origin')
        self.assertEqual(view.related_references(duplicate, edge), [(origin, 'EO request ID')])
        self.assertEqual(view.related_references(origin), [(canonical, 'EO request ID')])

    def test_cross_midnight_and_date_filter(self):
        start = self.stamp.replace(hour=23, minute=59, second=59) - timedelta(days=1)
        end = start + timedelta(seconds=1)
        self.ingest('teo', 'eo-mainland', [self.edge(RequestTime=start.isoformat(), EdgeEndTime=end.isoformat())])
        self.ingest('nginx', 'edge', self.nginx(stamp=end))
        view = self.merged(dates=(start.date(), end.date()))
        self.assertEqual((view.merged, view.rows[0][3]), (1, 1))
        view = self.merged(dates=(end.date(), end.date()))
        self.assertEqual((view.merged, view.rows[0][3]), (0, 1))

    def test_missing_fields_unknown_origins_and_distant_times_stay_separate(self):
        cases = [dict(OriginIP='203.0.113.99'), dict(OriginResponseStatusCode=-1),
                 dict(EdgeEndTime='-'), dict(RequestUA='-'), dict(RequestUrl='-'),
                 dict(EdgeEndTime=(self.stamp + timedelta(seconds=10)).isoformat())]
        for i, changes in enumerate(cases):
            host = f'case-{i}.net'
            self.ingest('teo', 'eo-mainland', [self.edge(RequestHost=host, RequestID=host, **changes)])
            self.ingest('nginx', 'edge', self.nginx(host=host))
            view = self.merged(host=host)
            self.assertEqual((view.merged, view.rows[0][3]), (0, 2))

    def test_snapshot_and_unread_archive_do_not_remove_unproven_copies(self):
        self.ingest('teo', 'eo-mainland', [self.edge()])
        snapshot = MergedView(self.db, self.state, self.dates, '', False)
        self.ingest('nginx', 'edge', self.nginx())
        for _ in snapshot.scan():
            pass
        self.assertEqual((snapshot.merged, snapshot.rows[0][3]), (0, 1))
        view = MergedView(self.db, self.state, self.dates, '', False)
        path = self.db.execute("SELECT path FROM batch WHERE source='nginx'").fetchone()[0]
        (self.state / path).unlink()
        for _ in view.scan():
            pass
        self.assertEqual((view.merged, view.failures, view.rows[0][3]), (0, 1, 2))


if __name__ == '__main__':
    unittest.main()
