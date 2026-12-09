import gzip
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path

import shared.archive as traffic
from client.rankings import RankBound, RankCoverage, RankingView, load_sql_rankings


class TrafficRankings(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        self.stamp = datetime.now(traffic.CST).replace(hour=12, minute=0, second=0, microsecond=0)
        self.day = self.stamp.date()
        self.dates = (self.day, self.day)

    def edge(self, request_id, **changes):
        return dict(RequestID=request_id, RequestTime=self.stamp.isoformat(), RequestHost='example.net',
                    RequestMethod='GET', RequestProtocol='HTTP/2.0', RequestUrl='/image',
                    EdgeResponseStatusCode=200, EdgeResponseBytes=100, EdgeCacheStatus='hit',
                    ClientRegion='JP', RequestUA='Browser/1') | changes

    def nginx(self, status=200, *, host='example.net', size=100):
        return (f'[{self.stamp:%d/%b/%Y:%H:%M:%S %z}] {host} GET /image HTTP/1.1 '
                f'{status} {size} 0.020 192.0.2.1 "-" "Browser/1"\n').encode()

    def cdn(self, status=200, *, method='HEAD', protocol='HTTP/2.0', cache='hit', port=''):
        return (f'{self.stamp:%Y%m%d%H%M%S} 192.0.2.2 example.net /cdn 100 70 0 {status} '
                f'"-" 0 "Browser/1" - {method} {protocol} {cache}{port}\n').encode()

    def ingest(self, source, tag, rows):
        raw = json.dumps(rows).encode() if source == 'teo' else rows
        with redirect_stdout(StringIO()):
            traffic.ingest(self.db, self.state, source, tag, gzip.compress(raw), account_id='123456')

    def view(self):
        return RankingView(self.db, self.dates)

    def test_daily_rankings_use_exact_hosts_and_source_specific_rate_denominators(self):
        self.ingest('teo', 'overseas', [
            self.edge('ok', RequestBytes=300),
            self.edge('404', EdgeResponseStatusCode=404, EdgeCacheStatus='miss'),
            self.edge('timeout', EdgeException='origin.timeout', EdgeCacheStatus='miss'),
            self.edge('500', RequestHost='sub.example.net', EdgeResponseStatusCode=500,
                      EdgeResponseBytes=900, EdgeCacheStatus='miss'),
            self.edge('previous', RequestTime=(self.stamp - timedelta(days=1)).isoformat(),
                      EdgeResponseBytes=20000),
        ])
        self.ingest('nginx', 'origin', self.nginx(499) + self.nginx(408) + self.nginx()
                    + self.nginx(host='origin.example.net', size=700))
        self.ingest('qcloud', 'mainland', self.cdn(503))

        self.assertEqual(load_sql_rankings(self.db, self.dates), {
            'bytes': (('example.net', 1000), ('sub.example.net', 900), ('origin.example.net', 700)),
            'requests': (('example.net', 7), ('origin.example.net', 1), ('sub.example.net', 1)),
            'errors': (('example.net', 3), ('sub.example.net', 1)),
            'error_rate': (('sub.example.net', 100.0), ('example.net', 300 / 7), ('origin.example.net', 0.0)),
            'cache_hits': (('example.net', 2),),
            'hit_rate': (('example.net', 50.0), ('sub.example.net', 0.0)),
        })

    def test_raw_counts_deduplicate_per_feed_and_match_before_and_after_packing(self):
        previous = (self.stamp - timedelta(days=1)).isoformat()
        self.ingest('teo', 'overseas', [self.edge('cross-day', RequestTime=previous)])
        shared = self.edge('shared')
        missing = self.edge('missing', RequestMethod='-', RequestProtocol='-', ClientRegion='-',
                            EdgeCacheStatus='-', EdgeResponseStatusCode=503)
        self.ingest('teo', 'overseas', [shared, shared, missing,
                                          self.edge('cross-day', EdgeResponseStatusCode=429)])
        websocket = self.edge('socket', RequestProtocol='WebSocket', EdgeResponseStatusCode=101,
                              EdgeCacheStatus='miss', LogTime=self.stamp.isoformat())
        self.ingest('teo', 'overseas', [shared, websocket,
                    websocket | dict(LogTime=(self.stamp + timedelta(seconds=1)).isoformat(), EdgeResponseStatusCode=0)])
        self.ingest('teo', 'overseas', [shared | dict(ClientRegion='FR')])
        self.ingest('teo', 'mainland', [self.edge('shared', RequestMethod='POST', RequestProtocol='HTTP/3',
                                                     EdgeResponseStatusCode=201, EdgeCacheStatus='dynamic',
                                                     ClientRegion='gb')])
        modern_nginx = dict(schema='traffic-nginx-v1', time_iso8601=self.stamp.isoformat(), msec='',
                            host='example.net', request_method='HEAD', request_uri='/image', status=304,
                            bytes_sent=100, request_time='0.020', http_user_agent='Browser/1', request_id='',
                            eo_log_uuid='', server_protocol='HTTP/2', upstream_cache_status='HIT')
        self.ingest('nginx', 'origin', self.nginx() + json.dumps(modern_nginx).encode() + b'\nmalformed\n')
        self.ingest('qcloud', 'mainland', self.cdn(port=' 12345')
                    + self.cdn(404, method='PATCH', protocol='HTTP/3.0', cache='miss'))
        expected = {
            'status': (('200', 3), ('0', 1), ('101', 1), ('201', 1), ('304', 1), ('404', 1), ('503', 1)),
            'protocol': (('HTTP/2', 3), ('HTTP/3', 2), ('WebSocket', 2), ('HTTP/1.1', 1)),
            'method': (('GET', 4), ('HEAD', 2), ('PATCH', 1), ('POST', 1)),
            'cache_state': (('hit', 3), ('miss', 3), ('dynamic', 1)),
            'source': (('teo', 5), ('nginx', 2), ('qcloud', 2)),
            'country': (('JP', 3), ('GB', 1)),
        }

        for packed in (False, True):
            if packed:
                traffic.archive_edgeone(self.db, self.state)
            view = self.view()
            with self.subTest(packed=packed):
                self.assertEqual({key: view.rows(key) for key in expected}, expected)
                self.assertEqual(view.coverage('status'), RankCoverage(9, 9, 9, 0))
                self.assertEqual(view.samples('cache_state'), 7)
                self.assertEqual(view.samples('country'), 4)

    def test_indexed_results_survive_reopen_without_readable_archives(self):
        self.ingest('nginx', 'healthy', self.nginx(200))
        self.ingest('nginx', 'corrupt', self.nginx(404))
        self.ingest('nginx', 'missing', self.nginx(418))
        paths = dict(self.db.execute('SELECT tag, path FROM batch'))
        (self.state / paths['corrupt']).write_bytes(gzip.compress(self.nginx(503)))
        (self.state / paths['missing']).unlink()

        self.db.close()
        self.db = traffic.database(self.state)
        self.addCleanup(self.db.close)
        view = self.view()
        self.assertEqual(view.rows('status'), (('200', 1), ('404', 1), ('418', 1)))
        self.assertEqual(view.rows('requests'), (('example.net', 3),))
        self.assertEqual(view.coverage('status'), RankCoverage(3, 3, 3, 0))

    def test_extended_top_fields_use_recorded_values_and_canonical_addresses(self):
        first = self.edge('extended-v6', ClientISP='Example ISP', ClientASN=64500,
                          ClientIP='2001:0DB8:0:0::1', RequestSSLProtocol='TLSv1.3', RequestScheme='HTTPS',
                          RequestUrl='https://EXAMPLE.NET/a%2Fb', RequestUrlQueryString='x=1')
        second = self.edge('extended-v4', ClientASN='AS64500', ClientIP='192.0.2.1',
                           RequestSSLProtocol='TLS1.2', RequestScheme='http', RequestUrl='/a%2Fb?x=2')
        self.ingest('teo', 'overseas', [first, second])
        self.ingest('teo', 'overseas', [first | dict(ClientASN='AS99999')])
        modern = dict(schema='traffic-nginx-v1', time_iso8601=self.stamp.isoformat(), msec='',
                      host='example.net', request_method='HEAD', request_uri='/a%2Fb?x=1', status=304,
                      bytes_sent=100, request_time='0.020', http_user_agent='Agent/2', request_id='',
                      eo_log_uuid='', remote_addr='::ffff:192.0.2.1', ssl_protocol='TLSv1.3', scheme='https')
        self.ingest('nginx', 'origin', self.nginx() + json.dumps(modern).encode() + b'\n')
        self.ingest('qcloud', 'mainland', self.cdn())
        view = self.view()
        expected = {
            'isp': (('Example ISP', 1),), 'asn': (('AS64500', 2),),
            'tls': (('TLS 1.3', 2), ('TLS 1.2', 1)),
            'ip_version': (('IPv4', 4), ('IPv6', 1)),
            'ip': (('192.0.2.1', 3), ('192.0.2.2', 1), ('2001:db8::1', 1)),
            'scheme': (('HTTPS', 2), ('HTTP', 1)), 'ua': (('Browser/1', 4), ('Agent/2', 1)),
            'full_path': (('example.net/a%2Fb?x=1', 2), ('example.net/a%2Fb?x=2', 1),
                          ('example.net/cdn', 1), ('example.net/image', 1)),
        }
        for mode, expected_rows in expected.items():
            with self.subTest(mode=mode):
                self.assertEqual(view.rows(mode), expected_rows)
                self.assertEqual(view.rows(mode, limit=1), expected_rows[:1])
                self.assertEqual(view.bounds(mode, limit=1),
                                 tuple(RankBound(label, count, count) for label, count in expected_rows[:1]))
                self.assertEqual(view.samples(mode), sum(count for _, count in expected_rows))
        traffic.archive_edgeone(self.db, self.state)
        packed = self.view()
        self.assertEqual({key: packed.rows(key) for key in expected}, expected)

    def test_backfill_proves_legacy_receipts_and_rename_preserves_replay_guard(self):
        edge = gzip.compress(json.dumps([self.edge('legacy'), self.edge('legacy')]).encode())
        with redirect_stdout(StringIO()):
            traffic.ingest(self.db, self.state, 'teo', 'old', edge)
            traffic.ingest(self.db, self.state, 'nginx', 'origin', gzip.compress(self.nginx(404)))
            traffic.archive_edgeone(self.db, self.state)
        with self.db:
            for name in ('batch', 'daily', 'byte_accounted', 'rank_coverage', 'rank_counts', 'rank_samples'):
                self.db.execute(f"UPDATE {name} SET source='edgeone' WHERE source='teo'")
            self.db.execute("UPDATE rank_counts SET label='edgeone' WHERE mode='source' AND label='teo'")
        locators = self.db.execute('SELECT path FROM edge_segment').fetchall()
        traffic.rename_sources(self.db)
        traffic.rename_sources(self.db)
        self.assertEqual(locators, self.db.execute('SELECT path FROM edge_segment').fetchall())
        self.assertEqual(self.view().rows('source'), (('nginx', 1), ('teo', 1)))
        with redirect_stdout(StringIO()):
            self.assertFalse(traffic.ingest(self.db, self.state, 'teo', 'old', edge))
        with self.db:
            for name in ('rank_coverage', 'rank_counts', 'rank_samples'):
                self.db.execute(f'DELETE FROM {name}')
        self.assertEqual(traffic.backfill_rankings(self.db, self.state)['indexed'], 2)
        self.assertEqual(self.view().rows('status'), (('200', 1), ('404', 1)))
        with self.assertRaisesRegex(ValueError, 'empty ranking index'):
            traffic.backfill_rankings(self.db, self.state)
        self.assertEqual(self.view().rows('source'), (('nginx', 1), ('teo', 1)))

    def test_rebuild_preserves_saved_rankings_when_history_has_expired(self):
        self.ingest('nginx', 'origin', self.nginx())
        self.ingest('teo', 'old', [self.edge('retained')])
        self.assertEqual(traffic.backfill_rankings(self.db, self.state, rebuild=True)['indexed'], 2)
        self.assertEqual(self.view().rows('source'), (('nginx', 1), ('teo', 1)))
        with self.db:
            self.db.execute("UPDATE batch SET path=NULL WHERE source='nginx'")
        with self.assertRaisesRegex(ValueError, 'complete historical raw coverage'):
            traffic.backfill_rankings(self.db, self.state, rebuild=True)
        self.assertEqual(self.view().coverage('source'), RankCoverage(2, 2, 2, 0))
        self.assertEqual(self.view().rows('source'), (('nginx', 1), ('teo', 1)))

    def test_absent_or_invalid_metadata_is_not_imputed_from_protocol_or_country(self):
        self.ingest('teo', 'overseas', [self.edge('unknown', ClientIP='not-an-ip', ClientASN=True,
                    ClientISP='-', RequestScheme='wss', RequestSSLProtocol='unknown', RequestUA='-'),
                    self.edge('another-host', RequestHost='sub.example.net', RequestUrl='/image',
                              ClientASN='AS0', ClientIP='192.0.2.3/24', RequestUA='λ' * 1500)])
        view = self.view()
        for key in ('isp', 'asn', 'tls', 'ip_version', 'ip', 'scheme'):
            self.assertEqual(view.rows(key), ())
            self.assertEqual(view.samples(key), 0)
        self.assertEqual(view.rows('full_path'), (('example.net/image', 1), ('sub.example.net/image', 1)))
        self.assertEqual(view.rows('ua'), ())
        self.assertEqual(view.coverage('ua'), RankCoverage(0, 2, 2, 0))

    def test_replayed_batch_does_not_increase_coverage_or_counts(self):
        raw = self.nginx(404) + b'malformed\n'
        self.ingest('nginx', 'origin', raw)
        self.ingest('nginx', 'origin', raw)

        view = self.view()
        self.assertEqual(view.rows('status'), (('404', 1),))
        self.assertEqual(view.rows('ip'), (('192.0.2.1', 1),))
        self.assertEqual(view.coverage('status'), RankCoverage(1, 1, 1, 0))


if __name__ == '__main__':
    unittest.main()
