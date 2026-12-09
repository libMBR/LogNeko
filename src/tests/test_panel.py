import unittest

from client.panel import (SiteRow, cell_width, fit_text, format_requests, format_traffic,
                           root_domain, site_rows, table_header, table_layout, table_line)


class TrafficPanel(unittest.TestCase):
    def test_main_domains_follow_public_private_wildcard_and_exception_rules(self):
        cases = {
            'WWW.Example.COM.': 'example.com',
            'a.deep.example.com': 'example.com',
            'example.com.example.net': 'example.net',
            'a.example.co.uk': 'example.co.uk',
            'x.tenant.github.io': 'tenant.github.io',
            'other.github.io': 'other.github.io',
            'x.city.kawasaki.jp': 'city.kawasaki.jp',
            'a.b.kawasaki.jp': 'a.b.kawasaki.jp',
            'x.www.ck': 'www.ck',
            'a.b.ck': 'a.b.ck',
            '127.0.0.1:8443': '127.0.0.1',
            '[2001:db8::1]:443': '[2001:db8::1]',
            'localhost': 'localhost',
            'a.' + 'x' * 70 + '.com': 'x' * 70 + '.com',
        }
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(root_domain(host), expected)

    def test_scoped_hosts_retain_apex_and_subdomains_with_full_totals(self):
        rows = [
            ('merged', 'all', 'www.example.com', 1000, 10_000_000, 2, 1, 999),
            ('merged', 'all', 'example.com', 10, 1000, 0, 0, 10),
            ('merged', 'all', 'a.deep.example.com', 50, 2000, 1, 1, 50),
            ('merged', 'all', 'unrelated.example', 123, 9000, 2, 0, 123),
            ('merged', 'all', 'example.com.example.net', 500, 99_000_000, 0, 0, 500),
        ]
        errors = {('merged', 'all', 'www.example.com'): 4,
                  ('merged', 'all', 'example.com'): 1,
                  ('merged', 'all', 'a.deep.example.com'): 2}
        root = next(row for row in site_rows(rows, errors) if row.site == 'example.com')
        self.assertEqual((root.requests, root.total_bytes, root.errors, root.s5xx), (1060, 10_003_000, 7, 2))
        self.assertEqual((root.request_bytes_known, root.traffic_text), (1059, '10.0 MB'))
        scoped = site_rows(rows, errors, scope=root.site)
        self.assertEqual({row.site for row in scoped}, {'example.com', 'www.example.com', 'a.deep.example.com'})
        self.assertEqual(sum(row.requests for row in scoped), root.requests)
        self.assertEqual(sum(row.errors for row in scoped), root.errors)
        self.assertEqual({row.site: row.traffic_text for row in scoped},
                         {'www.example.com': '10.0 MB', 'example.com': '1.0 KB', 'a.deep.example.com': '2.0 KB'})
        self.assertEqual(site_rows(rows, errors, scope='unrelated.example.org'), [])
        for mode in ('err', '5xx'):
            with self.subTest(mode=mode):
                filtered = next(row for row in site_rows(rows, errors, error_mode=mode) if row.site == 'example.com')
                self.assertEqual((filtered.requests, filtered.total_bytes), (root.requests, root.total_bytes))

    def test_scoped_hit_rates_sum_hits_and_eligible_requests_before_dividing(self):
        rows = [('merged', 'all', 'www.example.net', 20, 1000, 0, 0, 20),
                ('merged', 'all', 'api.example.net', 50, 800, 0, 0, 50),
                ('merged', 'all', 'example.net', 80, 400, 0, 0, 80)]
        counts = {rows[0][:3]: (1, 2), rows[1][:3]: (8, 8)}
        root, = site_rows(rows, cache_counts=counts)
        self.assertEqual((root.requests, root.hit_rate), (150, '90.0%'))
        leaves = site_rows(rows, scope='example.net', cache_counts=counts)
        self.assertEqual({row.site: row.hit_rate for row in leaves},
                         {'www.example.net': '50.0%', 'api.example.net': '100.0%', 'example.net': '—'})

    def test_source_groups_and_leaf_archive_identity_stay_separate(self):
        rows = [
            ('nginx', 'edge', 'www.example.com', 10, 1000, 1, 0, 10),
            ('nginx', 'origin', 'www.example.com', 20, 2000, 0, 1, 20),
            ('teo', 'eo-mainland', 'www.example.com:443', 30, 3000, 0, 0, 30),
        ]
        grouped = site_rows(rows)
        self.assertEqual(len(grouped), 3)
        self.assertEqual({row.site for row in grouped}, {'example.com'})
        leaves = site_rows(rows, scope='example.com')
        self.assertEqual({row.as_raw() for row in leaves},
                         {('nginx', 'edge', 'www.example.com'), ('nginx', 'origin', 'www.example.com'),
                          ('teo', 'eo-mainland', 'www.example.com:443')})

    def test_units_promote_at_rounding_boundaries(self):
        for value, expected in [(0, '0 B'), (999, '999 B'), (1000, '1.0 KB'), (1536, '1.5 KB'),
                                (999_999, '1.0 MB'), (10**9, '1.0 GB'), (10**12, '1.0 TB'),
                                (10**15, '1.0 PB'), (10**18, '1.0 EB')]:
            with self.subTest(bytes=value):
                self.assertEqual(format_traffic(value), expected)
        for value, expected in [(0, '0'), (999, '999'), (1000, '1.0K'), (12345, '12.3K'),
                                (999_999, '1.0M'), (10**6, '1.0M'), (10**9, '1.0B')]:
            with self.subTest(requests=value):
                self.assertEqual(format_requests(value), expected)

    def test_traffic_order_is_preserved_when_filtering_errors(self):
        rows = [('merged', 'all', 'a.example.com', 3000, 1000, 0, 30, 3000),
                ('merged', 'all', 'b.example.com', 100, 9000, 0, 1, 100),
                ('merged', 'all', 'c.example.com', 500, 50000, 0, 0, 500)]
        for mode, expected in [('all', ['c.example.com', 'b.example.com', 'a.example.com']),
                               ('5xx', ['b.example.com', 'a.example.com']),
                               ('err', ['b.example.com', 'a.example.com'])]:
            self.assertEqual([row.site for row in site_rows(rows, scope='example.com', error_mode=mode)], expected)

    def test_wide_and_combining_sites_keep_numeric_column_edges_aligned(self):
        rows = [SiteRow('merged', 'all', site, 1_234_567, 999_900_000_000_000_000, 101, 1)
                for site in ('example.com', '長い名前.example', 'cafe\u0301.example', 'very-long-host.' * 8)]
        for width in (32, 50, 80, 120):
            with self.subTest(width=width):
                widths = table_layout(width, rows)
                header = table_header(widths)
                self.assertEqual(cell_width(header), width - 1)
                edges = (widths[0] + 2 + widths[1], sum(widths[:3]) + 4, sum(widths[:4]) + 6, sum(widths) + 8)
                for row in rows:
                    line = table_line(row, widths)
                    self.assertEqual(cell_width(line), width - 1)
                    for text, edge in zip((format_traffic(row.total_bytes), format_requests(row.requests),
                                           row.hit_rate, format_requests(row.errors)), edges):
                        position = line.rfind(text)
                        self.assertGreaterEqual(position, 0)
                        self.assertEqual(cell_width(line[:position]) + cell_width(text), edge)
        self.assertEqual(cell_width(fit_text('长字段 cafe\u0301', 8)), 8)
        self.assertEqual(fit_text('ab\x1bcd', 6), 'ab cd ')


if __name__ == '__main__':
    unittest.main()
