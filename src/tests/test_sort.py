import unittest
from datetime import datetime, timezone

from client.panel import SiteRow
from client.sort import REQUEST_SORTS, SITE_SORTS, SortOrder, sort_requests, sort_sites


class SortTests(unittest.TestCase):
    def test_site_metrics_sort_traffic_by_known_bytes_and_keep_missing_hit_rate_last(self):
        a = SiteRow('teo', 'feed', 'z.example.net', 12, 1200, 1, 0, 1, 2, request_bytes_known=12)
        b = SiteRow('teo', 'feed', 'a.example.net', 100, 20, 3, 0, 9, 10, request_bytes_known=60)
        c = SiteRow('nginx', 'collector', 'n.example.net', 3, 70, 2, 0, request_bytes_known=3)
        expected = {'traffic': [b, c, a], 'requests': [c, a, b], 'site': [b, c, a],
                    'errors': [a, c, b], 'hit_rate': [a, b, c]}
        for field, _, _ in SITE_SORTS:
            with self.subTest(field=field):
                rows = [a, b, c]
                sort_sites(rows, SortOrder(field, False))
                self.assertEqual(rows, expected[field])
                sort_sites(rows, SortOrder(field, True))
                target = expected[field][::-1] if field != 'hit_rate' else [b, a, c]
                self.assertEqual(rows, target)

    def test_request_fields_and_directions_preserve_locators_and_stable_ties(self):
        stamp = datetime(2026, 12, 5, tzinfo=timezone.utc)
        a = ((stamp.replace(hour=1), 404, 'miss', 15, 0, 'POST', '/z'), 'a')
        b = ((stamp.replace(hour=2), 200, 'hit', 1200, 100, 'GET', '/a'), 'b')
        c = ((stamp.replace(hour=3), 302, '-', None, None, 'HEAD', '/m'), 'c')
        expected = {'time': [a, b, c], 'code': [b, c, a], 'cache': [b, a, c],
                    'size': [a, b, c], 'duration': [a, b, c], 'method': [b, c, a], 'path': [b, c, a]}
        for field, _, _ in REQUEST_SORTS:
            with self.subTest(field=field):
                rows = [a, b, c]
                sort_requests(rows, SortOrder(field, False))
                self.assertEqual(rows, expected[field])
                sort_requests(rows, SortOrder(field, True))
                target = [a, b, c] if field == 'cache' else [b, a, c] if field in ('size', 'duration') else expected[field][::-1]
                self.assertEqual(rows, target)
        tied = [(a[0], 'first'), (a[0], 'second')]
        sort_requests(tied, SortOrder('time', True))
        self.assertEqual([reference for _, reference in tied], ['first', 'second'])


if __name__ == '__main__':
    unittest.main()
