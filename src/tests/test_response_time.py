import unittest

from shared.archive import request_size, response_millis


class ResponseTime(unittest.TestCase):
    def test_source_units_and_zero(self):
        self.assertEqual(response_millis('teo', {'EdgeResponseTime': 23.5}), 23.5)
        self.assertEqual(response_millis('teo', {'EdgeResponseTime': '17'}), 17.0)
        self.assertEqual(response_millis('nginx', {'request_time': '1.125'}), 1125.0)
        self.assertEqual(response_millis('nginx', {'request_time': 0.25}), 250.0)
        self.assertEqual(response_millis('teo', {'EdgeResponseTime': 0}), 0.0)
        self.assertEqual(response_millis('nginx', {'request_time': '0.000'}), 0.0)

    def test_unavailable_duration(self):
        self.assertIsNone(response_millis('teo', {'request_time': 1}))
        self.assertIsNone(response_millis('nginx', {'EdgeResponseTime': 1}))
        self.assertIsNone(response_millis('qcloud', {'request_time': 1, 'EdgeResponseTime': 1}))
        self.assertIsNone(response_millis('nginx', None))

    def test_rejects_invalid_or_unrepresentable_duration(self):
        for source, field in (('teo', 'EdgeResponseTime'), ('nginx', 'request_time')):
            for value in (None, True, False, '', '-', 'abc', [], -1, '-0.01',
                          float('inf'), '-inf', 'nan', 10**500):
                with self.subTest(source=source, value=value):
                    self.assertIsNone(response_millis(source, {field: value}))
        self.assertIsNone(response_millis('nginx', {'request_time': '1e308'}))


class RequestSize(unittest.TestCase):
    def test_inbound_bytes_and_zero(self):
        self.assertEqual(request_size('teo', {'RequestBytes': 105, 'EdgeResponseBytes': 200}), 105)
        self.assertEqual(request_size('nginx', {'request_length': '256', 'bytes_sent': '512'}), 256)
        self.assertEqual(request_size('teo', {'RequestBytes': 0}), 0)
        self.assertEqual(request_size('nginx', {'request_length': '0'}), 0)

    def test_unavailable_or_invalid_bytes(self):
        self.assertIsNone(request_size('teo', {'EdgeResponseBytes': 200}))
        self.assertIsNone(request_size('nginx', {'bytes_sent': '512'}))
        self.assertIsNone(request_size('qcloud', {'RequestBytes': 1, 'request_length': '2'}))
        for value in (None, True, False, -1, '-1', 1.0, '1.0', '0.5', '-0.5', float('inf'), '-', []):
            with self.subTest(value=value):
                self.assertIsNone(request_size('nginx', {'request_length': value}))
