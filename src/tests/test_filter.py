import signal
import time
import unittest
from copy import deepcopy
from datetime import datetime
from unittest.mock import patch

from client.filter import (SHARED_FIELDS, FilterError, Group, Rule, _HAS_REGEX_TIMER, compile_filter,
                            custom_field, describe_node, field_catalog, shared_field_display)


class RequestFilters(unittest.TestCase):
    def test_nested_source_specific_alternatives(self):
        tree = Group('AND', (
            Group('OR', (Rule('teo:EdgeResponseStatusCode', 'is', ('200', '304')),
                         Rule('nginx:status', 'is', ('201',)))),
            Group('OR', (Group('AND', (Rule('meta:Node/feed', 'contains', ('east',)),
                                      Rule('nginx:request_method', 'is', ('GET',)))),
                         Rule('teo:EdgeCacheStatus', 'is', ('hit',)))),
        ))
        compiled = compile_filter(tree)
        self.assertTrue(compiled.active)
        self.assertEqual(compiled.rule_count, 5)
        edge = {'Source': 'teo', 'Node/feed': 'edge-west',
                'Fields': {'EdgeResponseStatusCode': 304, 'EdgeCacheStatus': 'hit'}}
        origin = {'Source': 'nginx', 'Node/feed': 'origin-east',
                  'Fields': {'status': '201', 'request_method': 'GET'}}
        self.assertTrue(compiled.matches(edge))
        self.assertTrue(compiled.matches(origin))
        self.assertFalse(compiled.matches({**edge, 'Fields': {**edge['Fields'], 'EdgeCacheStatus': 'miss'}}))
        self.assertFalse(compiled.matches({**origin, 'Node/feed': 'origin-west'}))
        self.assertFalse(compiled.matches({**origin, 'Fields': {**origin['Fields'], 'status': '200'}}))

    def test_all_literal_operators_combine_selected_values(self):
        document = {'Source': 'nginx', 'Fields': {'request_uri': '/Assets/index.html'}}
        cases = (
            ('contains', ('absent', 'Assets'), True), ('contains', ('assets', 'Index'), False),
            ('not_contains', ('absent', 'Assets'), False), ('not_contains', ('assets', 'Index'), True),
            ('is', ('/Assets/index', '/Assets/index.html'), True), ('is', ('Assets', 'index'), False),
            ('is_not', ('/different', '/Assets/index.html'), False), ('is_not', ('Assets', 'index'), True),
        )
        for operator, values, result in cases:
            with self.subTest(operator=operator, values=values):
                self.assertEqual(compile_filter(Rule('nginx:request_uri', operator, values)).matches(document), result)

    def test_missing_or_unrelated_fields_fail_even_negative_rules(self):
        related = {'Source': 'teo', 'Fields': {'RequestMethod': 'POST'}}
        cases = (
            {'Source': 'teo', 'Fields': {}, 'Related logs': [related]},
            {'Source': 'teo'},
            {'Source': 'nginx', 'Fields': {'RequestMethod': 'POST'}, 'Related logs': [related]},
            {'Fields': {'RequestMethod': 'POST'}},
        )
        for operator, expected in (('regex', 'POST'), ('contains', 'POST'), ('not_contains', 'GET'),
                                   ('is', 'POST'), ('is_not', 'GET')):
            compiled = compile_filter(Rule('teo:RequestMethod', operator, (expected,)))
            for document in cases:
                with self.subTest(operator=operator, document=document):
                    self.assertFalse(compiled.matches(document))
        missing_feed = compile_filter(Rule('meta:Node/feed', 'is_not', ('origin',)))
        self.assertFalse(missing_feed.matches(related))

    def test_groups_short_circuit_before_unreachable_regex(self):
        first = Rule('meta:Source', 'is', ('nginx',))
        later = Rule('nginx:request_uri', 'regex', ('index',))
        document = {'Source': 'nginx', 'Fields': {'request_uri': '/index'}}
        with patch('client.filter._HAS_REGEX_TIMER', False):
            self.assertTrue(compile_filter(Group('OR', (first, later))).matches(document))
            self.assertFalse(compile_filter(Group('AND', (Rule('meta:Source', 'is', ('qcloud',)), later)))
                             .matches(document))
            with self.assertRaisesRegex(FilterError, 'POSIX timer'):
                compile_filter(later).matches(document)

    def test_raw_and_parsed_text_can_both_match_the_same_field(self):
        document = {'Source': 'teo', 'Archive record': 7, 'Fields': {
            'EdgeResponseStatusCode': 200,
            'RequestTime': '2025-01-01T00:00:00Z',
            'RequestSSLProtocol': 'TLS1.3',
            'SecurityMatchingRules': '[{"RuleID":"r-1","Matched":true}]',
            'extension:Details': {'Values': [False, None, 0, {}], 'Note': ' café '},
        }}
        before = deepcopy(document)
        cases = (
            ('teo:EdgeResponseStatusCode', '200', '200 OK'),
            ('teo:RequestTime', '2025-01-01T00:00:00Z', '2025-01-01 08:00:00'),
            ('teo:RequestSSLProtocol', 'TLS1.3', 'TLS 1.3'),
            ('teo:SecurityMatchingRules', '[{"RuleID":"r-1","Matched":true}]',
             '-\n  Rule ID - r-1\n  Matched - Yes'),
            ('teo:extension:Details', '{"Values":[false,null,0,{}],"Note":" café "}',
             'Values -\n  - No\n  - —\n  - 0\n  - —\nNote -  café '),
            ('meta:Archive record', '7', '7'),
        )
        for field, raw, parsed in cases:
            for text in (raw, parsed):
                with self.subTest(field=field, text=text):
                    self.assertTrue(compile_filter(Rule(field, 'is', (text,))).matches(document))
            self.assertFalse(compile_filter(Rule(field, 'is_not', ('absent', parsed))).matches(document))
        self.assertEqual(document, before)

    def test_present_scalars_are_not_missing(self):
        for value, raw, parsed in ((True, 'true', 'Yes'), (False, 'false', 'No'), (None, 'null', '—'),
                                   (0, '0', '0'), (1.25, '1.25', '1.25'), ('', '', '—')):
            with self.subTest(value=value):
                document = {'Source': 'teo', 'Fields': {'Custom': value}}
                for text in (raw, parsed):
                    rule = Rule('teo:Custom', 'is', (text,))
                    self.assertTrue(compile_filter(rule).matches(document))
                self.assertTrue(compile_filter(Rule('teo:Custom', 'not_contains', ('unrelated',)))
                                .matches(document))

    def test_presets_offer_raw_choice_values_and_custom_keys_remain_addressable(self):
        fields = {field.id: field for field in field_catalog(('east', 'west', 'east'))}
        for field, choice in (
            ('meta:Source', ('EdgeOne', 'teo')), ('meta:Node/feed', ('east', 'east')),
            ('nginx:node', ('west', 'west')), ('nginx:upstream_cache_status', ('HIT', 'HIT')),
            ('teo:RequestMethod', ('POST', 'POST')), ('teo:RequestScheme', ('https', 'https')),
            ('nginx:server_protocol', ('HTTP/2.0', 'HTTP/2.0')), ('nginx:ssl_protocol', ('TLS 1.3', 'TLSv1.3')),
            ('teo:EdgeResponseStatusCode', ('503 Service Unavailable', '503')),
            ('teo:BotClassAttacker', ('Yes', 'true')),
        ):
            with self.subTest(field=field):
                self.assertIn(choice, fields[field].choices)
        self.assertEqual(fields['meta:Node/feed'].choices, (('east', 'east'), ('west', 'west')))
        self.assertIn('qcloud:Raw record', fields)
        raw = compile_filter(Rule('qcloud:Raw record', 'contains', ('/path',)))
        self.assertTrue(raw.matches({'Source': 'qcloud', 'Fields': {'Raw record': 'GET /path 200'}}))
        self.assertFalse(raw.matches({'Source': 'nginx', 'Fields': {'Raw record': 'GET /path 200'}}))
        tls = fields['nginx:ssl_protocol']
        selected = next(value for label, value in tls.choices if label == 'TLS 1.3')
        summary = describe_node(Rule(tls.id, 'is', (selected,)))
        self.assertIn('TLS 1.3', summary)
        document = {'Source': 'nginx', 'Fields': {'ssl_protocol': 'TLSv1.3', 'futureURL': '/new'}}
        self.assertTrue(compile_filter(Rule(tls.id, 'is', (selected,))).matches(document))
        future = custom_field('nginx', 'futureURL')
        self.assertIn('Future URL', future.title)
        self.assertTrue(compile_filter(Rule(future.id, 'is', ('/new',))).matches(document))

    def test_empty_root_disables_filter_and_invalid_trees_are_rejected(self):
        for kind in ('AND', 'OR'):
            empty = compile_filter(Group(kind, ()))
            self.assertFalse(empty.active)
            self.assertTrue(empty.matches({}))
        good = Rule('meta:Source', 'is', ('teo',))
        deep = good
        for _ in range(16):
            deep = Group('AND', (deep,))
        cases = (
            (Group('AND', (good, Group('OR', ()))), 'nested group'),
            (Group('NOT', (good,)), 'AND or OR'),
            (Group('AND', (good,) * 129), '128 rules'),
            (deep, '16 levels'),
            (Rule('not-qualified', 'is', ('a',)), 'Invalid filter field'),
            (Rule('unsupported:key', 'is', ('a',)), 'Unknown filter field source'),
            (Rule('meta:Related logs', 'contains', ('a',)), 'archive field name'),
            (Rule('meta:Source', 'unsupported', ('a',)), 'Unknown filter operator'),
            (Rule('meta:Source', 'is', ()), 'text value'),
            (Rule('meta:Source', 'regex', ('a', 'b')), 'one pattern'),
            (Rule('meta:Source', 'regex', ('(',)), 'Invalid regex'),
            (Rule('meta:Source', 'regex', ('a{99999999999999999999}',)), 'Invalid regex'),
            (Rule('meta:Source', 'regex', ('a' * 513,)), '512 characters'),
        )
        for tree, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(FilterError, message):
                    compile_filter(tree)

    def test_shared_rules_match_equivalent_observations_and_use_exact_aliases(self):
        edge = {'Source': 'teo', 'Fields': dict(
            RequestHost='EXAMPLE.test.', RequestMethod='GET', RequestUrl=None,
            RequestUrlPath='https://EXAMPLE.test/a%2Fb', RequestUrlQueryString='?q=1',
            RequestUA='Browser/1', RequestReferer='https://example.test/index', RequestProtocol='HTTP/2.0',
            RequestScheme='HTTPS', ClientIP='2001:0db8::9', ClientPort=12345, RequestBytes=400,
            EdgeResponseStatusCode=200, EdgeResponseBytes=2000, EdgeResponseBodyBytes=1800,
            EdgeResponseTime='125.50', EdgeCacheStatus='hit', RequestSSLProtocol='TLS1.3', RequestID='edge-1')}
        nginx = {'Source': 'nginx', 'Fields': dict(
            http_host='example.test:443', request_method='GET', request_uri='/a%2Fb?q=1',
            http_user_agent='Browser/1', http_referer='https://example.test/index', server_protocol='HTTP/2',
            scheme='https', remote_addr='2001:db8::9', remote_port='12345', request_length='400',
            status='0200', bytes_sent='2000', body_bytes_sent='1800', request_time='0.1255',
            upstream_cache_status='HIT', ssl_protocol='TLSv1.3', eo_log_uuid='edge-1', request_id='origin-2')}
        for field, text in (
            ('host', 'example.test'), ('method', 'GET'), ('uri', '/a%2Fb?q=1'), ('user_agent', 'Browser/1'),
            ('referer', 'https://example.test/index'), ('protocol', 'HTTP/2'), ('scheme', 'https'),
            ('client_ip', '2001:db8::9'), ('client_port', '12345'), ('request_size', '400'), ('status', '200'),
            ('response_size', '2000'), ('response_body', '1800'), ('duration', '125.5'), ('cache', 'hit'),
            ('tls', 'TLSv1.3'), ('eo_id', 'edge-1'),
        ):
            with self.subTest(field=field):
                query = compile_filter(Rule(f'shared:{field}', 'is', (text,)))
                self.assertTrue(query.matches(edge))
                self.assertTrue(query.matches(nginx))
                self.assertEqual(shared_field_display(SHARED_FIELDS[field], 'teo', edge['Fields']),
                                 shared_field_display(SHARED_FIELDS[field], 'nginx', nginx['Fields']))
        for field, operator, values, expected in (
            ('cache', 'is_not', ('hit',), False), ('duration', 'is', ('0.1255',), False),
            ('duration', 'is', ('125.5 ms',), True), ('status', 'contains', ('200 OK',), True),
            ('uri', 'starts_with', ('/not', '/a%2F'), True), ('uri', 'ends_with', ('?q=1',), True),
            ('uri', 'starts_with', ('/a/b',), False), ('eo_id', 'is', ('origin-2',), False),
        ):
            with self.subTest(field=field, operator=operator, values=values):
                compiled = compile_filter(Rule(f'shared:{field}', operator, values))
                self.assertEqual(compiled.matches(nginx), expected)
        detached = {'Source': 'nginx', 'Fields': {'request_id': 'edge-1', 'peer_addr': '2001:db8::9'},
                    'Related logs': [edge]}
        self.assertFalse(compile_filter(Rule('shared:eo_id', 'is', ('edge-1',))).matches(detached))
        self.assertFalse(compile_filter(Rule('shared:client_ip', 'exists', ())).matches(detached))

    def test_existence_and_logical_not_are_distinct(self):
        cases = (('teo', {'RequestUA': ''}, True, False),
                 ('teo', {'RequestUA': '-'}, False, True),
                 ('teo', {'RequestUA': None}, False, True),
                 ('teo', {}, False, True),
                 ('nginx', {'RequestUA': '', 'http_user_agent': 'Other'}, True, False),
                 ('qcloud', {}, False, False))
        exists = compile_filter(Rule('shared:user_agent', 'exists', ()))
        missing = compile_filter(Rule('shared:user_agent', 'not_exists', ()))
        edge_missing = compile_filter(Rule('teo:RequestUA', 'not_exists', ()))
        for source, fields, has, absent in cases:
            doc = {'Source': source, 'Fields': fields}
            with self.subTest(doc=doc):
                self.assertEqual(exists.matches(doc), has)
                self.assertEqual(missing.matches(doc), absent)
                self.assertEqual(edge_missing.matches(doc), source == 'teo' and absent)
        tree = Group('AND', (
            Rule('meta:Source', 'is', ('qcloud',), negated=True),
            Group('OR', (Rule('shared:method', 'is', ('GET',), negated=True),
                         Rule('shared:status', 'gt', ('399',))), negated=True),
        ))
        predicate = compile_filter(tree)
        for method, status, expected in (('GET', '200', True), ('GET', '400', False),
                                         ('POST', '200', False), ('-', '200', False)):
            doc = {'Source': 'nginx', 'Fields': {'request_method': method, 'status': status}}
            self.assertEqual(predicate.matches(doc), expected)

    def test_numeric_rules_are_finite_strict_and_preserve_precision(self):
        gt = compile_filter(Rule('shared:duration', 'gt', ('125.5',)))
        lt = compile_filter(Rule('shared:duration', 'lt', ('125.5',)))
        for value, above, below in (('0.12550000000000000001', True, False), ('0.1255', False, False),
                                    ('0.12549', False, True), ('nan', False, False),
                                    (float('inf'), False, False), (True, False, False), ('-', False, False)):
            doc = {'Source': 'nginx', 'Fields': {'request_time': value}}
            with self.subTest(value=value):
                self.assertEqual(gt.matches(doc), above)
                self.assertEqual(lt.matches(doc), below)
        gt_bytes = compile_filter(Rule('shared:response_size', 'gt', ('9007199254740992',)))
        self.assertTrue(gt_bytes.matches({'Source': 'teo', 'Fields': {'EdgeResponseBytes': 9007199254740993}}))
        raw = compile_filter(Rule('nginx:request_time', 'lt', ('1',)))
        self.assertTrue(raw.matches({'Source': 'nginx', 'Fields': {'request_time': '0.9'}}))

    def test_date_rules_compare_log_times_in_cst_and_respect_subsecond_bounds(self):
        seconds = int(datetime.fromisoformat('2026-12-04T16:00:00+00:00').timestamp())
        edge = {'Source': 'teo', 'Fields': {'LogTime': '2026-12-04T16:00:00.250Z',
                                              'RequestTime': '2026-12-04T15:59:55Z'}}
        origin = {'Source': 'nginx', 'Fields': {'msec': f'{seconds}.250',
                                               'time_iso8601': '2026-12-05T00:00:00+08:00'}}
        for operator, operand, expected in (
            ('date_from', '2026-12-05', True), ('date_to', '2026-12-04', False),
            ('date_from', '2026-12-05 00:00:00.25', True), ('date_to', '2026-12-04T16:00:00.25Z', True),
            ('date_from', '2026-12-04T16:00:00.251Z', False), ('date_to', '2026-12-05T00:00:00.249+08:00', False),
        ):
            with self.subTest(operator=operator, operand=operand):
                compiled = compile_filter(Rule('shared:logged', operator, (operand,)))
                self.assertEqual(compiled.matches(edge), expected)
                self.assertEqual(compiled.matches(origin), expected)
        date_end = compile_filter(Rule('shared:logged', 'date_to', ('2026-12-05',)))
        self.assertTrue(date_end.matches({'Source': 'teo', 'Fields': {'LogTime': '2026-12-05 23:59:59.999999'}}))
        self.assertFalse(date_end.matches({'Source': 'teo', 'Fields': {'RequestTime': '2026-12-05 00:00:00'}}))
        self.assertTrue(date_end.matches({'Source': 'nginx', 'Fields': {'msec': '',
                                                                      'time_iso8601': '2026-12-05T23:59:59+08:00'}}))

    def test_cidr_accepts_ipv4_and_ipv6_but_not_unrelated_or_invalid_values(self):
        match = compile_filter(Rule('shared:client_ip', 'cidr', ('192.0.2.4/24', '2001:db8::1/64')))
        for source, key in (('teo', 'ClientIP'), ('nginx', 'remote_addr')):
            for value, expected in (('192.0.2.19', True), ('198.51.100.3', False), ('[2001:0db8::4]', True),
                                    ('2001:db8:1::4', False), ('2001:db8::invalid', False), ('-', False)):
                with self.subTest(source=source, value=value):
                    self.assertEqual(match.matches({'Source': source, 'Fields': {key: value}}), expected)

    def test_shared_clock_bounds_compare_local_time_across_dates_and_sources(self):
        tree = Group('AND', (Rule('shared:logged', 'date_from', ('08:30',)),
                             Rule('shared:logged', 'date_to', ('09:00:00',))))
        match = compile_filter(tree).matches
        self.assertTrue(match({'Source': 'teo', 'Fields': {'LogTime': '2026-12-05T00:30:00Z'}}))
        self.assertTrue(match({'Source': 'nginx', 'Fields': {'time_iso8601': '2026-12-06T09:00:00+08:00'}}))
        self.assertFalse(match({'Source': 'nginx', 'Fields': {'time_iso8601': '2026-12-06T09:00:01+08:00'}}))
        with self.assertRaises(FilterError):
            compile_filter(Rule('shared:logged', 'date_to', ('25:00',)))

    def test_invalid_typed_operands_and_unknown_shared_fields_fail_at_compile_time(self):
        for field, operator, values in (
            ('shared:unknown', 'exists', ()), ('shared:status', 'unknown', ('200',)),
            ('shared:status', 'gt', ('NaN',)), ('shared:status', 'lt', ('Infinity',)),
            ('shared:duration', 'lt', ('5 ms',)), ('shared:logged', 'date_from', ('2026-02-30',)),
            ('shared:logged', 'date_to', ('2026-12-04T16:00:00+99:00',)),
            ('shared:client_ip', 'cidr', ('2001:db8::/129',)), ('shared:client_ip', 'cidr', ('999.0.0.0/8',)),
            ('shared:method', 'not_exists', ('GET',)), ('shared:method', 'starts_with', ()),
        ):
            with self.subTest(field=field, operator=operator, values=values):
                with self.assertRaises(FilterError):
                    compile_filter(Rule(field, operator, values))

    def test_oversized_regex_input_fails_instead_of_matching_a_prefix(self):
        compiled = compile_filter(Rule('nginx:request_uri', 'regex', ('^/a',)))
        with patch('client.filter._MAX_REGEX_TEXT', 4):
            with self.assertRaisesRegex(FilterError, 'input exceeds'):
                compiled.matches({'Source': 'nginx', 'Fields': {'request_uri': '/abcde'}})

    @unittest.skipUnless(_HAS_REGEX_TIMER, 'requires a POSIX regex timer')
    def test_regex_matches_raw_or_parsed_text_with_explicit_case_flags(self):
        document = {'Source': 'nginx', 'Fields': {'status': '200'}}
        for pattern, result in (('^2[0-9]{2}$', True), ('(?i)^200 ok$', True), ('^200 ok$', False)):
            with self.subTest(pattern=pattern):
                compiled = compile_filter(Rule('nginx:status', 'regex', (pattern,)))
                self.assertEqual(compiled.matches(document), result)

    @unittest.skipUnless(_HAS_REGEX_TIMER, 'requires a POSIX regex timer')
    def test_regex_budget_expires_and_restores_the_existing_timer(self):
        def previous_handler(*_):
            pass

        started = time.monotonic()
        handler = signal.getsignal(signal.SIGALRM)
        delay, interval = signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            signal.signal(signal.SIGALRM, previous_handler)
            signal.setitimer(signal.ITIMER_REAL, 10, 3)
            compiled = compile_filter(Rule('nginx:request_uri', 'regex', ('^(a+)+$',)))
            # Keep the exercise finite even if regex interruption regresses.
            with patch('client.filter._REGEX_SECONDS', 1e-6):
                with self.assertRaisesRegex(FilterError, 'time limit'):
                    compiled.matches({'Source': 'nginx', 'Fields': {'request_uri': 'a' * 20 + '!'}})
            self.assertIs(signal.getsignal(signal.SIGALRM), previous_handler)
            restored_delay, restored_interval = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(restored_delay, 0)
            self.assertEqual(restored_interval, 3)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, handler)
            if delay:
                signal.setitimer(signal.ITIMER_REAL, max(1e-6, delay - (time.monotonic() - started)), interval)


if __name__ == '__main__':
    unittest.main()
