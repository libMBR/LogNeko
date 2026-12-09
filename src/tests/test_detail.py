import unittest
from copy import deepcopy
from datetime import timedelta, timezone

from client.detail import request_sections


class RequestSections(unittest.TestCase):
    def test_edgeone_sections_follow_schema_order_and_keep_locator_last(self):
        document = {
            'Source': 'teo', 'Node/feed': 'collector', 'Archive': 'raw/teo/log.gz',
            'Archive record': 4,
            'Fields': {
                'EdgeServerIP': '192.0.2.1', 'LogTime': '2025-01-01T00:00:00Z',
                'SecurityAction': 'Monitor', 'ClientASN': 'AS64500', 'EdgeResponseStatusCode': 200,
                'OriginDNSResponseDuration': 0.5, 'RequestUrl': '/a%20b?x=1&y=2',
                'RequestMethod': 'GET', 'EdgeCacheStatus': 'hit', 'ClientIP': '198.51.100.1',
                'RequestID': 'abc', 'EdgeServerID': 'server', 'FutureField': 'present',
            },
        }
        self.assertEqual(request_sections(document), [
            ('General', (('Request ID', 'abc'), ('Logged', '2025-01-01 08:00:00'))),
            ('Client', (('IP', '198.51.100.1'), ('ASN', 'AS64500'))),
            ('Request', (('Method', 'GET'), ('Path', '/a%20b?x=1&y=2'))),
            ('Response', (('Cache', 'hit'), ('Status', '200 OK'))),
            ('Edge', (('Server ID', 'server'), ('IP', '192.0.2.1'))),
            ('Origin', (('DNS', '0.5 ms'),)),
            ('Security', (('Action', 'Monitor'),)),
            ('Other', (('Future Field', 'present'),)),
            ('Archive', (('Source', 'teo'), ('Node/feed', 'collector'),
                         ('Archive', 'raw/teo/log.gz'), ('Archive record', '4'))),
        ])

    def test_known_structured_value_and_native_collections_render_recursively(self):
        rules = '[{"RuleID":"rule-1","Details":{"Matched":[true,null,0],"Action":"observe"}}]'
        rendered = ('-\n  Rule ID - rule-1\n  Details -\n    Matched -\n'
                    '      - Yes\n      - —\n      - 0\n    Action - observe')
        document = {'Source': 'teo', 'Fields': {
            'SecurityMatchingRules': rules, 'RequestUrlQueryString': '{"literal":[1]}',
            'Details': {'Values': [False, None, {}, []], 'Note': 'plain text'},
            'FutureJSON': '[1]', 'RequestUA': '',
        }}
        self.assertEqual(request_sections(document), [
            ('Request', (('Query', '{"literal":[1]}'), ('User Agent', '—'))),
            ('Security', (('Matched Rules', rendered),)),
            ('Other', (('Details', 'Values -\n  - No\n  - —\n  - —\n  - —\nNote - plain text'),
                       ('Future JSON', '[1]'))),
            ('Archive', (('Source', 'teo'),)),
        ])

    def test_nginx_aliases_keep_local_id_and_proxied_fields_distinct(self):
        document = {'Source': 'nginx', 'Fields': {
            'request_id': 'local-abc', 'eo_log_uuid': 'edge-xyz',
            'host': 'example.com', 'http_host': 'example.com:443',
            'remote_addr': '192.0.2.1', 'peer_addr': '192.0.2.2',
            'ssl_protocol': 'TLSv1.3', 'request_completion': 'OK',
            'status': '404', 'request_time': '0.0025',
            'upstream_connect_time': '0.001, - : 0.011',
            'upstream_status': '502, - : 200', 'upstream_bytes_received': '1200, 42',
            'Raw record': 'original',
        }}
        sections = dict(request_sections(document))
        self.assertEqual(dict(sections['General']), {'Request ID': 'local-abc', 'EO ID': 'edge-xyz'})
        self.assertEqual(dict(sections['Client']), {'Client IP': '192.0.2.1', 'Peer IP': '192.0.2.2'})
        self.assertEqual(dict(sections['Request']), {
            'Host': 'example.com', 'Host Header': 'example.com:443', 'SSL/TLS': 'TLS 1.3', 'State': 'OK',
        })
        self.assertEqual(dict(sections['Response']), {'Status': '404 Not Found', 'Duration': '2.5 ms'})
        self.assertEqual(dict(sections['Origin']), {
            'TCP Connect': '1 ms, — : 11 ms', 'Upstream Status': '502 Bad Gateway, — : 200 OK',
            'Upstream Size': '1.2 KB (1,200 B), 42 B',
        })
        self.assertEqual(sections['Other'], (('Raw Record', 'original'),))

    def test_unparseable_structured_value_is_preserved(self):
        for value in ('[bad JSON]', 'null'):
            with self.subTest(value=value):
                self.assertEqual(request_sections({'Source': 'teo', 'Fields': {
                    'SecurityMatchingRules': value,
                }}), [
                    ('Security', (('Matched Rules', value),)),
                    ('Archive', (('Source', 'teo'),)),
                ])

    def test_local_times_and_sizes(self):
        local = timezone(timedelta(hours=-3, minutes=-30))
        self.assertEqual(request_sections({'Fields': {
            'RequestBytes': 2000, 'RequestTime': '2026-12-02T20:10:00+02:00',
            'RequestSSLProtocol': 'TLS1.3', 'ClientAttestation': '[]',
            'ClientAttestationResultDetails': '{"verdict":"pass"}',
        }}, local), [
            ('Request', (('Started', '2026-12-02 14:40:00'), ('Size', '2.0 KB (2,000 B)'),
                         ('SSL/TLS', 'TLS 1.3'))),
            ('Security', (('Attestation Result', 'Verdict - pass'), ('Attestation', '—'))),
        ])
        self.assertEqual(dict(request_sections({'Source': 'nginx', 'Fields': {
            'time_iso8601': '1970-01-01T04:30:00+04:30', 'msec': '0.125',
        }}, local))['General'], (
            ('Logged', '1969-12-31 20:30:00'), ('Logged (Precise)', '1969-12-31 20:30:00.125000'),
        ))

    def test_every_original_field_has_a_distinct_category_and_label(self):
        inputs = {
            'teo': '''RequestID LogTime EdgeEndTime ParentRequestID EdgeFunctionSubrequest ContentID
                ClientIP ClientRegion ClientState ClientISP ClientDeviceType ClientPort ClientConnectionID
                ClientASN ClientASNDescription ClientCity RequestTime RequestHost RequestBytes RequestMethod
                RequestUrl RequestUrlQueryString RequestUA RequestRange RequestReferer RequestProtocol
                RemotePort RequestSSLProtocol RequestBodyBytes RequestStatus RequestScheme EdgeCacheStatus
                EdgeResponseStatusCode EdgeResponseBytes EdgeResponseTime EdgeInternalTime EdgeResponseBodyBytes
                EdgeServerID EdgeServerIP EdgeSeverRegion EdgeServerRegionTopDivision EdgeException
                OriginDNSResponseDuration OriginIP OriginRequestHeaderSendDuration OriginSSLProtocol
                OriginTCPHandshakeDuration OriginTLSHandshakeDuration OriginResponseHeaderDuration
                OriginResponseStatusCode OriginDomain BotClassAttacker BotClassProxy BotClassScanner
                BotClassAccountTakeOver BotClassMaliciousBot SecurityModule SecurityRuleID SecurityAction BotTag
                BotCharacteristic JA3Hash ChallengeState ClientAttestationResultDetails SecurityMatchingRules
                JA4Fingerprint SecurityRuleDescription ClientAttestation ClientAttestationClientRisk
                ClientAttestationUserRisk''',
            'nginx': '''schema time_iso8601 msec node request_id eo_log_uuid host http_host server_name
                request_method request_uri scheme server_protocol status bytes_sent body_bytes_sent request_length
                request_time remote_addr peer_addr remote_port peer_port server_addr server_port eo_connecting_ip
                forwarded_for http_referer http_user_agent cf_ray cf_connecting_ip upstream_addr upstream_status
                upstream_connect_time upstream_header_time upstream_response_time upstream_bytes_received
                upstream_cache_status ssl_server_name ssl_protocol connection connection_requests request_completion''',
        }
        for source, keys in inputs.items():
            with self.subTest(source=source):
                fields = {key: key for key in keys.split()}
                sections = dict(request_sections({'Source': source, 'Fields': fields}))
                rows = {(category, label): value for category, pairs in sections.items()
                        if category != 'Archive' for label, value in pairs}
                self.assertNotIn('Other', sections)
                self.assertCountEqual(rows.values(), fields.values())

    def test_unknown_camel_and_snake_case_keys_with_the_same_words_are_retained(self):
        self.assertEqual(request_sections({'Fields': {'FutureIP': 'a', 'future_ip': 'b'}}), [
            ('Other', (('Future IP', 'a'), ('Future IP (2)', 'b'))),
        ])

    def test_related_logs_show_each_original_and_association_without_mutating_raw(self):
        document = {
            'Source': 'teo', 'Node/feed': 'feed', 'Archive record': 12,
            'Fields': {'RequestID': 'edge-xyz', 'SecurityMatchingRules': '[{"RuleID":"r1"}]'},
            'Related logs': [{
                'Source': 'nginx', 'Node/feed': 'node', 'Archive record': 5, 'Association': 'EO ID',
                'Fields': {'request_id': 'local-abc', 'eo_log_uuid': 'edge-xyz',
                           'new_field': {'list': [False, None]}},
            }],
        }
        original = deepcopy(document)
        sections = dict(request_sections(document))
        self.assertEqual(sections['teo/feed · General'], (('Request ID', 'edge-xyz'),))
        self.assertEqual(sections['nginx/node · General'], (('Request ID', 'local-abc'), ('EO ID', 'edge-xyz')))
        self.assertEqual(sections['nginx/node · Other'], (('New Field', 'List -\n  - No\n  - —'),))
        self.assertEqual(dict(sections['nginx/node · Archive'])['Association'], 'EO ID')
        self.assertNotIn('Related logs', dict(sections['teo/feed · Archive']))
        self.assertEqual(document, original)

    def test_equivalent_related_fields_can_merge_without_losing_differences_or_provenance(self):
        document = {'Source': 'teo', 'Node/feed': 'eo', 'Fields': {
            'RequestHost': 'WWW.EXAMPLE.NET', 'RequestMethod': 'GET', 'EdgeResponseTime': 200,
            'EdgeResponseStatusCode': 200, 'EdgeException': 'origin.timeout',
        }, 'Related logs': [{'Source': 'nginx', 'Node/feed': 'collector', 'Fields': {
            'host': 'www.example.net', 'http_host': 'www.example.net:443', 'request_method': 'GET',
            'request_time': '0.200', 'status': '504', 'request_id': 'local',
        }}]}
        before = deepcopy(document)
        sections = dict(request_sections(document, merged=True, with_timeout=True))
        self.assertEqual(sections['Shared · Request'], (('Host', 'www.example.net', True), ('Method', 'GET', True)))
        self.assertEqual(sections['Shared · Response'], (
            ('Status (teo/eo)', '200 OK', True), ('Status (nginx/collector)', '504 Gateway Timeout', False),
            ('Duration (ms)', '200 ms', True)))
        self.assertEqual(sections['nginx/collector · General'], (('Request ID', 'local', False),))
        self.assertEqual(document, before)


if __name__ == '__main__':
    unittest.main()
