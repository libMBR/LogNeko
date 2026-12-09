import unittest

from deploy.deploy import _deployment_node


class DeploymentRoles(unittest.TestCase):
    def setUp(self):
        self.config = {
            'archive': {'local_node': 'central', 'edge_node': 'border'},
            'nodes': {'central': {}, 'border': {}, 'origin': {}},
            'deployment': {'roles': {
                'central': {'collector': True, 'export': False, 'receiver_user': 'localrecv'},
                'border': {'collector': False, 'export': True, 'receiver_user': 'edgerecv'},
                'origin': {'collector': False, 'export': True},
            }},
        }

    def test_generic_roles_follow_configured_nodes(self):
        self.assertEqual(_deployment_node(self.config, 'collector', None), 'central')
        self.assertEqual(_deployment_node(self.config, 'edge-receiver', None), 'border')
        self.assertEqual(_deployment_node(self.config, 'exporter', None), 'origin')

    def test_multiple_exporters_require_an_explicit_node(self):
        self.config['nodes']['origin-two'] = {}
        self.config['deployment']['roles']['origin-two'] = {'collector': False, 'export': True}
        with self.assertRaises(ValueError):
            _deployment_node(self.config, 'exporter', None)
        self.assertEqual(_deployment_node(self.config, 'exporter', 'origin-two'), 'origin-two')

    def test_explicit_selection_cannot_change_the_requested_role(self):
        for role, node in (('collector', 'origin'), ('edge-receiver', 'central'), ('exporter', 'border')):
            with self.subTest(role=role, node=node), self.assertRaises(ValueError):
                _deployment_node(self.config, role, node)

    def test_missing_node_configuration_is_rejected(self):
        del self.config['nodes']['central']
        with self.assertRaises(ValueError):
            _deployment_node(self.config, 'collector', None)
