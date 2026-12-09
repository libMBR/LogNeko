import curses
import unittest
from unittest.mock import Mock

from client.filter import OPERATORS, Group, Rule, compile_filter, describe_node, field_catalog
from client.filter_ui import _edit_rule, edit_filter


class Keys:
    def __init__(self, keys):
        self.keys = iter(keys)

    def getch(self):
        return next(self.keys)


class FilterEditor(unittest.TestCase):
    def setUp(self):
        self.screens = []

    def draw(self, title, rows, pos, controls, message=''):
        self.screens.append((title, list(rows), pos, message))
        return 8

    def test_nested_rules_and_enum_multiselect_are_built_without_value_typing(self):
        down = curses.KEY_DOWN
        win = Keys([ord('a'), ord('/'), 10, 10, ord(' '), down, ord(' '), 10,
                    ord('g'), down, 10,
                    ord('a'), ord('/'), 10, 10, ord('/'), 10,
                    ord('g'), 10, ord('a'), ord('/'), 10, 10, 10, ord('s')])
        ask = Mock(side_effect=['EdgeCacheStatus', 'EdgeResponseStatusCode', '200', 'RequestMethod'])
        tree = edit_filter(win, self.draw, ask, Group('AND', ()), ('edge',))
        self.assertEqual(tree.kind, 'AND')
        self.assertEqual(tree.children[0], Rule('teo:EdgeCacheStatus', 'is', ('hit', 'miss')))
        self.assertEqual(tree.children[1].kind, 'OR')
        self.assertEqual(tree.children[1].children[1].kind, 'AND')
        self.assertTrue(all(call.args[0].startswith('Search') for call in ask.call_args_list))
        match = compile_filter(tree).matches
        doc = lambda cache, status, method: {'Source': 'teo', 'Fields': {
            'EdgeCacheStatus': cache, 'EdgeResponseStatusCode': status, 'RequestMethod': method}}
        self.assertTrue(match(doc('hit', 502, 'GET')))
        self.assertTrue(match(doc('miss', 200, 'POST')))
        self.assertFalse(match(doc('dynamic', 200, 'GET')))
        self.assertFalse(match(doc('hit', 502, 'POST')))

    def test_every_nonregex_enum_operator_selects_values_directly(self):
        for operator, accepted in (('is', True), ('is_not', False), ('contains', True), ('not_contains', False)):
            with self.subTest(operator=operator):
                ask = Mock(side_effect=AssertionError('Enum value unexpectedly requested as text'))
                previous = Rule('teo:EdgeCacheStatus', operator, ('hit',))
                result = _edit_rule(Keys([10, 10, 10]), self.draw, ask, field_catalog(), previous)
                self.assertEqual(result, previous)
                matches = compile_filter(result).matches
                self.assertEqual(matches({'Source': 'teo', 'Fields': {'EdgeCacheStatus': 'hit'}}), accepted)
                self.assertEqual(matches({'Source': 'teo', 'Fields': {'EdgeCacheStatus': 'miss'}}), not accepted)
                ask.assert_not_called()

    def test_regex_input_and_cancel_are_transactional(self):
        previous = Rule('teo:EdgeCacheStatus', 'regex', ('^h',))
        ask = Mock(return_value='^m')
        result = _edit_rule(Keys([10, 10]), self.draw, ask, field_catalog(), previous)
        self.assertEqual(result.values, ('^m',))
        ask.assert_called_once_with('Regular expression: ', 512, '^h')
        original = Group('AND', (previous,))
        self.assertIsNone(edit_filter(Keys([ord('g'), 27, ord('c'), 27]), self.draw, ask, original, ()))
        self.assertEqual(original.children, (previous,))

    def test_shared_method_is_chosen_by_field_key_and_matches_each_source(self):
        ask = Mock(return_value='shared:method')
        tree = edit_filter(Keys([ord('a'), ord('/'), 10, 10, 10, ord('s')]),
                           self.draw, ask, Group('AND', ()), ())
        self.assertEqual(tree.children, (Rule('shared:method', 'is', ('GET',)),))
        ask.assert_called_once_with('Search (blank = all): ', 100)
        predicate = compile_filter(tree).matches
        for source, key in (('teo', 'RequestMethod'), ('nginx', 'request_method')):
            with self.subTest(source=source):
                self.assertTrue(predicate({'Source': source, 'Fields': {key: 'GET'}}))
                self.assertFalse(predicate({'Source': source, 'Fields': {key: 'POST'}}))

    def test_shared_status_comparison_can_be_chosen_from_operator_menu(self):
        ask = Mock(side_effect=['shared:status', '499'])
        operators = [operator for _, operator in OPERATORS]
        steps = operators.index('gt') - operators.index('is')
        keys = [ord('a'), ord('/'), 10, *([curses.KEY_DOWN] * steps), 10, ord('s')]
        tree = edit_filter(Keys(keys), self.draw, ask, Group('AND', ()), ())
        self.assertEqual(tree.children, (Rule('shared:status', 'gt', ('499',)),))
        predicate = compile_filter(tree).matches
        self.assertTrue(predicate({'Source': 'teo', 'Fields': {'EdgeResponseStatusCode': 502}}))
        self.assertFalse(predicate({'Source': 'teo', 'Fields': {'EdgeResponseStatusCode': 200}}))
        self.assertEqual(ask.call_args.args, ('Greater than (number): ', 512, ''))

    def test_existence_operators_do_not_request_values_even_for_enum_fields(self):
        for operator in ('exists', 'not_exists'):
            with self.subTest(operator=operator):
                ask = Mock(side_effect=AssertionError('Existence unexpectedly requested a value'))
                previous = Rule('teo:EdgeCacheStatus', operator, ())
                result = _edit_rule(Keys([10, 10]), self.draw, ask, field_catalog(), previous)
                self.assertEqual(result, previous)
                ask.assert_not_called()
                predicate = compile_filter(result).matches
                self.assertEqual(predicate({'Source': 'teo', 'Fields': {'EdgeCacheStatus': 'hit'}}),
                                 operator == 'exists')
                self.assertEqual(predicate({'Source': 'teo', 'Fields': {}}),
                                 operator == 'not_exists')

    def test_switching_to_existence_discards_previous_values(self):
        operators = [operator for _, operator in OPERATORS]
        steps = operators.index('exists') - operators.index('is')
        previous = Rule('shared:method', 'is', ('GET',), negated=True)
        ask = Mock(side_effect=AssertionError('Existence unexpectedly requested a value'))
        result = _edit_rule(Keys([10, *([curses.KEY_DOWN] * steps), 10]),
                            self.draw, ask, field_catalog(), previous)
        self.assertEqual(result, Rule('shared:method', 'exists', (), negated=True))
        ask.assert_not_called()

    def test_typed_operators_have_named_prompts_and_preserve_initial_value(self):
        examples = (
            ('shared:status', 'gt', '499', 'Greater than (number): '),
            ('shared:status', 'lt', '300', 'Less than (number): '),
            ('shared:client_ip', 'cidr', '192.0.2.0/24', 'CIDR: '),
            ('shared:method', 'starts_with', 'GE', 'Starts with (text prefix): '),
            ('shared:method', 'ends_with', 'ET', 'Ends with (text suffix): '),
            ('shared:logged', 'date_from', '2026-12-05',
             'From (date/ISO/HH:MM, UTC+08): '),
            ('shared:logged', 'date_to', '2026-12-05T12:00:00Z',
             'Through (date/ISO/HH:MM, UTC+08): '),
        )
        for field, operator, value, prompt in examples:
            with self.subTest(operator=operator):
                previous = Rule(field, operator, (value,), negated=True)
                ask = Mock(return_value=value)
                result = _edit_rule(Keys([10, 10]), self.draw, ask, field_catalog(), previous)
                self.assertEqual(result, previous)
                ask.assert_called_once_with(prompt, 512, value)

    def test_new_value_prompt_cancel_preserves_original_rule(self):
        previous = Rule('shared:status', 'gt', ('499',), negated=True)
        original = Group('AND', (previous,))
        tree = edit_filter(Keys([curses.KEY_DOWN, 10, 10, 10, ord('s')]),
                           self.draw, Mock(return_value=None), original, ())
        self.assertEqual(tree, original)

    def test_negated_rule_survives_value_edit_and_group_kind_edit(self):
        previous = Rule('shared:host', 'contains', ('old.example',), negated=True)
        original = Group('AND', (previous,), negated=True)
        keys = [10, curses.KEY_DOWN, 10, 10, 10, ord('s')]
        tree = edit_filter(Keys(keys), self.draw, Mock(return_value='new.example'), original, ())
        self.assertEqual(tree, Group('OR', (
            Rule('shared:host', 'contains', ('new.example',), negated=True),), negated=True))
        self.assertEqual(original.children, (previous,))

    def test_negation_toggles_selected_rule_and_group_and_is_described(self):
        rule = Rule('teo:RequestMethod', 'is', ('GET',))
        original = Group('AND', (rule,))
        keys = [ord('n'), curses.KEY_DOWN, ord('n'), ord('s')]
        tree = edit_filter(Keys(keys), self.draw, Mock(), original, ())
        self.assertTrue(tree.negated)
        self.assertTrue(tree.children[0].negated)
        self.assertEqual(self.screens[-1][1],
                         [describe_node(tree), '  ' + describe_node(tree.children[0])])
        predicate = compile_filter(tree).matches
        self.assertTrue(predicate({'Source': 'teo', 'Fields': {'RequestMethod': 'GET'}}))
        self.assertFalse(predicate({'Source': 'teo', 'Fields': {'RequestMethod': 'POST'}}))
        restored = edit_filter(Keys([ord('n'), curses.KEY_DOWN, ord('n'), ord('s')]),
                               self.draw, Mock(), tree, ())
        self.assertEqual(restored, original)

    def test_negation_and_canceled_rule_edit_leave_original_untouched(self):
        rule = Rule('shared:host', 'contains', ('example.com',))
        original = Group('AND', (rule,))
        keys = [ord('n'), curses.KEY_DOWN, ord('n'), 10, 27, 27]
        self.assertIsNone(edit_filter(Keys(keys), self.draw, Mock(), original, ()))
        self.assertEqual(original, Group('AND', (Rule('shared:host', 'contains', ('example.com',)),)))

    def test_invalid_regex_remains_editable_and_empty_root_can_clear(self):
        tree = Group('AND', (Rule('teo:EdgeCacheStatus', 'regex', ('[',)),))
        self.assertIsNone(edit_filter(Keys([ord('s'), 27]), self.draw, Mock(), tree, ()))
        self.assertTrue(any('Invalid regex' in message for _, _, _, message in self.screens))
        cleared = edit_filter(Keys([ord('c'), ord('s')]), self.draw, Mock(), tree, ())
        self.assertFalse(compile_filter(cleared).active)


if __name__ == '__main__':
    unittest.main()
