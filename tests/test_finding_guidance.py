import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from finding_guidance import explain


class ExplanationTests(unittest.TestCase):
    def test_pickle_and_sql_give_different_actionable_explanations(self):
        pickle = explain('avoid-pickle', {'cwe': 'CWE-502', 'upstream_message': 'Avoid pickle'})
        sql = explain('custom-expression-as-sql', {'cwe': 'CWE-89', 'upstream_message': 'Raw SQL expression'})
        self.assertIn('pickle', pickle)
        self.assertIn('параметр', sql.lower())
        self.assertNotEqual(pickle, sql)
        self.assertIn('Исходное пояснение правила', pickle)
        self.assertIn('не подтверждает', pickle)

    def test_unknown_rule_does_not_invent_specific_vulnerability(self):
        text = explain('unknown', {})
        self.assertIn('unknown', text)
        self.assertNotIn('SQL', text)
        self.assertIn('не подтверждает', text)
