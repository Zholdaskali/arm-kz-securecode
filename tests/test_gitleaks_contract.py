from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from validate_reports import validate


class GitleaksContractTests(unittest.TestCase):
    def test_redacted_substring_with_context_is_valid(self):
        data = [{'RuleID': 'generic-api-key', 'File': '/src/test.py', 'StartLine': 1,
                 'Secret': 'REDACTED', 'Match': 'api_key = "REDACTED"'}]
        self.assertEqual(validate('gitleaks', data), 1)

    def test_unredacted_secret_or_match_is_rejected(self):
        for secret, match in [('fixture', 'REDACTED'), ('REDACTED', 'api_key = fixture'),
                              ('REDACTED', None)]:
            with self.subTest(secret=secret, match=match), self.assertRaises(ValueError):
                validate('gitleaks', [{'RuleID': 'generic-api-key', 'File': '/src/test.py',
                                     'StartLine': 1, 'Secret': secret, 'Match': match}])
