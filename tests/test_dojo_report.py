import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))


class DojoReportTests(unittest.TestCase):
    def test_report_preserves_reactivation_history_and_excludes_free_text(self):
        import dojo_report
        finding = dict(id=7, test=1, vuln_id_from_tool='rules.java-insecure-md5',
            severity='High', file_path='<script>alert(1)</script>', line=2,
            active=True, is_mitigated=False, verified=False, duplicate=False,
            description='DO_NOT_COPY', mitigation='DO_NOT_COPY', title='DO_NOT_COPY')
        history = [dict(id=3, test=1, commit_hash='c'*40, created='2026-11-13',
            import_settings={'secret': 'DO_NOT_COPY'}, test_import_finding_action_set=[dict(finding=7, action='R')])]
        data = dojo_report.summarize([finding], history)
        self.assertEqual(data['findings'][0]['state'], 'reappeared')
        self.assertIn('Проверьте назначение хеша.', data['findings'][0].get('review', ''))
        self.assertEqual(data['history'][0]['actions'], [{'finding': 7, 'action': 'reappeared'}])
        self.assertNotIn('DO_NOT_COPY', json.dumps(data))
        page = dojo_report.html_report(data)
        self.assertNotIn('<script>', page)
        self.assertIn('&lt;script&gt;', page)
        self.assertIn('<table>', page)
        self.assertIn('Повторно обнаружена', page)

    def test_status_precedence_includes_manual_risk_decisions(self):
        import dojo_report
        cases = [({'risk_accepted': True, 'active': True}, 'accepted_risk'),
            ({'false_p': True, 'active': False}, 'false_positive'),
            ({'is_mitigated': True, 'active': False}, 'fixed'),
            ({'active': False}, 'inactive'), ({'active': True}, 'open')]
        for fields, expected in cases:
            with self.subTest(expected=expected):
                row = dict(id=1, test=1, **fields)
                self.assertEqual(dojo_report.summarize([row], [])['findings'][0]['state'], expected)
