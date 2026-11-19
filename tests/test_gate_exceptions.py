import json
from pathlib import Path
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))


class GateExceptionsTests(unittest.TestCase):
    def module(self):
        path = Path(__file__).resolve().parents[1] / 'scripts/gate_exceptions.py'
        self.assertTrue(path.exists(), 'Missing finding-level nonblocking decisions')
        import gate_exceptions
        return gate_exceptions

    def test_decision_changes_only_one_finding_and_keeps_it_visible(self):
        m = self.module()
        rows = [{'fingerprint': 'a'*64, 'rule_id': 'one'}, {'fingerprint': 'b'*64, 'rule_id': 'one'}]
        policy = {'schema_version': 1, 'decisions': [{'fingerprint': 'a'*64,
            'decision_id': 'SEC-12', 'approved_by': 'team-lead', 'reason': 'Reviewed compensating control',
            'expires_at': '2027-01-01T00:00:00+00:00'}]}
        now = datetime(2026, 11, 17, tzinfo=timezone.utc)
        result = m.apply_decisions(rows, policy, now)
        self.assertEqual(len(result), 2)
        self.assertTrue(result[0]['nonblocking'])
        self.assertFalse(result[1]['nonblocking'])
        self.assertEqual(result[0]['decision']['decision_id'], 'SEC-12')
        self.assertNotIn('nonblocking', rows[0], 'Native finding must not be mutated')

    def test_expiry_and_removed_decision_restore_blocking(self):
        m = self.module()
        policy = {'schema_version': 1, 'decisions': [{'fingerprint': 'a'*64,
            'decision_id': 'SEC-12', 'approved_by': 'team-lead', 'reason': 'Reviewed control',
            'expires_at': '2026-11-17T00:00:00+00:00'}]}
        rows = [{'fingerprint': 'a'*64}]
        now = datetime(2026, 11, 17, tzinfo=timezone.utc)
        self.assertFalse(m.apply_decisions(rows, policy, now)[0]['nonblocking'])
        self.assertFalse(m.apply_decisions(rows, {'schema_version': 1, 'decisions': []}, now)[0]['nonblocking'])

    def test_missing_reason_or_duplicate_decisions_fail_closed(self):
        m = self.module()
        entry = {'fingerprint': 'a'*64, 'decision_id': 'SEC-12', 'approved_by': 'lead',
                 'reason': 'Reviewed', 'expires_at': '2027-01-01T00:00:00Z'}
        for entries in ([dict(entry, reason='')], [entry, entry], [dict(entry, expires_at='2027-01-01')]):
            with self.assertRaises(ValueError):
                m.apply_decisions([], {'schema_version': 1, 'decisions': entries})

    def test_identity_survives_other_commits_but_not_file_rules_or_scope_changes(self):
        m = self.module()
        manifest = {'git': {'commit': 'a'*40}, 'rules_sha256': 'b'*64,
                    'finding_file_sha256': {'src/App.java': 'c'*64}, 'sast_scope': {'configured': False}}
        row = {'check_id': 'rules.java-priority-sql-input', 'path': '/src/src/App.java', 'start': {'line': 10}}
        first = m.identify(row, manifest, 'company/app', 'feature')
        manifest['git']['commit'] = 'd'*40
        self.assertEqual(m.identify(row, manifest, 'company/app', 'feature')['fingerprint'], first['fingerprint'])
        for key in ('file', 'rules', 'project', 'branch', 'line', 'scope'):
            changed = json.loads(json.dumps(manifest)); item = json.loads(json.dumps(row))
            project, branch = 'company/app', 'feature'
            if key == 'file': changed['finding_file_sha256']['src/App.java'] = 'e'*64
            if key == 'rules': changed['rules_sha256'] = 'e'*64
            if key == 'project': project = 'company/other'
            if key == 'branch': branch = 'other'
            if key == 'line': item['start']['line'] = 11
            if key == 'scope': changed['sast_scope'] = {'configured': True, 'config_sha256': 'f'*64}
            self.assertNotEqual(m.identify(item, changed, project, branch)['fingerprint'], first['fingerprint'])

    def test_snapshot_hashes_are_read_from_snapshot_not_live_source(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / 'App.java').write_text('trusted snapshot')
            report = {'results': [{'path': '/src/App.java'}, {'path': '/src/../outside'}]}
            with self.assertRaises(ValueError): m.capture_file_hashes(root, report)
            report['results'].pop()
            result = m.capture_file_hashes(root, report)
            self.assertEqual(result['App.java'], '488005390aa884a3e34c894cf187ee2839e4f829f8ecad321a618c8c3455eba0')

    def test_same_suffix_in_different_community_rules_cannot_share_permission(self):
        m = self.module()
        manifest = {'rules_sha256': 'b'*64, 'finding_file_sha256': {'App.java': 'c'*64}}
        row = {'check_id': 'rules.community.java.framework_a.security.injection',
               'path': '/src/App.java', 'start': {'line': 4}}
        first = m.identify(row, manifest, 'org/app', 'main')
        row['check_id'] = 'rules.community.java.framework_b.security.injection'
        second = m.identify(row, manifest, 'org/app', 'main')
        self.assertNotEqual(first['fingerprint'], second['fingerprint'])
