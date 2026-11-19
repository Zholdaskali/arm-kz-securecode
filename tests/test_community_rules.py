import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))


class CommunityRulesTests(unittest.TestCase):
    def module(self):
        path = Path(__file__).resolve().parents[1] / 'scripts/community_rules.py'
        self.assertTrue(path.exists(), 'Community-only rule provider missing')
        import community_rules
        return community_rules

    def test_installed_rules_must_match_pinned_bytes_and_no_extra_configs(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / 'java/security').mkdir(parents=True)
            file = root / 'java/security/example.yaml'; file.write_text('upstream fixture')
            lock = {'files': {'java/security/example.yaml': hashlib.sha256(file.read_bytes()).hexdigest()}}
            self.assertEqual(m.verify(root, lock), lock['files'])
            file.write_text('modified rule')
            with self.assertRaises(ValueError): m.verify(root, lock)
            file.write_text('upstream fixture')
            (root / 'java/security/extra.yaml').write_text('unexpected')
            with self.assertRaises(ValueError): m.verify(root, lock)

    def test_missing_or_symlinked_rules_fail_before_scanning(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); target = root / 'real'; target.write_text('data')
            lock = {'files': {'missing.yaml': 'a'*64}}
            with self.assertRaises(ValueError): m.verify(root, lock)
            (root / 'missing.yaml').symlink_to(target)
            with self.assertRaises(ValueError): m.verify(root, lock)

    def test_guidance_uses_longest_matching_upstream_id_not_ambiguous_suffix(self):
        m = self.module()
        catalog = {'rules': {'java.security.same': {'title': 'Java'}, 'python.security.same': {'title': 'Python'}}}
        self.assertEqual(m.guidance('rules.community.java.security.same', catalog)['title'], 'Java')
        self.assertEqual(m.guidance('same', catalog), {})

    def test_profiles_use_only_community_directories(self):
        self.module()
        from language_profiles import semgrep_arguments
        args = semgrep_arguments(['java', 'python', 'javascript'])
        for part in ('java', 'python', 'javascript', 'typescript'):
            self.assertIn('/rules/community/' + part, args)
        self.assertNotIn('/rules/java-security.yaml', args)
