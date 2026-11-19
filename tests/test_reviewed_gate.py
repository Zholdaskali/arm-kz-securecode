import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from ci_gate import evaluate
import test_ci_gate
from sast_engine import descriptor
ROOT = Path(__file__).resolve().parents[1]

class ReviewedGateTests(unittest.TestCase):
    def fixture(self, p, rule, severity='ERROR'):
        test_ci_gate.CIGateTests().fixture(p, severity)
        lock = json.loads((ROOT / 'config/community-rules.lock.json').read_text())
        m = json.loads((p/'run.json').read_text())
        m.update(languages=['java'], profile='full', sast_engine=descriptor(), rule_source={'commit':lock['commit']},
                 rule_files_sha256={'community/'+k:v for k,v in lock['files'].items() if k.startswith('java/')})
        (p/'run.json').write_text(json.dumps(m))
        raw=json.loads((p/'semgrep.json').read_text());raw['results'][0]['check_id']=rule
        (p/'semgrep.json').write_text(json.dumps(raw))

    def test_unknown_error_remains_visible_but_does_not_block_reviewed_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.fixture(p,'rules.community.java.jjwt.security.jjwt-none-alg')
            original=(p/'semgrep.json').read_bytes()
            self.assertEqual(evaluate(p,'reviewed')[0],0)
            evidence=json.loads((p/'gate-findings.json').read_text())
            self.assertFalse(evidence['findings'][0]['blocking_eligible'])
            self.assertEqual((p/'semgrep.json').read_bytes(),original)

    def test_approved_warning_blocks_without_rewriting_native_severity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.fixture(p,'rules.community.java.lang.security.audit.crypto.des-is-deprecated','WARNING')
            self.assertEqual(evaluate(p,'reviewed')[0],1)
            row=json.loads((p/'gate-findings.json').read_text())['findings'][0]
            self.assertTrue(row['blocking_eligible']);self.assertEqual(row['severity'],'WARNING')
            self.assertEqual(evaluate(p,'report')[0],0)

    def test_short_id_collision_cannot_become_approved(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.fixture(p,'rules.other.des-is-deprecated')
            self.assertEqual(evaluate(p,'reviewed')[0],0)

    def test_changed_rules_or_fast_scan_cannot_pass_reviewed_gate(self):
        for change in ('digest','commit','profile'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                p=Path(d);self.fixture(p,'unreviewed')
                m=json.loads((p/'run.json').read_text())
                if change=='digest':m['rule_files_sha256']['community/java/lang/security/audit/crypto/des-is-deprecated.yaml']='0'*64
                if change=='commit':m['rule_source']['commit']='0'*40
                if change=='profile':m['profile']='fast';m['scanners']['trivy']={'status':'skipped_profile'}
                (p/'run.json').write_text(json.dumps(m))
                with self.assertRaises(ValueError):evaluate(p,'reviewed')

    def test_reviewed_exception_preserves_native_finding(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.fixture(p,'rules.community.java.lang.security.audit.crypto.des-is-deprecated','WARNING')
            m=json.loads((p/'run.json').read_text());m.update(rules_sha256='a'*64,finding_file_sha256={'App.java':'b'*64})
            (p/'run.json').write_text(json.dumps(m));original=(p/'semgrep.json').read_bytes()
            self.assertEqual(evaluate(p,'reviewed',project='org/app',branch='feature')[0],1)
            fingerprint=json.loads((p/'gate-findings.json').read_text())['findings'][0]['fingerprint']
            decision={'schema_version':1,'decisions':[{'fingerprint':fingerprint,'decision_id':'SEC-1',
                'approved_by':'lead','reason':'Reviewed compatibility exception','expires_at':'2099-01-01T00:00:00Z'}]}
            self.assertEqual(evaluate(p,'reviewed',project='org/app',branch='feature',policy=decision)[0],0)
            self.assertEqual((p/'semgrep.json').read_bytes(),original)
