import copy
import json
from pathlib import Path
import sys
import tempfile
import subprocess
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from metis_evidence import check_review_evidence


class MetisEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'Case.java').write_text('class Case {\n  query(input);\n}\n')
        self.report = {'version':'2.1.0','runs':[{'results':[{
            'locations':[{'physicalLocation':{'artifactLocation':{'uri':'Case.java'},
                'region':{'startLine':2,'endLine':2,'snippet':{'text':'  query(input);'}}}}],
            'properties':{'anchor':{'confidence':'exact','file_path':'Case.java','start_line':2,'end_line':2}}
        }]}]}

    def test_matching_source_is_only_evidence_checked_not_a_confirmed_vulnerability(self):
        result = check_review_evidence(self.report, self.root)
        self.assertEqual(result['status'], 'evidence_checked')
        self.assertFalse(result['security_verified'])
        self.assertEqual(result['issues'], [])

    def test_unresolved_or_fuzzy_anchor_is_not_accepted_even_with_a_plausible_region(self):
        for confidence in ('unresolved','fuzzy'):
            with self.subTest(confidence=confidence):
                self.report['runs'][0]['results'][0]['properties']['anchor']['confidence']=confidence
                result = check_review_evidence(self.report, self.root)
                self.assertEqual(result['status'], 'needs_review')
                self.assertIn('unresolved_anchor', result['issues'][0]['reasons'])

    def test_wrong_line_or_changed_source_is_not_silently_trusted(self):
        self.report['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region']['startLine']=1
        result = check_review_evidence(self.report, self.root)
        self.assertIn('snippet_mismatch', result['issues'][0]['reasons'])

    def test_percent_encoded_filename_is_resolved_as_a_filename(self):
        (self.root/'Case.java').rename(self.root/'Some Case#.java')
        finding=self.report['runs'][0]['results'][0]
        finding['properties']['anchor']['file_path']='Some Case#.java'
        finding['locations'][0]['physicalLocation']['artifactLocation']['uri']='Some%20Case%23.java'
        self.assertEqual(check_review_evidence(self.report,self.root)['status'],'evidence_checked')

    def test_encoded_traversal_and_symlink_are_rejected_without_reading_outside_snapshot(self):
        (self.root/'link.java').symlink_to(self.root/'Case.java')
        for uri in ('%2e%2e/secret.java','/tmp/secret.java','https://example.com/Case.java','link.java'):
            with self.subTest(uri=uri):
                self.report['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']=uri
                result=check_review_evidence(self.report,self.root)
                self.assertIn('unsafe_source_path', result['issues'][0]['reasons'])

    def test_missing_location_and_boolean_line_are_not_valid_evidence(self):
        finding=self.report['runs'][0]['results'][0]
        finding['locations'][0]['physicalLocation']['region']['startLine']=True
        self.assertEqual(check_review_evidence(self.report,self.root)['status'],'needs_review')
        finding['locations']=[]
        self.assertEqual(check_review_evidence(self.report,self.root)['status'],'needs_review')

    def test_cli_returns_nonzero_for_unverified_evidence_without_changing_input(self):
        self.report['runs'][0]['results'][0]['properties']['anchor']['confidence']='unresolved'
        path=self.root/'review.sarif'
        path.write_text(json.dumps(self.report))
        original=path.read_bytes()
        script=Path(__file__).resolve().parents[1]/'scripts/metis_evidence.py'
        result=subprocess.run([sys.executable,str(script),'--report',str(path),'--source',str(self.root)],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,2)
        self.assertEqual(json.loads(result.stdout)['status'],'needs_review')
        self.assertEqual(path.read_bytes(),original)

    def test_evaluation_never_mutates_original_findings(self):
        self.report['runs'][0]['results'][0]['properties']['anchor']['confidence']='unresolved'
        original=copy.deepcopy(self.report)
        check_review_evidence(self.report,self.root)
        self.assertEqual(self.report,original)

    def test_empty_report_is_not_a_security_pass_and_malformed_report_is_rejected(self):
        result=check_review_evidence({'version':'2.1.0','runs':[{'results':[]}]},self.root)
        self.assertEqual(result['status'],'no_findings_reported')
        self.assertFalse(result['security_verified'])
        for malformed in ({}, {'version':'2.1.0','runs':[]}, {'version':'2.1.0','runs':[{}]}):
            with self.subTest(report=malformed),self.assertRaises(ValueError):
                check_review_evidence(malformed,self.root)
