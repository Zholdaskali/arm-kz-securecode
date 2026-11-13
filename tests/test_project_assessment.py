import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/render_project_assessment.py'


class ProjectAssessmentTests(unittest.TestCase):
    def test_evidence_review_is_rendered_and_html_is_escaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'run.json').write_text(json.dumps({'status': 'complete', 'git': {'commit': 'a' * 40}}))
            review = {'source_commit': 'a' * 40, 'areas': {'access_control': 'reviewed_with_findings'},
                'method': 'static source inspection', 'findings': [{'id': 'Q-01', 'area': 'access_control',
                'severity': 'HIGH', 'status': 'static_issue', 'title': '<script>unsafe</script>',
                'evidence': 'Controller.java:10 -> Service.java:20', 'impact': 'Object access lacks identity check',
                'recommendation': 'Bind identity to principal', 'verification': 'User A cannot change user B'}]}
            (p / 'manual.json').write_text(json.dumps(review))
            command = [sys.executable, str(SCRIPT), '--reports', str(p), '--review', str(p / 'manual.json')]
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            text = (p / 'project-assessment.md').read_text()
            self.assertNotIn('<script>', text)
            self.assertIn('Controller.java:10', text)
            output = json.loads((p / 'project-assessment.json').read_text())
            self.assertEqual(output['overall'], 'readiness_not_established')
            self.assertEqual(output['areas']['operations'], 'not_checked')
            review['areas']['access_control'] = 'safe'
            (p / 'manual.json').write_text(json.dumps(review))
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)

    def test_clean_scanner_status_is_not_overall_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'run.json').write_text(json.dumps({'status': 'complete', 'git': {'commit': 'a' * 40}}))
            r = subprocess.run([sys.executable, str(SCRIPT), '--reports', str(p)], capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            report = (p / 'project-assessment.md').read_text()
            self.assertIn('not_checked', report)
            self.assertIn('Общая готовность не установлена', report)

    def test_review_from_another_commit_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'run.json').write_text(json.dumps({'git': {'commit': 'a' * 40}}))
            (p / 'manual.json').write_text(json.dumps({'source_commit': 'b' * 40, 'areas': {}, 'findings': []}))
            r = subprocess.run([sys.executable, str(SCRIPT), '--reports', str(p),
                                '--review', str(p / 'manual.json')], capture_output=True)
            self.assertEqual(r.returncode, 2)
            self.assertFalse((p / 'project-assessment.md').exists())
