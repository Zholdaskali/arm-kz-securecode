import json
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import java_bytecode
from ci_gate import evaluate
from render_report import render
from run_scan import publish


class BytecodeTests(unittest.TestCase):
    def test_latest_report_keeps_bytecode_evidence_needed_by_gate(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            (p / 'run').mkdir()
            (p / 'latest').mkdir()
            (p / 'run/findsecbugs.json').write_text('{"schema_version":1}')
            publish(p / 'run', p / 'latest')
            self.assertTrue((p / 'latest/findsecbugs.json').is_file())
            self.assertEqual((p / 'latest/findsecbugs.json').stat().st_mode & 0o777, 0o600)

    def xml(self, errors='0', missing='0', classes='1'):
        return f'''<BugCollection><BugInstance type="SQL_INJECTION_JDBC" priority="1">
          <LongMessage>DO_NOT_EXPORT</LongMessage>
          <Class classname="com.example.App"/><Method classname="com.example.App" name="query"/>
          <SourceLine primary="true" sourcepath="com/example/App.java" start="12"/>
        </BugInstance><Errors errors="{errors}" missingClasses="{missing}"/>
        <FindBugsSummary total_classes="{classes}"/></BugCollection>'''

    def test_xml_exports_location_and_priority_but_no_arbitrary_messages(self):
        result = java_bytecode.parse_report(self.xml().encode(), 1)
        self.assertEqual(result['findings'], [{'rule_id': 'SQL_INJECTION_JDBC',
            'priority': 1, 'class': 'com.example.App', 'method': 'query',
            'path': 'com/example/App.java', 'line': 12}])
        self.assertNotIn('DO_NOT_EXPORT', json.dumps(result))

    def test_incomplete_bytecode_report_cannot_be_clean(self):
        for raw in (self.xml(errors='1'), self.xml(missing='1'), self.xml(classes='0'),
                    self.xml().replace('<Errors errors="0" missingClasses="0"/>', ''),
                    self.xml().replace('priority="1"', 'priority="9"')):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                java_bytecode.parse_report(raw.encode(), 1)

    def artifact(self, root):
        (root / 'classes').mkdir()
        (root / 'classes/App.class').write_bytes(b'\xca\xfe\xba\xbe\x00\x00\x00\x37')
        (root / 'manifest.json').write_text(json.dumps({'source_commit': 'a' * 40,
            'class_directories': ['classes'], 'dependencies': []}))

    def test_requires_matching_commit_and_copies_only_declared_bytecode(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.artifact(p)
            (p / 'secret.txt').write_text('DO_NOT_COPY')
            info = java_bytecode.prepare_artifacts(p, p / 'copy', 'a' * 40)
            self.assertEqual(info['class_count'], 1)
            self.assertEqual(len(info['files_sha256']), 1)
            self.assertEqual((p / 'copy/classes/App.class').read_bytes(), b'\xca\xfe\xba\xbe\x00\x00\x00\x37')
            self.assertFalse((p / 'copy/secret.txt').exists())
            with self.assertRaises(ValueError):
                java_bytecode.prepare_artifacts(p, p / 'other', 'b' * 40)

    def test_empty_classes_symlinks_and_escaping_dependencies_are_rejected(self):
        for case in ('empty', 'symlink', 'escape'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                p = Path(folder)
                self.artifact(p)
                if case == 'empty':
                    (p / 'classes/App.class').unlink()
                elif case == 'symlink':
                    (p / 'classes/link.class').symlink_to(p / 'classes/App.class')
                else:
                    (p / 'manifest.json').write_text(json.dumps({'source_commit': 'a' * 40,
                        'class_directories': ['classes'], 'dependencies': ['../outside.jar']}))
                with self.assertRaises(ValueError):
                    java_bytecode.prepare_artifacts(p, p / 'copy', 'a' * 40)

    def test_bytecode_findings_reach_report_and_gate_and_failed_analysis_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            manifest = {'status': 'complete', 'profile': 'fast', 'scanners': {
                'semgrep': {'status': 'complete'}, 'gitleaks': {'status': 'complete'},
                'trivy': {'status': 'skipped_profile'}, 'findsecbugs': {
                    'status': 'complete', 'findings': 1, 'artifacts': {'class_count': 1}}}}
            (p / 'semgrep.json').write_text(json.dumps({'results': [], 'errors': [],
                'paths': {'scanned': ['/src/App.java']}}))
            (p / 'gitleaks.json').write_text('[]')
            raw = json.dumps(java_bytecode.parse_report(self.xml().encode(), 1)).encode()
            (p / 'findsecbugs.json').write_bytes(raw)
            manifest['scanners']['findsecbugs']['report_sha256'] = hashlib.sha256(raw).hexdigest()
            (p / 'run.json').write_text(json.dumps(manifest))
            self.assertEqual(evaluate(p, 'high')[0], 1)
            self.assertEqual(evaluate(p, 'report')[0], 0)
            self.assertEqual(render(p, p / 'review.md'), 0)
            text = (p / 'review.md').read_text()
            self.assertIn('SQL\\_INJECTION\\_JDBC', text)
            self.assertIn('com/example/App.java', text)
            self.assertNotIn('DO_NOT_EXPORT', text)
            manifest['scanners']['findsecbugs'] = {'status': 'technical_error'}
            (p / 'run.json').write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                evaluate(p, 'report')
            self.assertEqual(render(p, p / 'review.md'), 1)

    def test_skipped_bytecode_is_visible_and_never_counted_as_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            (p / 'run.json').write_text(json.dumps({'status': 'complete', 'profile': 'fast',
                'scanners': {'semgrep': {'status': 'complete'}, 'gitleaks': {'status': 'complete'},
                    'trivy': {'status': 'skipped_profile'},
                    'findsecbugs': {'status': 'not_configured'}}}))
            (p / 'semgrep.json').write_text(json.dumps({'results': [], 'errors': [],
                'paths': {'scanned': ['/src/App.java']}}))
            (p / 'gitleaks.json').write_text('[]')
            self.assertEqual(render(p, p / 'review.md'), 0)
            self.assertIn('| Java-байткод | Не проверено: not\\_configured | Не определено |',
                          (p / 'review.md').read_text())


if __name__ == '__main__':
    unittest.main()
