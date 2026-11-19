import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))


class CIPublishTests(unittest.TestCase):
    def module(self):
        self.assertTrue((Path(__file__).resolve().parents[1] / 'scripts/ci_publish.py').exists(),
                        'Missing protected CI publication adapter')
        import ci_publish
        return ci_publish

    def env(self, **changes):
        return dict(SECURECODE_DOJO_PROJECT='python-pilot', SECURECODE_DOJO_URL='http://127.0.0.1:8088',
                    SECURECODE_DOJO_TOKEN_FILE='/unused/token', CI_COMMIT_REF_PROTECTED='true',
                    CI_PIPELINE_SOURCE='push', CI_COMMIT_BRANCH='main', CI_DEFAULT_BRANCH='main',
                    CI_COMMIT_SHA='a' * 40, **changes)

    def test_mr_and_unprotected_branches_never_read_token(self):
        m = self.module()
        for changes in ({'CI_PIPELINE_SOURCE': 'merge_request_event'},
                        {'CI_COMMIT_REF_PROTECTED': 'false'}, {'CI_COMMIT_BRANCH': 'feature'}):
            env = self.env(); env.update(changes)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.publish(Path('/absent'), Path('/absent'), env), 0)

    def test_commit_mismatch_cannot_publish_stale_reports(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'run.json').write_text(json.dumps({'git': {'commit': 'b' * 40}}))
            with self.assertRaisesRegex(ValueError, 'commit'):
                m.publish(root, root / 'export', self.env())

    def test_import_failure_exports_receipt_and_returns_failure(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / 'run.json').write_text(json.dumps({'git': {'commit': 'a' * 40}}))
            token = root / 'token'; token.write_text('synthetic-token')
            env = self.env(); env['SECURECODE_DOJO_TOKEN_FILE'] = str(token)
            def failed_import(client, reports, project, branch):
                receipt = {'status': 'incomplete', 'imports': []}
                (reports / 'dojo-import.json').write_text(json.dumps(receipt))
                return receipt
            with patch.object(m, 'sync', failed_import), patch.object(m, 'project_config', return_value={}):
                self.assertEqual(m.publish(root, root / 'export', env), 2)
            self.assertEqual(json.loads((root / 'export/dojo-import.json').read_text())['status'], 'incomplete')
            self.assertFalse((root / 'export/central-report.html').exists())

    def test_success_exports_only_safe_receipt_and_central_reports(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / 'run.json').write_text(json.dumps({'git': {'commit': 'a' * 40}}))
            token = root / 'token'; token.write_text('synthetic-token')
            (root / 'semgrep.json').write_text('private raw evidence')
            env = self.env(); env['SECURECODE_DOJO_TOKEN_FILE'] = str(token)
            def imported(client, reports, project, branch):
                receipt = {'status': 'complete', 'product_id': 7}
                (reports / 'dojo-import.json').write_text(json.dumps(receipt))
                return receipt
            with patch.object(m, 'sync', imported), patch.object(m, 'project_config', return_value={}), \
                    patch.object(m, 'collect', return_value={'product_id': 7}), \
                    patch.object(m, 'html_report', return_value='<html>report</html>'):
                self.assertEqual(m.publish(root, root / 'export', env), 0)
            self.assertEqual({p.name for p in (root / 'export').iterdir()},
                             {'dojo-import.json', 'central-report.json', 'central-report.html'})
            self.assertEqual((root / 'export/dojo-import.json').stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
