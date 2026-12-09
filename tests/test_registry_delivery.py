import tempfile
import unittest
from pathlib import Path
from securecode.delivery import release_bundle
from securecode.delivery.registry_bundle import prepare


class RegistryDeliveryTests(unittest.TestCase):
    def test_local_todo_is_not_distributed(self):
        self.assertFalse(release_bundle.allowed('docs/TODO.local.md'))

    def test_context_contains_only_delivery_archive_and_ui(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / 'repo'
            root.mkdir()
            for name in ('securecode/__init__.py', 'infra/defectdojo/ui/templates/base.html',
                         'infra/defectdojo/.state/token', 'docs/TODO.local.md',
                         'rules/community/private.yaml', 'reports/secret.json'):
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('fixture')
            out = Path(d) / 'context'
            prepare(root, out)
            names = {p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file()}
            self.assertEqual(names, {'securecode.tar.gz', 'securecode.tar.gz.sha256',
                                    'ui/templates/base.html'})
            manifest = release_bundle.verify(out / 'securecode.tar.gz')
            self.assertNotIn('docs/TODO.local.md', manifest['files'])
            self.assertNotIn('rules/community/private.yaml', manifest['files'])

    def test_existing_destination_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileExistsError):
                prepare(Path(d), Path(d))
