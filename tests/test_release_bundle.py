import importlib.util
import pathlib
import tempfile
import unittest
import tarfile

spec = importlib.util.spec_from_file_location('release_bundle', pathlib.Path(__file__).parents[1] / 'scripts/release_bundle.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def test_reproducible_and_private_files_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name in ('scripts/scan.sh', 'infra/ui/new.html', 'infra/.state/token',
                         'infra/.env', 'rules/community/rule.yaml', 'reports/raw.json',
                         'source/app.java', 'scripts/__pycache__/x.pyc'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name)
            first = release.build(root, root / 'a.tar.gz')
            release.build(root, root / 'b.tar.gz')
            self.assertEqual((root / 'a.tar.gz').read_bytes(), (root / 'b.tar.gz').read_bytes())
            self.assertEqual(set(first['files']), {'scripts/scan.sh', 'infra/ui/new.html'})
            self.assertEqual(release.verify(root / 'a.tar.gz'), first)

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'scripts').mkdir()
            (root / 'scripts/leak').symlink_to('/etc/passwd')
            with self.assertRaises(ValueError):
                release.build(root, root / 'a.tar.gz')

    def test_modified_archive_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'scripts').mkdir()
            (root / 'scripts/x').write_text('original')
            release.build(root, root / 'a.tar.gz')
            with tarfile.open(root / 'a.tar.gz') as source, tarfile.open(root / 'bad.tar', 'w') as dest:
                for item in source:
                    data = source.extractfile(item).read()
                    if item.name == 'scripts/x':
                        data = b'changed'
                    import io
                    item.size = len(data)
                    dest.addfile(item, io.BytesIO(data))
            with self.assertRaises(ValueError):
                release.verify(root / 'bad.tar')
