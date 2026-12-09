"""Prepare a narrow Docker build context; never publish or copy runtime state."""
import argparse
import hashlib
from pathlib import Path
import shutil
from securecode.delivery.release_bundle import build
from securecode.shared.paths import repository_root


def prepare(root, destination):
    root, destination = Path(root).resolve(), Path(destination).resolve()
    if destination.exists():
        raise FileExistsError('Use a new, empty destination path')
    if destination == root or root in destination.parents:
        raise ValueError('Build context must be outside the source repository')
    destination.mkdir(parents=True)
    archive = destination / 'securecode.tar.gz'
    build(root, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (destination / 'securecode.tar.gz.sha256').write_text(digest + '  securecode.tar.gz\n')
    ui = root / 'infra/defectdojo/ui'
    if ui.exists():
        for path in ui.rglob('*'):
            if path.is_symlink():
                raise ValueError('UI symlinks are not permitted')
        shutil.copytree(ui, destination / 'ui', ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.state', '.env', '*.local.*'))
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(prepare(repository_root(), args.output))
