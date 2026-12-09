"""Reproducible source bundle of the current workspace; never packages runtime state."""
from securecode.shared.paths import repository_root
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile

DIRECTORIES = {'securecode', 'scripts', 'tests', 'config', 'controls', 'analyzers', 'docker',
               'ci', 'infra', 'lab', 'examples', 'docs', '.github'}
INDIVIDUAL_FILES = {'README.md', 'STRUCTURE.md', 'rules/README.md', 'compose.yaml', '.env.example', '.gitignore'}
EXCLUDED = {'.git', '.state', '__pycache__', 'node_modules', '.venv', 'target'}


def allowed(name):
    parts = PurePosixPath(name).parts
    return bool(parts and not name.startswith('/') and '..' not in parts
                and not EXCLUDED.intersection(parts)
                and not any(p.startswith('.env') and p != '.env.example' for p in parts)
                and not name.endswith(('.pyc', '.class', '.local.md'))
                and (parts[0] in DIRECTORIES or name in INDIVIDUAL_FILES)
                and not name.startswith(('docs/archive/', 'docs/image/')))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(root, output):
    root = Path(root)
    contents = {}
    for base in sorted(DIRECTORIES | INDIVIDUAL_FILES):
        start = root / base
        if not start.exists():
            continue
        pending = [start]
        while pending:
            path = pending.pop()
            name = path.relative_to(root).as_posix()
            if not allowed(name):
                continue
            if path.is_symlink():
                raise ValueError('Symlink is not permitted: ' + name)
            if path.is_dir():
                pending.extend(sorted(path.iterdir()))
            elif path.is_file():
                contents[name] = (path.read_bytes(), 0o755 if path.stat().st_mode & 0o111 else 0o644)
    manifest = {'format': 1, 'files': {name: {'sha256': digest(data), 'mode': mode}
                                    for name, (data, mode) in sorted(contents.items())}}
    manifest['content_id'] = digest(json.dumps(manifest['files'], sort_keys=True).encode())
    try:
        manifest['git_base'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, stderr=subprocess.DEVNULL).decode().strip()
        manifest['workspace_dirty'] = bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=root))
    except subprocess.CalledProcessError:
        manifest['git_base'] = None
        manifest['workspace_dirty'] = None
    contents['release-manifest.json'] = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode(), 0o644)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as zipped, tarfile.open(fileobj=zipped, mode='w') as archive:
        for name, (data, mode) in sorted(contents.items()):
            item = tarfile.TarInfo(name)
            item.size, item.mode, item.mtime = len(data), mode, 0
            archive.addfile(item, io.BytesIO(data))
    verify(output)
    return manifest


def verify(path):
    contents = {}
    with tarfile.open(path) as archive:
        for item in archive:
            if not item.isfile() or item.name in contents or (item.name != 'release-manifest.json' and not allowed(item.name)):
                raise ValueError('Unexpected archive member: ' + item.name)
            contents[item.name] = (archive.extractfile(item).read(), item.mode)
    manifest = json.loads(contents.pop('release-manifest.json')[0])
    actual = {name: {'sha256': digest(data), 'mode': mode} for name, (data, mode) in contents.items()}
    if manifest['format'] != 1 or actual != manifest['files'] or digest(json.dumps(actual, sort_keys=True).encode()) != manifest['content_id']:
        raise ValueError('Release integrity check failed')
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if bool(args.output) == bool(args.verify):
        parser.error('Choose --output or --verify')
    result = verify(args.verify) if args.verify else build(repository_root(), args.output)
    print(json.dumps({'content_id': result['content_id'], 'files': len(result['files']),
                      'git_base': result['git_base'], 'workspace_dirty': result['workspace_dirty']}))
