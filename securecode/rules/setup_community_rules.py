"""Install pinned, byte-verified Community rules locally; do not redistribute them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from securecode.rules.community_rules import ROOT, INSTALLED, lock_data, verify
from securecode.rules.community_patches import upstream_files, apply_patches


def install(source):
    lock = lock_data()
    commit = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    if commit != lock['commit']:
        raise ValueError('Source is not the pinned Community commit')
    INSTALLED.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.community-', dir=INSTALLED.parent) as directory:
        staging = Path(directory)
        for name in lock['files']:
            src = source / name
            if src.is_symlink():
                raise ValueError('Rule source cannot be a symlink')
            dest = staging / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        verify(staging, dict(lock, files=upstream_files(lock)))
        apply_patches(staging, lock)
        verify(staging, lock)
        for name, digest in lock.get('upstream_tests', {}).items():
            if Path(name).is_absolute() or '..' in Path(name).parts:
                raise ValueError('Invalid upstream test path')
            src = source / name
            if src.is_symlink() or hashlib.sha256(src.read_bytes()).hexdigest() != digest:
                raise ValueError('Upstream test digest mismatch')
            dest = staging / 'upstream-tests' / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        license_file = source / 'LICENSE'
        if license_file.is_symlink() or hashlib.sha256(license_file.read_bytes()).hexdigest() != lock['license_sha256']:
            raise ValueError('Upstream license differs from pinned text')
        shutil.copyfile(license_file, staging / 'LICENSE')
        # Metadata is parsed by the already pinned Semgrep image, never target code.
        parser_path = ROOT / 'securecode/rules/community_metadata.py'
        if not parser_path.is_file():
            parser_path = ROOT / 'scripts/community_metadata.py'
        parser = parser_path.read_text()
        image = lock['parser_image']
        result = subprocess.run(['docker', 'run', '--rm', '-i', '--user', f'{os.getuid()}:{os.getgid()}', '--network', 'none',
            '--read-only', '--cpus', '2', '--memory', '2g', '--pids-limit', '256', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '-v', str(staging.resolve()) + ':/community:ro', '--entrypoint', 'python', image,
            '-c', parser], check=True, capture_output=True, timeout=120)
        if hashlib.sha256(result.stdout).hexdigest() != lock['catalog_sha256']:
            raise ValueError('Community metadata differs from pinned catalog')
        (staging / 'catalog.json').write_bytes(result.stdout)
        (staging / 'provenance.json').write_text(json.dumps(dict({k: lock[k] for k in ('repository', 'commit', 'selection')}, patches=lock.get('patches', []))))
        # Check everything before replacing a previously working installation.
        if INSTALLED.is_symlink():
            raise ValueError('Community installation cannot be a symlink')
        backup = INSTALLED.with_name('.community-previous')
        if backup.exists():
            raise ValueError('Previous installation backup requires inspection')
        if INSTALLED.exists():
            INSTALLED.rename(backup)
        try:
            staging.rename(INSTALLED)
        except BaseException:
            if backup.exists(): backup.rename(INSTALLED)
            raise
        if backup.exists(): shutil.rmtree(backup)
    print('Community rules installed:', lock['commit'], '; configurations:', len(lock['files']))


def reusable(lock):
    try:
        verify(INSTALLED, lock)
        for name, key in (('catalog.json', 'catalog_sha256'), ('LICENSE', 'license_sha256')):
            path = INSTALLED / name
            if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != lock[key]:
                return False
        return True
    except (OSError, ValueError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, help='Existing checkout at the pinned upstream commit')
    args = parser.parse_args()
    if args.source:
        install(args.source.resolve(strict=True))
    else:
        lock = lock_data()
        if reusable(lock):
            print('Community rules verified locally:', lock['commit'])
            return
        with tempfile.TemporaryDirectory(prefix='securecode-community-source-') as directory:
            source = Path(directory)
            env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
            for command in (['git', 'init', '-q', str(source)],
                ['git', '-C', str(source), 'remote', 'add', 'origin', lock['repository']],
                ['git', '-C', str(source), 'fetch', '-q', '--depth=1', 'origin', lock['commit']],
                ['git', '-C', str(source), 'checkout', '-q', '--detach', 'FETCH_HEAD']):
                subprocess.run(command, check=True, env=env)
            install(source)


if __name__ == '__main__':
    main()
