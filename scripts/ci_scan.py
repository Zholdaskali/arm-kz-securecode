"""Provider-independent adapter: scan a caller checkout and export safe artifacts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EXPORTS = ('review.md', 'run.json', 'gate.md', 'controls-kz.md', 'controls-kz.json')


def target_path(project_root, source_path):
    root = project_root.resolve(strict=True)
    source = (root / source_path).resolve(strict=True)
    source.relative_to(root)
    if not source.is_dir():
        raise ValueError('source must be a directory inside the checkout')
    return source


def execute(project_root, source_path, output, mode, profile='full', language_profile='auto'):
    source = target_path(project_root, source_path)
    if profile not in ('fast', 'full'):
        raise ValueError('unknown scan profile')
    if mode not in ('report', 'high', 'strict'):
        raise ValueError('unknown gate policy')
    if output.is_symlink():
        raise ValueError("output cannot be a symlink")
    output = output.resolve()
    if output == source or source in output.parents:
        raise ValueError('output must be outside the scanned source')
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o700)
    for name in EXPORTS:
        (output / name).unlink(missing_ok=True)
    env = dict(os.environ, SOURCE_DIR=str(source), SCAN_PROFILE=profile, LANGUAGE_PROFILE=language_profile)
    scan = subprocess.run(['bash', str(ROOT / 'scripts/scan.sh')], cwd=ROOT, env=env)
    gate = subprocess.run([sys.executable, str(ROOT / 'scripts/ci_gate.py'), '--mode', mode], cwd=ROOT)
    for name in EXPORTS:
        report = ROOT / 'reports' / name
        if report.is_file() and not report.is_symlink():
            shutil.copyfile(report, output / name)
            (output / name).chmod(0o600)
    return 2 if scan.returncode != 0 else gate.returncode


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--project-root', required=True, type=Path)
    parser.add_argument('--source-path', default='.')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--mode', choices=('report', 'high', 'strict'), default='report')
    parser.add_argument('--profile', choices=('fast', 'full'), default='full')
    parser.add_argument('--language-profile', choices=('auto', 'java', 'python', 'javascript', 'typescript'), default='auto')
    args = parser.parse_args()
    try:
        return execute(args.project_root, args.source_path, args.output, args.mode, args.profile, args.language_profile)
    except (OSError, ValueError):
        print('CI source/output configuration invalid; scan not completed', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
