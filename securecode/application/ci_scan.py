"""Provider-independent adapter: scan a caller checkout and export safe artifacts."""
from securecode.shared.paths import repository_root
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = repository_root()
EXPORTS = ('review.md', 'run.json', 'gate.md', 'gate-findings.json', 'controls-kz.md', 'controls-kz.json', 'findsecbugs.json')


def target_path(project_root, source_path):
    root = project_root.resolve(strict=True)
    source = (root / source_path).resolve(strict=True)
    source.relative_to(root)
    if not source.is_dir():
        raise ValueError('source must be a directory inside the checkout')
    return source


def execute(project_root, source_path, output, mode, profile='full', language_profile='auto',
            java_bytecode_dir=None, findsecbugs_tool_zip=None, sast_scope_file=None):
    source = target_path(project_root, source_path)
    if profile not in ('fast', 'full'):
        raise ValueError('unknown scan profile')
    if mode not in ('report', 'high', 'strict', 'reviewed'):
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
    if java_bytecode_dir:
        env['JAVA_BYTECODE_DIR'] = str(target_path(project_root, java_bytecode_dir))
    if findsecbugs_tool_zip:
        env['FINDSECBUGS_TOOL_ZIP'] = str(Path(findsecbugs_tool_zip).resolve(strict=True))
    if sast_scope_file:
        env['SAST_SCOPE_FILE'] = str(project_root.resolve() / sast_scope_file)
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
    parser.add_argument('--mode', choices=('report', 'high', 'strict', 'reviewed'), default='report')
    parser.add_argument('--profile', choices=('fast', 'full'), default='full')
    parser.add_argument('--language-profile', choices=('auto', 'java', 'python', 'javascript', 'typescript'), default='auto')
    parser.add_argument('--java-bytecode-dir', default=os.environ.get('SECURECODE_JAVA_BYTECODE_DIR') or None)
    parser.add_argument('--findsecbugs-tool-zip', default=os.environ.get('SECURECODE_FINDSECBUGS_TOOL_ZIP') or None)
    parser.add_argument('--sast-scope-file', default=os.environ.get('SECURECODE_SAST_SCOPE_FILE') or None)
    args = parser.parse_args()
    try:
        return execute(args.project_root, args.source_path, args.output, args.mode, args.profile, args.language_profile,
                       args.java_bytecode_dir, args.findsecbugs_tool_zip, args.sast_scope_file)
    except (OSError, ValueError):
        print('CI source/output configuration invalid; scan not completed', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
