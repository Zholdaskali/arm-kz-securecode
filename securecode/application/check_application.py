"""One-off full assessment of a clean application checkout; never deploys or builds."""
from securecode.shared.paths import repository_root
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = repository_root()


def git(source, *args):
    result = subprocess.run(['git', '-c', 'core.fsmonitor=false', '-C', str(source), *args],
                            check=True, capture_output=True, text=True, timeout=30)
    return result.stdout.strip()


def preflight(source, commit, output):
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('commit must be a full lowercase SHA-1')
    if output.exists() or output.is_symlink():
        raise ValueError('output already exists; select a new directory')
    source = source.resolve(strict=True)
    output = output.resolve()
    if output == source or source in output.parents:
        raise ValueError('output must be outside source')
    if Path(git(source, 'rev-parse', '--show-toplevel')).resolve() != source:
        raise ValueError('source must be the repository root')
    if git(source, 'rev-parse', 'HEAD') != commit:
        raise ValueError('checkout does not match requested commit')
    if git(source, 'status', '--porcelain', '--untracked-files=all', '--ignored'):
        raise ValueError('checkout must be clean, including ignored files; use a separate checkout')
    return source, output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--preflight-only', action='store_true')
    parser.add_argument('--context-java', action='store_true', help='Run optional JDK 21 AST context analysis')
    parser.add_argument('--sast-scope-file', type=Path, help='Explicit reviewed SAST path configuration')
    parser.add_argument('--review', type=Path, help='Trusted static-review JSON for this commit, outside checkout')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        source, output = preflight(args.source, args.commit, args.output)
        if args.review:
            args.review = args.review.resolve(strict=True)
            if source in args.review.parents or json.loads(args.review.read_text()).get('source_commit') != args.commit:
                raise ValueError('review must be outside source and match requested commit')
        if args.preflight_only:
            print('Checkout ready: ' + args.commit + '; no scan performed')
            return 0
        output.parent.mkdir(parents=True, exist_ok=True)
        output.mkdir(mode=0o700)
        record = dict(source_commit=args.commit, started_at=datetime.now(timezone.utc).isoformat(),
                      profile='full', policy='report', status='running')
        (output / 'assessment.json').write_text(json.dumps(record, indent=2))
        with tempfile.TemporaryDirectory(prefix='securecode-assessment-', dir=output.parent) as tmp:
            tool = Path(tmp) / 'tool'
            tool.mkdir()
            for name in ('scripts', 'rules', 'controls', 'config'):
                shutil.copytree(ROOT / name, tool / name, ignore=shutil.ignore_patterns('__pycache__'))
            if args.context_java:
                shutil.copytree(ROOT / 'analyzers', tool / 'analyzers')
            shutil.copyfile(ROOT / 'compose.yaml', tool / 'compose.yaml')
            scan_command = [sys.executable, str(tool / 'scripts/ci_scan.py'),
                '--project-root', str(source), '--output', str(output),
                '--profile', 'full', '--mode', 'report']
            if args.sast_scope_file:
                scan_command += ['--sast-scope-file', str(args.sast_scope_file.resolve(strict=True))]
            result = subprocess.run(scan_command, check=False)
            raw = output / 'raw'
            raw.mkdir(mode=0o700)
            for name in ('semgrep', 'trivy', 'gitleaks'):
                file = tool / 'reports' / (name + '.json')
                if file.is_file() and not file.is_symlink():
                    shutil.copyfile(file, raw / file.name)
                    (raw / file.name).chmod(0o600)
            if args.context_java:
                context = subprocess.run([sys.executable, str(tool / 'scripts/context_java.py'),
                    '--source', str(source), '--reports', str(output)])
                if context.returncode:
                    result = subprocess.CompletedProcess(result.args, 2)
            # Detect persistent source changes during the scan; the snapshot hash remains authoritative.
            preflight(source, args.commit, output.parent / ('unused-' + Path(tmp).name))
            assessment_command = [sys.executable, str(tool / 'scripts/render_project_assessment.py'),
                                  '--reports', str(output)]
            if args.review:
                assessment_command += ['--review', str(args.review)]
            subprocess.run(assessment_command, check=True)
            record.update(status='complete' if result.returncode == 0 else 'failed',
                          exit_code=result.returncode, finished_at=datetime.now(timezone.utc).isoformat())
            (output / 'assessment.json').write_text(json.dumps(record, indent=2))
            print('Assessment results: ' + str(output))
            return result.returncode
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Never echo git output, scanner logs, source fragments or credentials.
        if 'record' in locals():
            record.update(status='failed', error_type=type(error).__name__)
            (output / 'assessment.json').write_text(json.dumps(record, indent=2))
        print('Assessment not completed: ' + (str(error) if isinstance(error, ValueError)
                                            else type(error).__name__), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
