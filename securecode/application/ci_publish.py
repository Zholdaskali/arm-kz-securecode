"""Publish a protected default-branch scan using the existing Dojo adapters."""
from securecode.shared.paths import repository_root
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys

from securecode.integrations.defectdojo.dojo_client import Client, DojoError
from securecode.integrations.defectdojo.dojo_import import project_config, sync
from securecode.integrations.defectdojo.dojo_report import collect, html_report

ROOT = repository_root()
EXPORTS = ('dojo-import.json', 'central-report.json', 'central-report.html')


def publish(reports, output, env):
    if not env.get('SECURECODE_DOJO_PROJECT'):
        print('DefectDojo: publication not configured')
        return 0
    if (env.get('CI_COMMIT_REF_PROTECTED') != 'true'
            or env.get('CI_PIPELINE_SOURCE') == 'merge_request_event'
            or not env.get('CI_DEFAULT_BRANCH')
            or env.get('CI_COMMIT_BRANCH') != env.get('CI_DEFAULT_BRANCH')):
        print('DefectDojo: skipped (only protected default branch publishes)')
        return 0
    manifest = json.loads((reports / 'run.json').read_text())
    commit = env.get('CI_COMMIT_SHA', '')
    if not re.fullmatch('[a-f0-9]{40}', commit) or manifest.get('git', {}).get('commit') != commit:
        raise ValueError('CI commit differs from scan commit')
    if output.is_symlink() or reports.is_symlink():
        raise ValueError('symlink output/reports refused')
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in EXPORTS:
        (output / name).unlink(missing_ok=True)
    receipt_file = reports / 'dojo-import.json'
    receipt_file.unlink(missing_ok=True)
    token = Path(env['SECURECODE_DOJO_TOKEN_FILE']).read_text()
    client = Client(env['SECURECODE_DOJO_URL'], token)
    project = project_config(ROOT / 'config/projects.json', env['SECURECODE_DOJO_PROJECT'])
    try:
        receipt = sync(client, reports, project, env['CI_COMMIT_BRANCH'])
        if receipt['status'] != 'complete':
            return 2
        result = collect(client, reports)
        (output / 'central-report.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        (output / 'central-report.html').write_text(html_report(result))
        print(f'DefectDojo: imported; product ID {receipt["product_id"]}')
        return 0
    finally:
        if receipt_file.is_file() and not receipt_file.is_symlink():
            shutil.copyfile(receipt_file, output / 'dojo-import.json')
        for name in EXPORTS:
            path = output / name
            if path.is_file():
                path.chmod(0o600)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reports', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        return publish(args.reports, args.output, os.environ)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, DojoError):
        print('DefectDojo publication failed: check evidence, registration, protected variables and API.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
