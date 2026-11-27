"""Import native scanner reports with safe redaction and explicitly scoped reimport."""
from securecode.shared.paths import repository_root
from securecode.rules.community_rules import load_catalog, guidance as rule_guidance
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re

from securecode.integrations.defectdojo.dojo_client import Client, DojoError
from securecode.scanning.language_profiles import coverage
from securecode.reporting.render_report import RULE_CATALOG
from securecode.reporting.validate_reports import validate
from securecode.scanning.sast_engine import public_identity
from securecode.scanning.scan_provenance import describe

ROOT = repository_root()
SCAN_TYPES = {'semgrep': 'Semgrep JSON Report', 'trivy': 'Trivy Scan', 'gitleaks': 'Gitleaks Scan'}
RUN_ID_PATTERN = re.compile(r'[A-Za-z0-9._-]{1,120}')


def project_config(path, project_id):
    data = json.loads(path.read_text())
    projects = data['projects']
    ids = set()
    for p in projects:
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', p['id']) or p['id'] in ids:
            raise ValueError('invalid/duplicate project ID')
        ids.add(p['id'])
        for field in ('name', 'repository', 'default_branch', 'responsible_team', 'source_path'):
            if not isinstance(p.get(field), str) or not p[field].strip() or '\n' in p[field]:
                raise ValueError('missing project metadata')
        from urllib.parse import urlsplit
        url = urlsplit(p['repository'])
        if url.scheme != 'https' or not url.hostname or url.username or url.password:
            raise ValueError('repository must be HTTPS without credentials')
        if not p.get('languages') or set(p['languages']) - {'java', 'python', 'javascript'}:
            raise ValueError('invalid project languages')
    return next(p for p in projects if p['id'] == project_id)


def relative(path):
    return path[5:] if path.startswith('/src/') else path


def sanitized(scanner, raw):
    if scanner == 'semgrep':
        results = []
        for item in raw['results']:
            guidance = rule_guidance(item['check_id'], RULE_CATALOG)
            severity = item['extra']['severity']
            if severity not in ('INFO', 'WARNING', 'ERROR'):
                raise ValueError('invalid severity')
            results.append(dict(check_id=item['check_id'], path=relative(item['path']),
                start={'line': item['start']['line']}, extra=dict(severity=severity,
                message=guidance.get('review', 'Проверьте контекст правила: ' + item['check_id']),
                metadata={'cwe': guidance.get('cwe', 'CWE-0')},
                fix=guidance.get('review', 'Проверьте контекст и применимость правила вручную.'))))
        return dict(results=results, errors=[], paths=raw['paths'])
    if scanner == 'gitleaks':
        return [dict(RuleID=x['RuleID'], File=relative(x['File']), StartLine=x['StartLine'],
            Secret='REDACTED', Match='REDACTED', Description='Potential secret: ' + x['RuleID'] + '; verify context',
            Commit='', Message='', Date='', Tags=[]) for x in raw]
    data = copy.deepcopy(raw)
    data['ArtifactName'] = 'source'
    data.pop('Metadata', None)
    for result in data.get('Results', []):
        result['Target'] = relative(result['Target'])
        for key in ('Secrets', 'Misconfigurations', 'Licenses', 'Packages'):
            result.pop(key, None)
        for v in result.get('Vulnerabilities') or []:
            keep = {key: v[key] for key in ('VulnerabilityID', 'PkgName', 'InstalledVersion',
                    'FixedVersion', 'Severity', 'PkgID', 'PrimaryURL', 'References', 'CVSS', 'CweIDs') if key in v}
            keep.update(Title=v['VulnerabilityID'], Description='Potential dependency match; verify installed artifact and applicability.')
            v.clear()
            v.update(keep)
    return data


def build_plan(reports, project, branch):
    manifest = json.loads((reports / 'run.json').read_text())
    run_id = manifest.get('run_id')
    if not isinstance(run_id, str) or not RUN_ID_PATTERN.fullmatch(run_id):
        raise ValueError('valid scan run ID required')
    engine=public_identity(manifest.get('sast_engine')) or {}
    if not branch.strip() or len(branch) > 120 or '\n' in branch:
        raise ValueError('explicit branch required')
    if not re.fullmatch('[a-f0-9]{40}', manifest.get('git', {}).get('commit') or ''):
        raise ValueError('source commit required')
    for key in ('rules_sha256',):
        if not re.fullmatch('[a-f0-9]{64}', manifest.get(key, '')):
            raise ValueError('rule digest required')
    if set(manifest['languages']) - set(project['languages']):
        raise ValueError('scan languages differ from registration')
    payloads, checks = [], {}
    for scanner, scan_type in SCAN_TYPES.items():
        status = manifest.get('scanners', {}).get(scanner, {}).get('status')
        if scanner == 'trivy' and manifest.get('profile') == 'fast' and status == 'skipped_profile':
            checks[scanner] = 'not_checked'
            continue
        try:
            if status != 'complete':
                raise ValueError('scanner incomplete')
            file = reports / (scanner + '.json')
            if not file.exists():
                file = reports / 'raw' / (scanner + '.json')
            if file.is_symlink() or file.stat().st_size > 32 * 1024 ** 2:
                raise ValueError('invalid report file')
            raw_bytes = file.read_bytes()
            data = json.loads(raw_bytes)
            count = validate(scanner, data)
            if scanner == 'semgrep':
                coverage(data, manifest['languages'])
            scope = project['source_path']
            if scanner == 'semgrep':
                scope += ' / ' + ','.join(sorted(manifest['languages'])) + ' / ' + manifest['rules_sha256'][:16]
                if engine:
                    scope += ' / ' + engine['name'] + ' ' + engine['version'] + ' ' + engine['mode']
            title = (engine.get('name', scanner) if scanner == 'semgrep' else scanner) + ' / ' + scope
            run_suffix = ' / run ' + run_id
            test_title = title[:255 - len(run_suffix)] + run_suffix
            payloads.append(dict(scanner=scanner, scan_type=scan_type, test_title=test_title,
                findings=count, raw_sha256=hashlib.sha256(raw_bytes).hexdigest(), data=sanitized(scanner, data)))
            checks[scanner] = 'complete'
        except (OSError, ValueError, KeyError, TypeError):
            checks[scanner] = 'technical_error'
    healthy = manifest.get('status') == 'complete' and 'technical_error' not in checks.values()
    for payload in payloads:
        payload['close_old_findings'] = healthy
    return dict(project_id=project['id'], product_name='[' + project['id'] + '] ' + project['name'],
        branch=branch, engagement_name='CI / ' + branch + ' / run ' + run_id, source_commit=manifest['git']['commit'],
        provenance=describe(manifest),
        run_id=manifest.get('run_id'), scan_date=manifest['started_at'][:10], checks=checks,
        status='complete' if healthy else 'incomplete', payloads=payloads)


def register(client, project, plan):
    types = client.list('product_types', name='SecureCode')
    if len(types) != 1:
        raise DojoError('SecureCode product type must be provisioned first')
    products = [p for p in client.list('products', name=plan['product_name']) if p['name'] == plan['product_name']]
    description = '\n'.join(f'{key}: {project[key]}' for key in
        ('id', 'repository', 'default_branch', 'responsible_team', 'source_path'))
    description += '\nlanguages: ' + ','.join(project['languages'])
    data = dict(name=plan['product_name'], description=description, prod_type=types[0]['id'])
    if not products:
        return client.request('products/', 'POST', data)['id']
    if len(products) != 1 or products[0]['prod_type'] != types[0]['id']:
        raise DojoError('ambiguous project binding')
    client.request(f"products/{products[0]['id']}/", 'PATCH', data)
    return products[0]['id']


def sync(client, reports, project, branch):
    plan = build_plan(reports, project, branch)
    receipt = {key: value for key, value in plan.items() if key != 'payloads'}
    receipt.update(product_id=None, imports=[])
    try:
        receipt['product_id'] = register(client, project, plan)
    except DojoError as error:
        receipt.update(status='incomplete', registration_error=str(error))
        return write_receipt(reports, receipt)
    for payload in plan['payloads']:
        record = {key: value for key, value in payload.items() if key != 'data'}
        fields = dict(scan_type=payload['scan_type'], product_type_name='SecureCode',
            product_name=plan['product_name'], engagement_name=plan['engagement_name'],
            test_title=payload['test_title'], auto_create_context=True, scan_date=plan['scan_date'],
            active=True, verified=False, minimum_severity='Info',
            close_old_findings=payload['close_old_findings'], close_old_findings_product_scope=False,
            do_not_reactivate=False, deduplication_on_engagement=True,
            deduplication_execution_mode='sync', branch_tag=branch,
            commit_hash=plan['source_commit'], build_id=plan['run_id'] or '',
            source_code_management_uri=project['repository'])
        try:
            response = client.request('reimport-scan/', 'POST', fields,
                upload=json.dumps(payload['data'], ensure_ascii=False).encode())
            test_id = response.get('test')
            if not isinstance(test_id, int):
                raise DojoError('missing imported test ID')
            client.request(f'tests/{test_id}/', 'PATCH', {
                'description': 'securecode-provenance-v1\n' + json.dumps(plan['provenance'], ensure_ascii=False)})
            record.update(status='imported', test_id=test_id,
                statistics=response.get('statistics', {}))
        except DojoError as error:
            record.update(status='error', reason=str(error))
            receipt['status'] = 'incomplete'
        receipt['imports'].append(record)
    if receipt['status'] == 'complete':
        from securecode.findings.sast_lifecycle import publish as publish_problems
        try:
            receipt['sast_problems'] = publish_problems(client, reports, project, branch, receipt['product_id'])
            if receipt['sast_problems']['status'] == 'complete':
                provenance = dict(plan['provenance'], sast_problem_links=receipt['sast_problems']['observation_links'],
                                  sast_problem_test=receipt['sast_problems']['test_id'])
                for imported in receipt['imports']:
                    if imported['scanner'] == 'semgrep':
                        client.request(f'tests/{imported["test_id"]}/', 'PATCH', {'description':
                            'securecode-provenance-v1\n' + json.dumps(provenance, ensure_ascii=False)})
        except (DojoError, ValueError, KeyError, TypeError):
            receipt['sast_problems'] = {'status': 'incomplete', 'reason': 'problem_projection_failed'}
            receipt['status'] = 'incomplete'
    return write_receipt(reports, receipt)


def write_receipt(reports, receipt):
    path = reports / 'dojo-import.json'
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n')
    path.chmod(0o600)
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--branch', required=True)
    parser.add_argument('--projects', type=Path, default=ROOT / 'config/projects.json')
    parser.add_argument('--url', default='http://127.0.0.1:8088')
    parser.add_argument('--token-file', type=Path)
    parser.add_argument('--ca-file')
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        project = project_config(args.projects, args.project)
        if args.plan:
            result = build_plan(args.reports, project, args.branch)
            print(json.dumps(result, ensure_ascii=False))
        else:
            token = args.token_file.read_text() if args.token_file else os.environ['SECURECODE_DOJO_TOKEN']
            result = sync(Client(args.url, token, args.ca_file), args.reports, project, args.branch)
            print('DefectDojo sync: ' + result['status'])
        raise SystemExit(0 if result['status'] == 'complete' else 2)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, DojoError):
        parser.exit(2, 'DefectDojo import failed: check registration, evidence, API permissions and connectivity.\n')
