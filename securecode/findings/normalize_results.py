"""Версионируемый общий формат результатов без кода и значений секретов.

Читает завершённые приватные артефакты; не запускает сканеры и не меняет оригиналы.
"""
from securecode.rules.community_rules import load_catalog, guidance as rule_guidance
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

from securecode.scanning.sast_engine import public_identity
from securecode.scanning.language_profiles import coverage, PROFILES
from securecode.reporting.render_report import RULE_CATALOG
from securecode.reporting.validate_reports import validate
from securecode.scanning.java_bytecode import load_findings
from securecode.scanning.dependency_coverage import describe as describe_dependencies

SCANNERS = ('semgrep', 'trivy', 'gitleaks')
MAX_REPORT_BYTES = 32 * 1024 ** 2
SEVERITIES = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'}
SEMGREP_SEVERITY = {'ERROR': 'HIGH', 'WARNING': 'MEDIUM', 'INFO': 'INFO'}


def require(condition):
    if not condition:
        raise ValueError('Некорректный контракт результатов')


def text_field(value):
    require(isinstance(value, str) and 0 < len(value) <= 4096)
    require(all(ord(c) >= 32 for c in value))
    return value


def relative_path(value):
    value = text_field(value)
    if value.startswith('/src/'):
        value = value[5:]
    path = PurePosixPath(value)
    require(value and not path.is_absolute() and '..' not in path.parts and '\\' not in value)
    return path.as_posix()


def read_json(path):
    # O_NOFOLLOW excludes leaf symlinks; O_NONBLOCK avoids hanging on a FIFO.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_REPORT_BYTES)
        raw = stream.read(MAX_REPORT_BYTES + 1)
        require(len(raw) <= MAX_REPORT_BYTES)
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def source_report(folder, scanner):
    primary = folder / (scanner + '.json')
    if primary.exists() or primary.is_symlink():
        return primary
    require(not (folder / 'raw').is_symlink())
    return folder / 'raw' / primary.name


def finding(scanner, rule_id, path, line=None, package=None, raw_severity=None):
    rule_id = text_field(rule_id)
    path = relative_path(path)
    require(line is None or type(line) is int and line > 0)
    if scanner == 'semgrep':
        require(raw_severity in SEMGREP_SEVERITY)
        severity = SEMGREP_SEVERITY[raw_severity]
    elif scanner == 'trivy':
        require(raw_severity in SEVERITIES)
        severity = raw_severity
    elif scanner == 'findsecbugs':
        require(type(raw_severity) is int and raw_severity in (1, 2, 3))
        severity = {1: 'HIGH', 2: 'MEDIUM', 3: 'LOW'}[raw_severity]
    else:
        severity = 'UNKNOWN'  # Gitleaks не задаёт native severity.
    guidance = rule_guidance(rule_id, RULE_CATALOG) if scanner == 'semgrep' else {}
    identity = [scanner, rule_id, path, line, package and package['name'],
                package and package['installed_version']]
    fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
    return dict(scanner=scanner, category={'semgrep':'sast', 'trivy':'sca', 'gitleaks':'secret', 'findsecbugs':'sast'}[scanner],
        domain='security', rule_id=rule_id, severity=severity, raw_severity=raw_severity,
        location=dict(path=path, line=line), package=package, fingerprint=fingerprint,
        review_status='needs_review', title=guidance.get('title', 'Потенциальная проблема — требуется проверка'),
        recommendation=guidance.get('review', 'Проверьте контекст, применимость и достаточность доказательств находки.'))


def normalize_findings(scanner, raw, report):
    rows = []
    if scanner == 'semgrep':
        for i, row in enumerate(raw['results']):
            rows.append((finding(scanner, row['check_id'], row['path'], row['start']['line'],
                raw_severity=row['extra']['severity']), f'/results/{i}'))
    elif scanner == 'gitleaks':
        for i, row in enumerate(raw):
            rows.append((finding(scanner, row['RuleID'], row['File'], row['StartLine']), f'/{i}'))
    else:
        for i, result in enumerate(raw.get('Results', [])):
            for j, row in enumerate(result.get('Vulnerabilities') or []):
                package = dict(name=text_field(row['PkgName']), installed_version=row.get('InstalledVersion'),
                               fixed_version=row.get('FixedVersion'))
                for key in ('installed_version', 'fixed_version'):
                    if package[key] == '':
                        package[key] = None
                    elif package[key] is not None:
                        text_field(package[key])
                rows.append((finding(scanner, row['VulnerabilityID'], result['Target'], package=package,
                    raw_severity=row['Severity']), f'/Results/{i}/Vulnerabilities/{j}'))
    for row, pointer in rows:
        row['evidence'] = dict(report, pointer=pointer)
    return [row for row, _ in rows]


def normalize(folder, project_id):
    require(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', project_id))
    require(not folder.is_symlink() and folder.is_dir())
    manifest, manifest_hash = read_json(folder / 'run.json')
    require(isinstance(manifest, dict) and manifest.get('profile') in ('fast', 'full'))
    scan_id = text_field(manifest['run_id'])
    started_at = text_field(manifest['started_at'])
    require(datetime.fromisoformat(started_at.replace('Z', '+00:00')).tzinfo is not None)
    for digest in (manifest['rules_sha256'], manifest['snapshot']['sha256']):
        require(isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest))
    languages = manifest['languages']
    require(isinstance(languages, list) and bool(languages) and set(languages) <= set(PROFILES))
    commit = manifest.get('git', {}).get('commit')
    require(commit is None or isinstance(commit, str) and re.fullmatch('[0-9a-f]{40}', commit))
    images = manifest.get('images', {})
    require(isinstance(images, dict))
    scanner_states = manifest.get('scanners', {})
    require(isinstance(scanner_states, dict))
    scanners, findings = {}, []
    for scanner in SCANNERS:
        state = scanner_states.get(scanner, {})
        if not isinstance(state, dict):
            state = {}
        image = images.get(scanner)
        if image is not None:
            text_field(image)
        info = dict(status='error', findings_count=None, image=image, report=None, coverage='not_established')
        if scanner == 'trivy' and manifest['profile'] == 'fast' and state.get('status') == 'skipped_profile':
            info.update(status='not_checked', reason='skipped_fast_profile')
        else:
            try:
                if scanner == 'semgrep':
                    scope = manifest.get('sast_scope')
                    if scope is not None:
                        require(isinstance(scope, dict) and type(scope.get('configured')) is bool)
                        for key in ('files_in_scope', 'excluded_files_total'):
                            require(type(scope.get(key)) is int and scope[key] >= 0)
                        config_hash = scope.get('config_sha256')
                        require(config_hash is None or isinstance(config_hash, str) and re.fullmatch('[0-9a-f]{64}', config_hash))
                        require(not scope['configured'] or config_hash is not None)
                        info['scope'] = dict(configured=scope['configured'], config_sha256=config_hash,
                            files_in_scope=scope['files_in_scope'], excluded_files_total=scope['excluded_files_total'],
                            manifest_pointer='/sast_scope')
                require(state.get('status') == 'complete')
                path = source_report(folder, scanner)
                raw, digest = read_json(path)
                count = validate(scanner, raw)
                if scanner == 'semgrep':
                    coverage(raw, languages)
                report = dict(path=path.relative_to(folder).as_posix(), sha256=digest)
                rows = normalize_findings(scanner, raw, report)
                require(len(rows) == count)
                findings.extend(rows)
                info.update(status='complete', findings_count=count, report=report)
                if scanner == 'trivy':
                    info['dependency_coverage'] = describe_dependencies(raw, manifest)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                info['reason'] = 'scanner_incomplete_or_invalid_evidence'
        scanners[scanner] = info
    bytecode_state = scanner_states.get('findsecbugs')
    if bytecode_state is not None:
        info = dict(status='error', findings_count=None, image=bytecode_state.get('image'),
                    report=None, coverage='not_established')
        if bytecode_state.get('status') in ('not_configured', 'not_applicable'):
            info.update(status='not_checked', reason=bytecode_state['status'])
        else:
            try:
                rows = load_findings(folder, bytecode_state)
                report = dict(path='findsecbugs.json', sha256=bytecode_state['report_sha256'])
                bytecode_findings = []
                for i, row in enumerate(rows):
                    path = row.get('path') or ('bytecode/' + text_field(row['class']).replace('.', '/') + '.class')
                    item = finding('findsecbugs', row['rule_id'], path, row.get('line'), raw_severity=row['priority'])
                    item['evidence'] = dict(report, pointer=f'/findings/{i}')
                    item['location_basis'] = 'bytecode_debug_metadata'
                    bytecode_findings.append(item)
                findings.extend(bytecode_findings)
                info.update(status='complete', findings_count=len(rows), report=report,
                            coverage='declared_class_files')
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                info['reason'] = 'scanner_incomplete_or_invalid_evidence'
        scanners['findsecbugs'] = info
    healthy = manifest.get('status') == 'complete' and all(s['status'] != 'error' for s in scanners.values())
    gaps = []
    if commit is None:
        gaps.append('source_commit_unavailable')
    if any(s['image'] is None for s in scanners.values() if s['status'] != 'not_checked'):
        gaps.append('scanner_image_unavailable')
    return dict(schema_version=1, project_id=project_id, scan_id=scan_id, source_commit=commit,
        started_at=started_at, profile=manifest['profile'], languages=languages,
        status='complete' if healthy else 'incomplete', snapshot_sha256=manifest['snapshot']['sha256'],
        sast_engine=public_identity(manifest.get('sast_engine')), rules_sha256=manifest['rules_sha256'], rule_catalog_version=manifest.get('rule_catalog_version'),
        normalizer_catalog_version=RULE_CATALOG['version'],
        manifest=dict(path='run.json', sha256=manifest_hash), evidence_gaps=gaps,
        scanners=scanners, findings=findings, legal_compliance_established=False,
        quality_status='not_checked')


def main():
    parser = argparse.ArgumentParser(description='Единый JSON результатов Semgrep, Trivy и Gitleaks')
    parser.add_argument('--reports', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = normalize(args.reports, args.project)
        # Exclusive create also refuses symlinks and prevents overwriting original reports.
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
        print('Нормализация: ' + result['status'] + '; находок: ' + str(len(result['findings'])))
        return 0 if result['status'] == 'complete' else 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print('Нормализация не выполнена: проверьте манифест, права и новый путь вывода.')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
