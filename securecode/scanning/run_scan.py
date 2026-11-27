"""Host-side lifecycle for isolated scanner runs; requires Python 3.9+."""
from securecode.shared.paths import repository_root
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

from securecode.reporting.render_report import render
from securecode.reporting.controls_report import write_report as write_controls_report
from securecode.rules.community_rules import load_catalog, rule_digests, lock_data
from securecode.scanning.language_profiles import PROFILES, select_languages, semgrep_arguments, coverage, rule_profile
from securecode.gate.gate_exceptions import capture_file_hashes
from securecode.findings.sast_lifecycle import capture as capture_observations, source_guard as capture_source_guard
from securecode.reporting.validate_reports import validate
from securecode.scanning.source_snapshot import snapshot
from securecode.scanning.java_bytecode import run_bytecode
from securecode.scanning.sast_engine import descriptor as sast_descriptor, check_report
from securecode.scanning.sast_scope import prepare_scope
from securecode.scanning.dependency_coverage import describe as describe_dependencies

ROOT = repository_root()
SCANNERS = ('semgrep', 'trivy', 'gitleaks')


def atomic_json(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    temp.chmod(0o600)
    temp.replace(path)


def compose(*args, env=None, timeout=30, capture=True):
    return subprocess.run(['docker', 'compose', '-f', str(ROOT / 'compose.yaml'),
                           '--project-directory', str(ROOT), *args], env=env,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=timeout)


def source_from_config(config):
    mounts = config['services']['semgrep']['volumes']
    mount = next((m for m in mounts if m['target'] == '/src'), None)
    if mount is None:
        raise ValueError('Не настроен bind mount /src')
    source = Path(mount['source']).resolve(strict=True)
    if not source.is_dir() or source == Path.home() or source in Path.home().parents:
        raise ValueError('SOURCE_DIR должен указывать на каталог проекта')
    if not any(source.iterdir()):
        raise ValueError('SOURCE_DIR пуст: проверять нечего')
    return source


def git_state(source):
    def read(*args):
        result = subprocess.run(['git', '-C', str(source), *args], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10)
        return result.stdout.decode().strip() if result.returncode == 0 else None
    try:
        commit = read('rev-parse', 'HEAD')
        dirty = read('status', '--porcelain', '--untracked-files=normal') if commit else None
        from securecode.scanning.scan_provenance import merge_title
        label = merge_title(read('show', '-s', '--format=%B', 'HEAD')) if commit else {}
        return dict(**label, commit=commit, dirty=bool(dirty) if dirty is not None else None,
                    author=read('show', '-s', '--format=%an', 'HEAD') if commit else None,
                    subject=read('show', '-s', '--format=%s', 'HEAD') if commit else None)
    except (OSError, subprocess.TimeoutExpired):
        return dict(commit=None, dirty=None)


def run_one(name, env, folder, run_id, timeout):
    from time import monotonic
    started = monotonic()
    container = f'securecode-{run_id}-{name}'
    status = dict(exit_code=None, status='technical_error', reason='scanner_error')
    try:
        command = ['run', '--rm', '-T', '--no-deps', '--name', container, name]
        if name == 'semgrep':
            languages = json.loads(env.get('SCAN_LANGUAGES', '["java"]'))
            command += semgrep_arguments(languages, env.get('JAVA_SECURITY_PROFILE', 'standard'), env.get('SECURITY_PROFILE'))
        result = compose(*command, env=env, timeout=timeout, capture=False)
        status['exit_code'] = result.returncode
        if name == 'trivy' and result.returncode in (20, 21):
            status['reason'] = ('trivy_db_metadata_invalid' if result.returncode == 20
                                else 'trivy_db_outside_freshness_window')
            return status
        if name == 'semgrep':
            data = json.loads((folder/'semgrep.json').read_text())
            check_report(data)
            status['engine'] = sast_descriptor()
            if data.get('errors'):
                if not isinstance(data['errors'],list):
                    raise ValueError('Invalid scanner error list')
                types=[]
                for error in data['errors']:
                    kind=error.get('type') if isinstance(error,dict) else None
                    kind=kind[0] if isinstance(kind,list) and kind else kind
                    types.append(kind if isinstance(kind,str) and kind in ('PartialParsing','ParseError','Timeout','Out of memory') else 'Other')
                status.update(reason='partial_analysis',error_types=dict(Counter(types)))
                return status
        if result.returncode not in ((0, 10) if name == 'gitleaks' else (0,)):
            return status
        if name != 'semgrep':
            data = json.loads((folder / (name + '.json')).read_text())
        count = validate(name, data)
        if name == 'gitleaks' and ((result.returncode == 10) != bool(count)):
            raise ValueError('inconsistent Gitleaks status')
        status.update(status='complete', reason=None, findings=count)
        if name == 'semgrep':
            status['language_files_scanned'] = coverage(data, languages)
            status['scanned_files'] = len(data['paths']['scanned'])
            status['java_files_scanned'] = sum(p.endswith('.java') for p in data['paths']['scanned'])
        elif name == 'trivy':
            results = data.get('Results', [])
            status['manifest_targets'] = len(results)
            status['packages_reported'] = sum(len(x.get('Packages') or []) for x in results)
            status['coverage_note'] = 'Число целей/пакетов не подтверждает полноту разрешения зависимостей.'
            status['dependency_coverage'] = describe_dependencies(data, {'snapshot': {
                'language_files': json.loads(env.get('SOURCE_LANGUAGE_FILES', '{}'))}})
    except subprocess.TimeoutExpired:
        status['reason'] = 'timeout'
    except (OSError, ValueError, TypeError, KeyError):
        status.update(status='technical_error', reason='invalid_report_or_empty_coverage')
    finally:
        # A killed Compose client is not proof that its container stopped.
        try:
            subprocess.run(['docker', 'rm', '-f', container], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            status.update(status='technical_error', reason='container_cleanup_failed')
        status['seconds'] = round(monotonic() - started, 3)
        atomic_json(folder / (name + '-status.json'), status)
        print(f"{'OpenGrep' if name == 'semgrep' else name}: {status['status']}" + (f" ({status['reason']})" if status['reason'] else ''), flush=True)
    return status


def publish(folder, reports):
    # Host-owned private copies also handle root-owned Trivy JSON on Linux.
    for name in ('semgrep.json', 'trivy.json', 'gitleaks.json', 'findsecbugs.json', 'run.json', 'review.md', 'controls-kz.md', 'controls-kz.json'):
        source = folder / name
        if source.exists():
            temp = reports / ('.' + name + '.tmp')
            with source.open('rb') as src, temp.open('wb') as dst:
                shutil.copyfileobj(src, dst)
            temp.chmod(0o600)
            temp.replace(reports / name)


def run():
    from time import monotonic
    started = monotonic()
    phase_started = started
    active_phase = 'preflight'
    timings = {}

    def advance_phase(next_phase):
        nonlocal phase_started, active_phase
        now = monotonic()
        if active_phase is not None:
            timings[active_phase] = round(now - phase_started, 6)
        phase_started, active_phase = now, next_phase

    os.chdir(ROOT)
    os.umask(0o077)
    reports = ROOT / 'reports'
    if reports.is_symlink():
        print('Каталог reports не должен быть символической ссылкой', file=sys.stderr)
        return 2
    reports.mkdir(exist_ok=True)
    reports.chmod(0o700)
    lock = reports / '.scan-lock'
    try:
        lock.mkdir()
    except FileExistsError:
        print('Сканирование уже запущено: reports/.scan-lock', file=sys.stderr)
        return 2
    folder = None
    snapshot_path = None
    sast_snapshot_path = None
    manifest = {}
    try:
        # Old compatibility outputs must never be mistaken for this invocation.
        for name in ('semgrep.json', 'trivy.json', 'gitleaks.json', 'findsecbugs.json', 'run.json', 'review.md', 'controls-kz.md', 'controls-kz.json'):
            (reports / name).unlink(missing_ok=True)
        (reports / 'review.md').write_text('# SecureCode\n\n**НЕ ПРОВЕРЕНО: запуск ещё не завершён.**\n')
        mode = os.environ.get('SCAN_MODE', 'parallel')
        profile = os.environ.get('SCAN_PROFILE', 'full')
        if profile not in ('fast', 'full'):
            raise ValueError('SCAN_PROFILE должен быть fast или full')
        selected = ('semgrep', 'gitleaks') if profile == 'fast' else SCANNERS
        timeout = int(os.environ.get('SCAN_TIMEOUT_SECONDS', '600'))
        if mode not in ('parallel', 'sequential') or not 1 <= timeout <= 3600:
            raise ValueError('Проверьте SCAN_MODE и SCAN_TIMEOUT_SECONDS (1–3600)')
        run_id = uuid.uuid4().hex
        folder = reports / 'runs' / run_id
        folder.mkdir(parents=True, mode=0o700)
        manifest = dict(run_id=run_id, started_at=datetime.now(timezone.utc).isoformat(),
                        status='running', mode=mode, profile=profile, timeout_seconds=timeout,
                        sast_engine=sast_descriptor(),
                        ci={key: os.environ.get(envkey, "") for key, envkey in
                            (("pipeline_id", "CI_PIPELINE_ID"), ("pipeline_url", "CI_PIPELINE_URL"),
                             ("job_url", "CI_JOB_URL"), ("actor", "GITLAB_USER_LOGIN"))},
                        phase_seconds=timings)
        atomic_json(folder / 'run.json', manifest)
        configured = compose('config', '--format', 'json')
        if configured.returncode:
            raise ValueError('Некорректная конфигурация Docker Compose')
        config = json.loads(configured.stdout)
        source = source_from_config(config)
        manifest.update(source=str(source), git=git_state(source),
                        images={n: config['services'][n]['image'] for n in SCANNERS})
        advance_phase('snapshot')
        snapshot_path = reports / 'snapshots' / run_id
        snapshot_path.parent.mkdir(mode=0o700, exist_ok=True)
        snapshot_path.parent.chmod(0o700)
        manifest['snapshot'] = snapshot(source, snapshot_path, reports)
        advance_phase('scanner_setup')
        scope_file = os.environ.get('SAST_SCOPE_FILE', '')
        sast_counts = manifest['snapshot']['language_files']
        if scope_file:
            sast_snapshot_path = reports / 'sast-snapshots' / run_id
            manifest['sast_scope'] = prepare_scope(snapshot_path, sast_snapshot_path, Path(scope_file))
            sast_counts = manifest['sast_scope']['language_files']
        else:
            manifest['sast_scope'] = dict(configured=False, files_in_scope=manifest['snapshot']['files'],
                language_files=sast_counts, excluded_files_total=0)
        requested_language = os.environ.get('LANGUAGE_PROFILE', 'auto')
        languages = select_languages(sast_counts, requested_language)
        manifest['language_profile'] = requested_language
        manifest['rule_catalog_version'] = load_catalog()['version']
        manifest['languages'] = languages
        java_profile = os.environ.get('JAVA_SECURITY_PROFILE', 'standard')
        security_profile = os.environ.get('SECURITY_PROFILE')
        manifest['rule_profiles'] = {name: rule_profile(name, java_profile, security_profile) for name in languages}
        manifest['java_security_profile'] = rule_profile('java', java_profile, security_profile)
        manifest['rule_files_sha256'] = rule_digests(languages)
        manifest['rule_source'] = dict({k: lock_data()[k] for k in ('repository', 'commit', 'selection')}, patches=lock_data().get('patches', []))
        manifest['rules_sha256'] = hashlib.sha256(json.dumps(manifest['rule_files_sha256'], sort_keys=True).encode()).hexdigest()
        manifest['status'] = 'scanning'
        atomic_json(folder / 'run.json', manifest)
        info = subprocess.run(['docker', 'info'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30)
        if info.returncode:
            raise ValueError('Docker недоступен: запустите Docker Desktop и проверьте права')
        env = dict(os.environ, SOURCE_DIR=str(snapshot_path), REPORTS_DIR=str(folder),
                   LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()), SCAN_LANGUAGES=json.dumps(languages),
                   SOURCE_LANGUAGE_FILES=json.dumps(manifest['snapshot']['language_files']))
        if 'trivy' in selected:
            cache = compose('run', '--rm', '-T', '--no-deps', 'trivy-cache-init', env=env, timeout=120, capture=False)
            if cache.returncode:
                raise ValueError('Не удалось подготовить права кеша Trivy')
        advance_phase('scanning')
        bytecode_dir = os.environ.get('JAVA_BYTECODE_DIR', '')
        if bytecode_dir:
            selected = (*selected, 'findsecbugs')
        def task(name):
            if name == 'findsecbugs':
                return run_bytecode(folder, manifest['git']['commit'], Path(bytecode_dir),
                    Path(os.environ.get('FINDSECBUGS_TOOL_ZIP',
                        str(ROOT / 'reports/tool-cache/findsecbugs-cli-1.14.0.zip'))), timeout)
            scanner_env = dict(env, SOURCE_DIR=str(sast_snapshot_path)) if name == 'semgrep' and sast_snapshot_path else env
            return run_one(name, scanner_env, folder, run_id, timeout)
        with ThreadPoolExecutor(max_workers=len(selected) if mode == 'parallel' else 1) as pool:
            statuses = dict(zip(selected, pool.map(task, selected)))
        # Consume artifacts only; never invoke caller Maven/Gradle scripts.
        if not bytecode_dir:
            statuses['findsecbugs'] = dict(status='not_configured' if manifest['snapshot']['language_files'].get('java') else 'not_applicable',
                                         reason='no_java_build_artifacts', findings=None)
        advance_phase('snapshot_cleanup')
        failed = any(statuses[name]['status'] != 'complete' for name in selected)
        if profile == 'fast':
            statuses['trivy'] = dict(status='skipped_profile', reason='fast profile; SCA requires full scan')
        if statuses['semgrep']['status'] == 'complete':
            manifest['finding_file_sha256'] = capture_file_hashes(snapshot_path,
                json.loads((folder / 'semgrep.json').read_text()))
        if statuses['semgrep']['status'] == 'complete':
            manifest['sast_case_schema'] = 2
            manifest['sast_observations'] = capture_observations(snapshot_path, json.loads((folder / 'semgrep.json').read_text()))
        if statuses.get('gitleaks', {}).get('status') == 'complete':
            observations = manifest.get('sast_observations') or []
            manifest['secret_source_guard'] = observations[0]['source_guard'] if observations else capture_source_guard(snapshot_path)
        shutil.rmtree(snapshot_path)
        if sast_snapshot_path is not None:
            shutil.rmtree(sast_snapshot_path)
        manifest['snapshot']['retained'] = False
        advance_phase('reporting')
        manifest.update(scanners=statuses, status='failed' if failed else 'complete',
                        finished_at=datetime.now(timezone.utc).isoformat(),
                        seconds=round(monotonic() - started, 3))
        atomic_json(folder / 'run.json', manifest)
        failed |= bool(render(folder, folder / 'review.md', technical_failure=failed))
        failed |= bool(write_controls_report(folder))
        if failed:
            manifest['status'] = 'failed'
            atomic_json(folder / 'run.json', manifest)
            render(folder, folder / 'review.md', technical_failure=True)
        advance_phase('publication')
        publish(folder, reports)
        advance_phase(None)
        manifest.update(seconds=round(monotonic() - started, 6),
                        finished_at=datetime.now(timezone.utc).isoformat())
        # Final metadata flush is excluded from the measured primary publication.
        atomic_json(folder / 'run.json', manifest)
        atomic_json(reports / 'run.json', manifest)
        print(f"Время: {manifest['seconds']} с ({mode}). Отчёт: reports/review.md")
        return int(failed)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        failed_phase = active_phase
        advance_phase(None)
        # No raw scanner logs: they may contain source fragments or secrets.
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
        text = '# SecureCode\n\n**НЕ ПРОВЕРЕНО: технический сбой или неподходящий источник.**\n'
        (reports / 'review.md').write_text(text)
        if folder:
            manifest.update(status='failed', error_type=type(error).__name__,
                            failed_phase=failed_phase, phase_seconds=timings,
                            seconds=round(monotonic() - started, 6),
                            finished_at=datetime.now(timezone.utc).isoformat())
            atomic_json(folder / 'run.json', manifest)
            atomic_json(reports / 'run.json', manifest)
        print('Проверка не выполнена: ' + reason, file=sys.stderr)
        return 2
    finally:
        if sast_snapshot_path is not None and sast_snapshot_path.exists():
            shutil.rmtree(sast_snapshot_path, ignore_errors=True)
        if snapshot_path is not None and snapshot_path.exists():
            shutil.rmtree(snapshot_path, ignore_errors=True)
        lock.rmdir()


if __name__ == '__main__':
    raise SystemExit(run())
