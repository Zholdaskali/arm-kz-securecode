"""Host-side lifecycle for isolated scanner runs; requires Python 3.9+."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

from render_report import render
from controls_report import write_report as write_controls_report
from language_profiles import PROFILES, language_of, select_languages, semgrep_arguments, coverage
from validate_reports import validate

ROOT = Path(__file__).resolve().parents[1]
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


def snapshot(source, destination, reports):
    if source == reports or reports in source.parents:
        raise ValueError('Нельзя сканировать каталог отчётов')
    def excluded(folder, names):
        return [name for name in names if name == '.git' or Path(folder) / name == reports]
    shutil.copytree(source, destination, symlinks=True, ignore=excluded)
    digest = hashlib.sha256()
    java = 0
    counts = {name: 0 for name in PROFILES}
    files = 0
    for path in sorted(destination.rglob('*')):
        if path.is_symlink():
            # Do not expose links to files outside the source snapshot.
            path.unlink()
            continue
        if path.is_file():
            relative = path.relative_to(destination).as_posix()
            digest.update(relative.encode() + b'\0')
            file_digest = hashlib.sha256()
            with path.open('rb') as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    file_digest.update(block)
            digest.update(file_digest.digest())
            files += 1
            java += int(path.suffix == '.java')
            language = language_of(relative)
            if language:
                counts[language] += 1
    if not files or not any(counts.values()):
        raise ValueError('В проекте нет поддерживаемых файлов Java/Python/JavaScript/TypeScript')
    return dict(sha256=digest.hexdigest(), files=files, java_files=java, language_files=counts,
                symlink_policy='excluded', git_history='excluded')


def git_state(source):
    def read(*args):
        result = subprocess.run(['git', '-C', str(source), *args], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10)
        return result.stdout.decode().strip() if result.returncode == 0 else None
    try:
        commit = read('rev-parse', 'HEAD')
        dirty = read('status', '--porcelain', '--untracked-files=normal') if commit else None
        return dict(commit=commit, dirty=bool(dirty) if dirty is not None else None)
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
            command += semgrep_arguments(languages)
        result = compose(*command, env=env, timeout=timeout, capture=False)
        status['exit_code'] = result.returncode
        if result.returncode not in ((0, 10) if name == 'gitleaks' else (0,)):
            return status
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
        print(f"{name}: {status['status']}" + (f" ({status['reason']})" if status['reason'] else ''), flush=True)
    return status


def publish(folder, reports):
    # Host-owned private copies also handle root-owned Trivy JSON on Linux.
    for name in ('semgrep.json', 'trivy.json', 'gitleaks.json', 'run.json', 'review.md', 'controls-kz.md', 'controls-kz.json'):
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
    manifest = {}
    try:
        # Old compatibility outputs must never be mistaken for this invocation.
        for name in ('semgrep.json', 'trivy.json', 'gitleaks.json', 'run.json', 'review.md', 'controls-kz.md', 'controls-kz.json'):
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
                        status='running', mode=mode, profile=profile, timeout_seconds=timeout)
        atomic_json(folder / 'run.json', manifest)
        configured = compose('config', '--format', 'json')
        if configured.returncode:
            raise ValueError('Некорректная конфигурация Docker Compose')
        config = json.loads(configured.stdout)
        source = source_from_config(config)
        manifest.update(source=str(source), git=git_state(source),
                        images={n: config['services'][n]['image'] for n in SCANNERS})
        snapshot_path = reports / 'snapshots' / run_id
        snapshot_path.parent.mkdir(mode=0o700, exist_ok=True)
        snapshot_path.parent.chmod(0o700)
        manifest['snapshot'] = snapshot(source, snapshot_path, reports)
        requested_language = os.environ.get('LANGUAGE_PROFILE', 'auto')
        languages = select_languages(manifest['snapshot']['language_files'], requested_language)
        manifest['language_profile'] = requested_language
        manifest['rule_catalog_version'] = json.loads((ROOT / 'rules/catalog.json').read_text())['version']
        manifest['languages'] = languages
        manifest['rule_files_sha256'] = {PROFILES[name]['rules']: hashlib.sha256(
            (ROOT / 'rules' / PROFILES[name]['rules']).read_bytes()).hexdigest() for name in languages}
        manifest['rules_sha256'] = hashlib.sha256(json.dumps(manifest['rule_files_sha256'], sort_keys=True).encode()).hexdigest()
        manifest['status'] = 'scanning'
        atomic_json(folder / 'run.json', manifest)
        info = subprocess.run(['docker', 'info'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30)
        if info.returncode:
            raise ValueError('Docker недоступен: запустите Docker Desktop и проверьте права')
        env = dict(os.environ, SOURCE_DIR=str(snapshot_path), REPORTS_DIR=str(folder),
                   LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()), SCAN_LANGUAGES=json.dumps(languages))
        if 'trivy' in selected:
            cache = compose('run', '--rm', '-T', '--no-deps', 'trivy-cache-init', env=env, timeout=120, capture=False)
            if cache.returncode:
                raise ValueError('Не удалось подготовить права кеша Trivy')
        def task(name):
            return run_one(name, env, folder, run_id, timeout)
        with ThreadPoolExecutor(max_workers=3 if mode == 'parallel' else 1) as pool:
            statuses = dict(zip(selected, pool.map(task, selected)))
        failed = any(s['status'] != 'complete' for s in statuses.values())
        if profile == 'fast':
            statuses['trivy'] = dict(status='skipped_profile', reason='fast profile; SCA requires full scan')
        shutil.rmtree(snapshot_path)
        manifest['snapshot']['retained'] = False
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
        publish(folder, reports)
        print(f"Время: {manifest['seconds']} с ({mode}). Отчёт: reports/review.md")
        return int(failed)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        # No raw scanner logs: they may contain source fragments or secrets.
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
        text = '# SecureCode\n\n**НЕ ПРОВЕРЕНО: технический сбой или неподходящий источник.**\n'
        (reports / 'review.md').write_text(text)
        if folder:
            manifest.update(status='failed', error_type=type(error).__name__,
                            finished_at=datetime.now(timezone.utc).isoformat())
            atomic_json(folder / 'run.json', manifest)
            atomic_json(reports / 'run.json', manifest)
        print('Проверка не выполнена: ' + reason, file=sys.stderr)
        return 2
    finally:
        if snapshot_path is not None and snapshot_path.exists():
            shutil.rmtree(snapshot_path, ignore_errors=True)
        lock.rmdir()


if __name__ == '__main__':
    raise SystemExit(run())
