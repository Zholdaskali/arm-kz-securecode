"""Small command entry point for the existing, local-only GitLab demo."""
import argparse
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error

from provision import HERE, ROOT, STATE, URL, api, push


def git(path, *args):
    return subprocess.check_output(['git', *args], cwd=path)


def application():
    if not (STATE / 'projects.json').exists():
        raise RuntimeError('Стенд не настроен. Выполните команду setup.')
    return int(json.loads((STATE / 'projects.json').read_text())['application'])


def ensure_idle(project):
    # Includes pending/manual/scheduled jobs, which may still start later.
    for status in ('running', 'pending', 'created', 'preparing', 'waiting_for_resource', 'manual', 'scheduled'):
        if api('GET', f'projects/{project}/pipelines?status={status}&per_page=1'):
            raise RuntimeError('Есть незавершённый pipeline. Дождитесь его или отмените в GitLab.')
    if (STATE / 'tool/reports/.scan-lock').exists():
        raise RuntimeError('Снимок занят: reports/.scan-lock. Проверьте текущий scan.')


def sync_snapshot(root, tool):
    """Export HEAD only; retain the lab Git history and private ignored reports."""
    if git(tool, 'diff', '--name-only', 'HEAD').strip():
        raise RuntimeError('В снимке есть локальные изменения; сначала сохраните их отдельно.')
    untracked = git(tool, 'ls-files', '--others', '--exclude-standard', '-z').decode().split('\0')
    if any(p and not p.startswith(('reports/', '__pycache__/', 'lab/local-gitlab/.state/')) for p in untracked):
        raise RuntimeError('В снимке есть незакоммиченные файлы; сначала сохраните их отдельно.')
    sha = git(root, 'rev-parse', 'HEAD').decode().strip()
    marker_path = tool / '.securecode-source.json'
    if marker_path.is_file() and not marker_path.is_symlink():
        saved = json.loads(marker_path.read_text())
        if saved.get('source_commit') == sha:
            # Keep tested, committed local integration updates until the source HEAD changes.
            return sha
    archive = git(root, 'archive', sha)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        members = tar.getmembers()
        for member in members:
            path = Path(member.name)
            if path.is_absolute() or '..' in path.parts or '.git' in path.parts or not (member.isfile() or member.isdir()):
                raise RuntimeError('Недопустимый путь в Git archive.')
            if any((tool / Path(*path.parts[:i])).is_symlink() for i in range(1, len(path.parts) + 1)):
                raise RuntimeError('Снимок содержит символическую ссылку; обновление остановлено.')
        files = {m.name for m in members if m.isfile()}
        old = set(filter(None, git(tool, 'ls-files', '-z').decode().split('\0')))
        marker = '.securecode-source.json'
        for name in old - files - {marker}:
            (tool / name).unlink(missing_ok=True)
        for member in members:
            dest = tool / member.name
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, dest.open('wb') as out:
                    shutil.copyfileobj(src, out)
                dest.chmod(member.mode & 0o777)
    (tool / marker).write_text(json.dumps({'source_commit': sha}) + '\n')
    # Explicit path list: never git add . (private reports/state must stay private).
    paths = sorted(files | old | {marker})
    subprocess.run(['git', 'add', '-A', '--pathspec-from-file=-', '--pathspec-file-nul'],
                   input='\0'.join(paths).encode() + b'\0', cwd=tool, check=True)
    if git(tool, 'diff', '--cached', '--name-only').strip():
        subprocess.run(['git', '-c', 'user.name=SecureCode Lab', '-c', 'user.email=lab@localhost',
                        '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Update trusted scanner: ' + sha],
                       cwd=tool, check=True)
    return sha


def sync():
    ensure_idle(application())
    sha = sync_snapshot(ROOT, STATE / 'tool')
    push(STATE / 'tool', 'securecode')
    print('SecureCode из commit:', sha)
    if git(ROOT, 'status', '--porcelain').strip():
        print('Есть локальные изменения: в демонстрацию вошёл только последний commit.')
    return sha


def launch(mr=False):
    project = application()
    sha = sync()
    if mr:
        opened = api('GET', f'projects/{project}/merge_requests?state=opened')
        item = next((x for x in opened if x['source_branch'] == 'lab/mr-smoke'), None)
        if item is None:
            subprocess.run([sys.executable, str(HERE / 'smoke_mr.py')], check=True)
            opened = api('GET', f'projects/{project}/merge_requests?state=opened')
            item = next(x for x in opened if x['source_branch'] == 'lab/mr-smoke')
            # New MR already creates its pipeline. Do not launch a duplicate.
            for _ in range(15):
                details = api('GET', f'projects/{project}/merge_requests/{item["iid"]}')
                pipeline = details.get('head_pipeline')
                if pipeline:
                    break
                time.sleep(2)
            else:
                raise RuntimeError('MR создан; pipeline ещё не появился. Проверьте его страницу в GitLab.')
        else:
            pipeline = api('POST', f'projects/{project}/merge_requests/{item["iid"]}/pipelines')
    else:
        pipeline = api('POST', f'projects/{project}/pipeline', {'ref': 'main'})
    receipt = {'project': project, 'pipeline': pipeline['id'], 'source_commit': sha}
    target = STATE / 'demo-last-run.json'
    temporary = target.with_suffix('.tmp')
    temporary.write_text(json.dumps(receipt) + '\n')
    temporary.chmod(0o600)
    temporary.replace(target)
    print('Новый pipeline:', pipeline['web_url'])
    print('Результаты: python3 lab/local-gitlab/manage.py results')


def results():
    receipt = STATE / 'demo-last-run.json'
    if not receipt.exists():
        raise RuntimeError('Сначала запустите demo или mr через manage.py.')
    saved = json.loads(receipt.read_text())
    base = f'projects/{int(saved["project"])}'
    pipeline = api('GET', base + f'/pipelines/{int(saved["pipeline"])}')
    print(f'Pipeline #{pipeline["id"]}: {pipeline["status"]}\n{pipeline["web_url"]}')
    if pipeline['status'] not in ('success', 'failed', 'canceled', 'skipped'):
        print('Проверка ещё не завершена. Повторите results позднее.')
        return
    for job in api('GET', base + f'/pipelines/{pipeline["id"]}/jobs?per_page=100'):
        if job['name'] == 'securecode':
            print(f'Job: {job["status"]}\n{job["web_url"]}')
            if job.get('artifacts_file', {}).get('filename'):
                print('Отчёты: ' + job['web_url'] + '/artifacts/browse/.securecode-reports/')
            else:
                print('Артефактов нет: откройте лог job для причины ошибки.')
    print('Зелёный report-mode pipeline не означает отсутствие уязвимостей. Читайте traps.md и review.md.')


def compose(*args):
    subprocess.run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'), *args], check=True)


def start():
    application()
    if not (STATE / 'gitlab-runner').exists():
        raise RuntimeError('Runner отсутствует. Выполните setup.')
    compose('up', '-d', '--pull', 'never')
    for _ in range(120):
        ready = subprocess.run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'),
            'exec', '-T', 'gitlab', 'curl', '--fail', '--silent', '--max-time', '5',
            'http://127.0.0.1:8929/-/readiness'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if ready.returncode == 0:
            subprocess.run([sys.executable, str(HERE / 'provision.py')], check=True)
            return
        print('GitLab запускается, ожидаю readiness…', flush=True)
        time.sleep(10)
    raise RuntimeError('GitLab не стал готов за 20 минут. Проверьте docker compose logs.')


def stop():
    ensure_idle(application())
    pidfile = STATE / 'runner.pid'
    if pidfile.exists():
        pid = int(pidfile.read_text().strip())
        if pid <= 1:
            raise RuntimeError('Недопустимый PID runner; остановка отменена.')
        command = subprocess.run(['ps', '-p', str(pid), '-o', 'command='], capture_output=True, text=True)
        if command.returncode == 0:
            expected = str(STATE / 'gitlab-runner') + ' run --config ' + str(STATE / 'runner.toml')
            if not command.stdout.strip().startswith(expected):
                raise RuntimeError('PID принадлежит другому процессу; остановка отменена.')
            os.kill(pid, 15)
        pidfile.unlink()
    compose('stop')
    print('Стенд остановлен. Данные и отчёты сохранены.')


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='Локальная демонстрация SecureCode. setup → demo → results → stop')
    parser.add_argument('command', nargs='?', choices=['setup', 'start', 'status', 'sync', 'demo', 'mr', 'results', 'test', 'stop'])
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if (STATE / 'controlled-demo.json').exists() and args.command != 'test':
            commands={'start':'start','demo':'scan','results':'results','status':'results','stop':'stop'}
            if args.command not in commands:
                raise RuntimeError('Активна новая демонстрация. Используйте python3 lab/security-demo/manage.py start|scan|results|stop; старое развёртывание Django отключено.')
            subprocess.run([sys.executable,str(ROOT/'lab/security-demo/manage.py'),commands[args.command]],check=True)
            return 0
        if args.command == 'setup':
            print('Первичная настройка: загружает GitLab, Runner и исходники Django. Зависимости Django не устанавливаются.', flush=True)
            subprocess.run([sys.executable, str(HERE / 'setup.py')], check=True)
        elif args.command == 'status':
            compose('ps')
            project = application()
            print(URL + '/root/django-security-lab')
            for p in api('GET', f'projects/{project}/pipelines?per_page=3'):
                print(f'#{p["id"]}: {p["status"]} {p["web_url"]}')
        elif args.command == 'test':
            subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-v'], cwd=ROOT, check=True)
        elif args.command in ('demo', 'mr'):
            launch(mr=args.command == 'mr')
        else:
            {'start': start, 'sync': sync, 'results': results, 'stop': stop}[args.command]()
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError, urllib.error.URLError) as exc:
        # Do not dump HTTP bodies, credentials, environment or runner configuration.
        print('Ошибка: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
