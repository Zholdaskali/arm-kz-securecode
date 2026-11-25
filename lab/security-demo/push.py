"""Commit application edits to a local demo feature branch and open an MR into protected main."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import re
import uuid
from datetime import datetime
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'lab/security-demo/application'
STATE = ROOT / 'lab/local-gitlab/.state'


def git(repo, *args, capture=False, env=None):
    result = subprocess.run(['git', '-C', str(repo), *args], check=True,
                            capture_output=capture, text=True, env=env)
    return result.stdout.strip() if capture else None


def plan(source, destination):
    source = source.resolve()
    destination = destination.resolve()
    changes = []
    for item in sorted(source.rglob('*')):
        relative = item.relative_to(source)
        if any(part in {'.git', '__pycache__', 'target', '.securecode-reports'} for part in relative.parts):
            continue
        if item.is_symlink():
            raise ValueError('Symlink is not allowed: ' + str(relative))
        if not item.is_file():
            continue
        target = destination / relative
        if target.is_symlink() or any(p.is_symlink() for p in target.parents if p != destination and destination in p.parents):
            raise ValueError('Destination symlink is not allowed')
        if not target.exists() or target.read_bytes() != item.read_bytes():
            changes.append((item, target))
    return changes


def validate_branch(name):
    if not re.fullmatch(r'demo/[a-zA-Z0-9][a-zA-Z0-9/_-]{0,100}',name):
        raise ValueError('Use a demo/... feature branch; main is protected')
    return name


def push_args(url, branch):
    return ['-c', 'credential.helper=', 'push', url, 'HEAD:refs/heads/' + validate_branch(branch)]


def merge_request(project_id, branch, title):
    sys.path.insert(0,str(STATE.parent))
    from provision import api
    endpoint=f'projects/{project_id}/merge_requests'
    from urllib.error import HTTPError
    import time
    for attempt in range(3):
        matches=api('GET',endpoint+'?state=opened&source_branch='+quote(branch,safe='')+'&target_branch=main')
        if len(matches)>1:raise ValueError('Ambiguous open merge requests')
        if matches:return matches[0]
        try:
            return api('POST',endpoint,dict(source_branch=branch,target_branch='main',title=title,remove_source_branch=True))
        except HTTPError as error:
            if error.code not in (400,409) or attempt==2:raise
            time.sleep(1)



def base_relation(repo):
    if git(repo,'rev-parse','HEAD',capture=True)==git(repo,'rev-parse','FETCH_HEAD',capture=True):
        return 'equal'
    def ancestor(a,b):
        result=subprocess.run(['git','-C',str(repo),'merge-base','--is-ancestor',a,b])
        if result.returncode not in (0,1):result.check_returncode()
        return result.returncode==0
    if ancestor('FETCH_HEAD','HEAD'):return 'ahead'
    if ancestor('HEAD','FETCH_HEAD'):return 'behind'
    return 'diverged'


def show_mr(url, open_browser=True):
    print('Merge request:',url,flush=True)
    if open_browser:
        import webbrowser
        try:
            opened=webbrowser.open(url,new=2)
        except (OSError,webbrowser.Error):
            opened=False
        if not opened:
            print('Browser unavailable; open the link above manually.')


def main():
    parser = argparse.ArgumentParser(description='Commit demo changes to a feature branch and open a merge request into main')
    parser.add_argument('-m', '--message', default='Update security demo application')
    parser.add_argument('--dry-run', action='store_true', help='Показать файлы без изменений, коммита и push')
    parser.add_argument('--branch', help='Existing or new demo/... feature branch')
    parser.add_argument('--no-open', action='store_true', help='Print MR link without opening the browser')
    args = parser.parse_args()
    if not args.message.strip():
        raise ValueError('Укажите непустое сообщение коммита')
    state = json.loads((STATE / 'controlled-demo.json').read_text())
    repo = Path(state['path']).resolve()
    expected = (STATE / 'controlled-java-demo').resolve()
    url = 'http://127.0.0.1:8929/root/securecode-security-demo.git'
    if repo != expected or state['url'].rstrip('/') != url[:-4] or state['project_id'] != 4:
        raise ValueError('Неожиданная привязка демо-проекта; операция остановлена')
    if Path(git(repo, 'rev-parse', '--show-toplevel', capture=True)).resolve() != repo:
        raise ValueError('Не найден отдельный Git-репозиторий демо')
    current_branch = git(repo, 'branch', '--show-current', capture=True)
    if current_branch != 'main':validate_branch(current_branch)
    branch = validate_branch(args.branch) if args.branch else (current_branch if current_branch != 'main' else 'demo/update-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6])
    if git(repo, 'status', '--porcelain', capture=True):
        raise ValueError('В checkout демо уже есть изменения. Сначала разберите их; автоматический commit остановлен')
    changes = plan(SOURCE, repo)
    for source, target in changes:
        print('Изменён:', target.relative_to(repo), flush=True)
    if args.dry_run:
        print('Dry run:', branch, '-> MR -> main; files:', len(changes))
        return
    env = dict(os.environ, GIT_ASKPASS=str(STATE / 'askpass.py'), GIT_TERMINAL_PROMPT='0',
               LAB_TOKEN_FILE=str(STATE / 'api-token'))
    if not (STATE / 'api-token').is_file() or not (STATE / 'askpass.py').is_file():
        raise ValueError('Нет настроенной авторизации локального GitLab')
    # Fetch first; never force-push or silently merge somebody else's changes.
    git(repo, '-c', 'credential.helper=', 'fetch', url, 'main', env=env)
    relation = base_relation(repo)
    if relation == 'diverged':
        raise ValueError('Local branch diverges from main; review/rebase it manually. No commits changed.')
    if relation == 'behind':
        # Previous MR merged: preserve its branch and start a new one from remote main.
        if args.branch and branch == current_branch:
            raise ValueError('Previous branch is already in main. Choose a new --branch demo/...')
        if not args.branch:
            branch = 'demo/update-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6]
        git(repo, 'checkout', '-b', branch, 'FETCH_HEAD')
    elif branch != current_branch:
        git(repo, 'checkout', '-b', branch)
    # Recalculate after switching to the updated base.
    changes = plan(SOURCE, repo)
    if changes:
        for source, target in changes:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
        git(repo, 'add', '--', *[str(target.relative_to(repo)) for _, target in changes])
        git(repo, 'commit', '-m', args.message, '-m',
            'Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>')
    else:
        print('Новых изменений нет; отправляю HEAD, если есть ранее неотправленный коммит.')
    if git(repo, 'rev-parse', 'HEAD', capture=True) == git(repo, 'rev-parse', 'FETCH_HEAD', capture=True):
        print('No new commits; merge request not created.')
        return
    git(repo, *push_args(url,branch), env=env)
    mr = merge_request(state['project_id'], branch, args.message)
    show_mr(mr['web_url'],not args.no_open)
    print('GitLab:', state['url'] + '/-/pipelines')
    print('Коммит:', git(repo, 'rev-parse', '--short', 'HEAD', capture=True))
    print('Файлы, удалённые из application, автоматически не удаляются из checkout демо.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit('Push демо остановлен: ' + str(error))
