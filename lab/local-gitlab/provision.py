"""Provision private projects and a host shell runner on the loopback-only lab."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
STATE = HERE / '.state'
URL = 'http://127.0.0.1:8929'


def run(args, **kw):
    return subprocess.run(args, check=True, **kw)


def api(method, path, payload=None):
    request = urllib.request.Request(URL + '/api/v4/' + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={'PRIVATE-TOKEN': (STATE / 'api-token').read_text().strip(),
                 'Content-Type': 'application/json'}, method=method)
    with urllib.request.urlopen(request, timeout=60) as response:
        return None if response.status == 204 else json.load(response)


def protect_main(project_id):
    path = f'projects/{project_id}/protected_branches'
    protected = next((x for x in api('GET', path) if x['name'] == 'main'), None)
    if protected and all(x['access_level'] == 0 for x in protected['push_access_levels']):
        return
    # CE ignores granular PATCH access-level arrays (a paid feature).
    # Recreate the local lab rule using Free-tier scalar access levels.
    if protected:
        api('DELETE', path + '/main')
    updated = api('POST', path, {'name': 'main', 'push_access_level': 0,
        'merge_access_level': 40, 'allow_force_push': False})
    if not updated['push_access_levels'] or any(x['access_level'] != 0 for x in updated['push_access_levels']):
        raise RuntimeError('GitLab main push protection was not applied')


def project(name):
    projects = api('GET', 'projects?owned=true&per_page=100')
    return next((p for p in projects if p['path'] == name), None) or api('POST', 'projects',
        {'name': name, 'path': name, 'visibility': 'private', 'initialize_with_readme': False,
         'only_allow_merge_if_pipeline_succeeds': True})


def push(path, project_id, branch='main'):
    env = dict(os.environ, GIT_ASKPASS=str(STATE / 'askpass.py'), GIT_TERMINAL_PROMPT='0',
               LAB_TOKEN_FILE=str(STATE / 'api-token'))
    run(['git', '-c', 'credential.helper=', 'push',
         URL + f'/root/{project_id}.git', 'HEAD:refs/heads/' + branch], cwd=path, env=env,
        stdout=subprocess.DEVNULL)


def main():
    os.umask(0o077)
    # Token is written inside the container, then copied privately; never printed.
    if not (STATE / 'api-token').exists():
        ruby = "u=User.find_by_username('root');t=u.personal_access_tokens.create!(name:'securecode-local-lab',scopes:['api'],expires_at:30.days.from_now);File.write('/tmp/securecode-lab-token',t.token);File.chmod(0600,'/tmp/securecode-lab-token')"
        run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'), 'exec', '-T', 'gitlab',
             'gitlab-rails', 'runner', ruby], stdout=subprocess.DEVNULL)
        result = run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'), 'exec', '-T',
                      'gitlab', 'cat', '/tmp/securecode-lab-token'], capture_output=True)
        (STATE / 'api-token').write_bytes(result.stdout)
        run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'), 'exec', '-T', 'gitlab',
             'rm', '-f', '/tmp/securecode-lab-token'])
    askpass = STATE / 'askpass.py'
    askpass.write_text('#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\nprint("oauth2" if "username" in sys.argv[1].lower() else Path(os.environ["LAB_TOKEN_FILE"]).read_text().strip())\n')
    askpass.chmod(0o700)
    tool = STATE / 'tool'
    if not tool.exists():
        shutil.copytree(ROOT, tool, ignore=shutil.ignore_patterns('.git', 'reports', '.state', '__pycache__'))
        (tool / 'reports').mkdir()
        run(['git', 'init', '-q', '-b', 'main'], cwd=tool)
        run(['git', 'add', '.'], cwd=tool)
        run(['git', '-c', 'user.name=SecureCode Lab', '-c', 'user.email=lab@localhost',
             'commit', '-qm', 'Local trusted scanner snapshot'], cwd=tool)
    scanner = project('securecode')
    push(tool, 'securecode')
    upstream = STATE / 'django'
    app = STATE / 'django-lab'
    provenance = {'url': 'https://github.com/django/django.git', 'branch': 'stable/5.2.x',
                  'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=upstream, text=True).strip()}
    if not app.exists():
        shutil.copytree(upstream, app, ignore=shutil.ignore_patterns('.git', 'securecode_lab_cases', '.gitlab-ci.yml'))
        run(['git', 'init', '-q', '-b', 'main'], cwd=app)
    committed = subprocess.run(['git', 'cat-file', '-e', 'HEAD:securecode_lab_cases/expected.json'],
                               cwd=app, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if not committed:
        from prepare_app import prepare
        prepare(app, tool)
        (app / 'securecode_lab_cases/upstream.json').write_text(json.dumps(provenance, indent=2))
        run(['git', 'add', '.'], cwd=app)
        run(['git', '-c', 'user.name=SecureCode Lab', '-c', 'user.email=lab@localhost',
             'commit', '-qm', 'Add inert SecureCode lab traps and local pipeline'], cwd=app)
    application = project('django-security-lab')
    api('PUT', 'application/settings', {'signup_enabled': False})
    config = STATE / 'runner.toml'
    if not config.exists():
        runner = api('POST', 'user/runners', {'runner_type': 'project_type',
            'project_id': application['id'], 'description': 'Local Mac trusted lab only',
            'tag_list': ['securecode-local'], 'run_untagged': False})
        (STATE / 'runner-registration.json').write_text(json.dumps(runner))
        def q(value): return json.dumps(str(value))
        config.write_text('concurrent = 1\ncheck_interval = 3\n\n[[runners]]\n'
            '  name = "securecode-local"\n  url = ' + q(URL) + '\n  token = ' + q(runner['token']) +
            '\n  executor = "shell"\n  shell = "bash"\n  builds_dir = ' + q(STATE / 'builds') +
            '\n  cache_dir = ' + q(STATE / 'cache') + '\n')
    pidfile = STATE / 'runner.pid'
    alive = False
    if pidfile.exists():
        try: os.kill(int(pidfile.read_text()), 0); alive = True
        except (ProcessLookupError, ValueError): pass
    if not alive:
        with (STATE / 'runner.log').open('ab') as log:
            process = subprocess.Popen([str(STATE / 'gitlab-runner'), 'run', '--config', str(config),
                '--working-directory', str(STATE)], stdout=log, stderr=log, start_new_session=True,
                env=dict(os.environ, PATH='/usr/local/bin:/opt/homebrew/bin:' + os.environ['PATH']))
        pidfile.write_text(str(process.pid))
    push(app, 'django-security-lab')
    protect_main(application['id'])
    schedules = api('GET', f"projects/{application['id']}/pipeline_schedules")
    if not schedules:
        api('POST', f"projects/{application['id']}/pipeline_schedules", {
            'description': 'Nightly full SecureCode lab', 'ref': 'main', 'cron': '17 3 * * *',
            'cron_timezone': 'Asia/Almaty', 'active': True})
    (STATE / 'projects.json').write_text(json.dumps({'scanner': scanner['id'],
        'application': application['id'], 'upstream': provenance}, indent=2))
    print('Local GitLab: ' + URL)
    print('Application: ' + application['web_url'])
    print('Runner registered; nightly full scan at 03:17 Asia/Almaty.')


if __name__ == '__main__':
    main()
