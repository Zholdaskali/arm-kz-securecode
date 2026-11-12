"""Open a local-only MR to exercise the fast profile without merging it."""
import json
import subprocess
from provision import STATE, api, push, run


def main():
    pid = json.loads((STATE / 'projects.json').read_text())['application']
    branch = 'lab/mr-smoke'
    existing = api('GET', f'projects/{pid}/merge_requests?state=opened')
    mr = next((m for m in existing if m['source_branch'] == branch), None)
    if mr is None:
        app = STATE / 'django-lab'
        run(['git', 'checkout', '-b', branch, 'main'], cwd=app)
        with (app / 'securecode_lab_cases/README.md').open('a') as out:
            out.write('\nMR smoke test: verify the fast profile on the entire checkout.\n')
        run(['git', 'add', 'securecode_lab_cases/README.md'], cwd=app)
        run(['git', '-c', 'user.name=SecureCode Lab', '-c', 'user.email=lab@localhost',
             'commit', '-qm', 'Exercise fast security scan before merge'], cwd=app)
        push(app, 'django-security-lab', branch)
        run(['git', 'checkout', 'main'], cwd=app)
        mr = api('POST', f'projects/{pid}/merge_requests', {'source_branch': branch,
            'target_branch': 'main', 'title': 'Lab: verify fast SecureCode checks before merge',
            'remove_source_branch': False})
    print(mr['web_url'])


if __name__ == '__main__':
    main()
