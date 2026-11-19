"""First-time setup for the Mac ARM64 personal lab. No sudo or system services."""
import hashlib
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import time
import urllib.request
import urllib.error

HERE = Path(__file__).resolve().parent
STATE = HERE / '.state'
RUNNER_VERSION = '19.5.3'
DOWNLOAD = 'https://s3.dualstack.us-east-1.amazonaws.com/gitlab-runner-downloads/v' + RUNNER_VERSION


def main():
    os.umask(0o077)
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise SystemExit('This setup targets Mac ARM64; adapt Runner binary for other systems.')
    subprocess.run(['docker', 'info'], check=True, stdout=subprocess.DEVNULL)
    STATE.mkdir(exist_ok=True)
    STATE.chmod(0o700)
    password = STATE / 'root-password'
    if not password.exists():
        password.write_text(secrets.token_urlsafe(32))
    password.chmod(0o600)
    runner = STATE / 'gitlab-runner'
    with urllib.request.urlopen(DOWNLOAD + '/release.sha256', timeout=60) as response:
        manifest = response.read().decode()
    digest = next(x.split()[0] for x in manifest.splitlines()
                  if x.split()[-1] == 'binaries/gitlab-runner-darwin-arm64')
    if not runner.exists() or hashlib.sha256(runner.read_bytes()).hexdigest() != digest:
        print('Downloading official Runner ' + RUNNER_VERSION, flush=True)
        temporary = STATE / 'runner.download'
        with urllib.request.urlopen(DOWNLOAD + '/binaries/gitlab-runner-darwin-arm64', timeout=120) as response, temporary.open('wb') as output:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk: break
                output.write(chunk)
        if hashlib.sha256(temporary.read_bytes()).hexdigest() != digest:
            raise SystemExit('Runner checksum mismatch; refusing to execute.')
        temporary.replace(runner)
    runner.chmod(0o700)
    app = STATE / 'django'
    if not app.exists():
        subprocess.run(['git', 'clone', '--depth=1', '--branch', 'stable/5.2.x',
                        'https://github.com/django/django.git', str(app)], check=True)
    subprocess.run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'), 'up', '-d'], check=True)
    deadline = time.monotonic() + 1200
    while time.monotonic() < deadline:
        # Health endpoint is intentionally restricted to container loopback.
        ready = subprocess.run(['docker', 'compose', '-f', str(HERE / 'compose.yaml'),
            'exec', '-T', 'gitlab', 'curl', '--fail', '--silent', '--max-time', '5',
            'http://127.0.0.1:8929/-/readiness'], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        if ready.returncode == 0: break
        print('Waiting for GitLab migrations/readiness...', flush=True)
        time.sleep(10)
    else:
        raise SystemExit('GitLab not ready after 20 minutes; inspect container logs before retrying.')
    return subprocess.run([sys.executable, str(HERE / 'provision.py')]).returncode


if __name__ == '__main__':
    raise SystemExit(main())
