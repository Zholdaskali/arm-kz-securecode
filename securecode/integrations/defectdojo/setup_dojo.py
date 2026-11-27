"""Set up the loopback-only DefectDojo evaluation stack and scoped CI identity."""
from securecode.shared.paths import repository_root
import os
from pathlib import Path
import secrets
import subprocess
import time
import urllib.request
import urllib.error

ROOT = repository_root()
FOLDER = ROOT / 'infra/defectdojo'
STATE = FOLDER / '.state'


def compose(*args, **kwargs):
    return subprocess.run(['docker', 'compose', '-f', str(FOLDER / 'compose.yaml'), *args],
                          check=True, **kwargs)


def configure():
    os.umask(0o077)
    STATE.mkdir(exist_ok=True)
    STATE.chmod(0o700)
    if (STATE / 'dojo.env').exists():
        for name in ('postgres.env', 'admin.env', 'admin-password'):
            if not (STATE / name).exists():
                raise RuntimeError('Incomplete existing private configuration; refusing to regenerate credentials')
        return
    password, admin = secrets.token_urlsafe(24), secrets.token_urlsafe(32)
    files = {
        'postgres.env': f'PGDATA=/var/lib/postgresql/data\nPOSTGRES_DB=defectdojo\nPOSTGRES_USER=defectdojo\nPOSTGRES_PASSWORD={password}\n',
        'admin.env': f'DD_ADMIN_USER=admin\nDD_ADMIN_PASSWORD={admin}\nDD_ADMIN_MAIL=admin@localhost\nDD_INITIALIZE=true\n',
        'admin-password': admin,
        'dojo.env': f'DD_DATABASE_URL=postgresql://defectdojo:{password}@postgres:5432/defectdojo\nDD_SECRET_KEY={secrets.token_urlsafe(48)}\nDD_CREDENTIAL_AES_256_KEY={secrets.token_hex(16)}\nDD_CELERY_BROKER_URL=redis://valkey:6379/0\nDD_CACHE_URL=redis://valkey:6379/1\nDD_DEBUG=False\nDD_ALLOWED_HOSTS=127.0.0.1,localhost,uwsgi,nginx\nDD_CSRF_TRUSTED_ORIGINS=http://127.0.0.1:8088\nDD_DJANGO_METRICS_ENABLED=False\nDD_DATABASE_READINESS_TIMEOUT=60\n',
    }
    for name, content in files.items():
        path = STATE / name
        path.write_text(content)
        path.chmod(0o600)


def provision():
    # Native OSS authorized_users membership; no staff or superuser privilege for CI.
    script = """from django.contrib.auth import get_user_model
from dojo.models import Product_Type, Dojo_User
from rest_framework.authtoken.models import Token
from pathlib import Path
u,created=get_user_model().objects.get_or_create(username='securecode-ci',defaults={'is_active':True,'is_staff':False,'is_superuser':False})
if created:
 u.set_unusable_password();u.save()
p,_=Product_Type.objects.get_or_create(name='SecureCode',defaults={'description':'SecureCode registered projects'})
p.authorized_users.add(Dojo_User.objects.get(pk=u.pk))
t,_=Token.objects.get_or_create(user=u)
path=Path('/tmp/securecode-api-token');path.write_text(t.key);path.chmod(0o600)
"""
    compose('exec', '-T', 'uwsgi', 'python', 'manage.py', 'shell', '-c', script,
            stdout=subprocess.DEVNULL)
    result = compose('exec', '-T', 'uwsgi', 'cat', '/tmp/securecode-api-token', capture_output=True)
    token = STATE / 'ci-token'
    token.write_bytes(result.stdout)
    token.chmod(0o600)
    compose('exec', '-T', 'uwsgi', 'rm', '-f', '/tmp/securecode-api-token')


if __name__ == '__main__':
    configure()
    compose('up', '-d')
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen('http://127.0.0.1:8088/login', timeout=5) as response:
                if response.status == 200:
                    break
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        print('Waiting for DefectDojo...', flush=True)
        time.sleep(5)
    else:
        raise SystemExit('DefectDojo did not become ready; inspect private container logs.')
    provision()
    print('DefectDojo ready: http://127.0.0.1:8088 ; admin password and scoped CI token in infra/defectdojo/.state/')
