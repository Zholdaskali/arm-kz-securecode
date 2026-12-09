"""Manage a loopback server pilot from a private root .env (no shell evaluation)."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
from urllib.parse import quote, unquote, urlsplit

from securecode.shared.paths import repository_root


def read_env(path):
    values = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or not re.fullmatch(r'[A-Z][A-Z0-9_]*', key) or key in values:
            raise ValueError(f'{path.name}: некорректный или повторный ключ, строка {number}')
        if value.startswith('"'):
            try:
                value = json.loads(value)
            except ValueError:
                raise ValueError(f'{key}: используйте одну строку или JSON-кавычки') from None
        elif value.startswith("'") and value.endswith("'"):
            value = value[1:-1].replace("\\'", "'")
        if not isinstance(value, str) or any(c in value for c in '\r\n\x00'):
            raise ValueError(f'{key}: требуется однострочное значение')
        values[key] = value
    return values


def private_write(path, content):
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError('Символические ссылки для приватных настроек запрещены')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(path.name + '.tmp')
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def env_text(values):
    # Compose dotenv single quotes preserve dollar signs literally.
    return ''.join(key + "='" + value.replace("'", "\\'") + "'\n" for key, value in values.items())


def initialize(root):
    path = root / '.env'
    if path.exists():
        print('.env уже существует; сохранён без изменений.')
        return
    state = root / 'infra/defectdojo/.state'
    old = {}
    if state.exists():
        for name in ('dojo.env', 'postgres.env', 'admin.env', 'admin-password'):
            if not (state / name).is_file():
                raise ValueError('Неполная существующая конфигурация Dojo; восстановите .state из резервной копии')
        dojo = read_env(state / 'dojo.env')
        postgres = read_env(state / 'postgres.env')
        admin = read_env(state / 'admin.env')
        old = {'POSTGRES_PASSWORD': postgres['POSTGRES_PASSWORD'],
               'DOJO_ADMIN_PASSWORD': admin['DD_ADMIN_PASSWORD'],
               'DOJO_ADMIN_USER': admin['DD_ADMIN_USER'], 'DOJO_ADMIN_MAIL': admin['DD_ADMIN_MAIL'],
               'DOJO_SECRET_KEY': dojo['DD_SECRET_KEY'], 'DOJO_AES_KEY': dojo['DD_CREDENTIAL_AES_256_KEY']}
        if unquote(urlsplit(dojo['DD_DATABASE_URL']).password or '') != old['POSTGRES_PASSWORD']:
            raise ValueError('Пароли БД в существующей конфигурации не совпадают')
    git_password = root / 'lab/local-gitlab/.state/root-password'
    values = {'DEPLOY_GITLAB': 'true', 'SERVER_RESTART': 'unless-stopped', 'DOJO_PORT': '8088', 'GITLAB_PORT': '8929',
              'POSTGRES_PASSWORD': secrets.token_urlsafe(32), 'DOJO_ADMIN_USER': 'admin',
              'DOJO_ADMIN_PASSWORD': secrets.token_urlsafe(32), 'DOJO_ADMIN_MAIL': 'admin@localhost',
              'DOJO_SECRET_KEY': secrets.token_urlsafe(48), 'DOJO_AES_KEY': secrets.token_hex(16),
              'GITLAB_ROOT_PASSWORD': git_password.read_text().strip() if git_password.exists() else secrets.token_urlsafe(32),
              'SOURCE_DIR': './examples/java-demo', 'SCAN_MODE': 'parallel', 'SCAN_PROFILE': 'full',
              'LANGUAGE_PROFILE': 'auto'}
    values.update(old)
    # Plain generated values are Compose compatible; existing special secrets are quoted.
    content = '# Private server configuration. Never commit or copy into an image.\n'
    content += ''.join(f'{key}={value}\n' if re.fullmatch(r'[\w./@:-]+', value) else env_text({key: value})
                       for key, value in values.items())
    private_write(path, content)
    print('Создан .env с правами 600. Существующие секреты сохранены, значения не выводятся.')


def configure(root):
    path = root / '.env'
    if path.is_symlink():
        raise ValueError('.env не должен быть символической ссылкой')
    v = read_env(path)
    required = ('POSTGRES_PASSWORD', 'DOJO_ADMIN_USER', 'DOJO_ADMIN_PASSWORD', 'DOJO_ADMIN_MAIL',
                'DOJO_SECRET_KEY', 'DOJO_AES_KEY', 'GITLAB_ROOT_PASSWORD')
    for key in required:
        if not v.get(key):
            raise ValueError(f'{key}: заполните в .env (server.py init создаёт готовый файл)')
    for key, default in (('DOJO_PORT', '8088'), ('GITLAB_PORT', '8929')):
        port = v.setdefault(key, default)
        if not port.isdigit() or not 1024 <= int(port) <= 65535:
            raise ValueError(f'{key}: требуется порт 1024–65535')
    if v['DOJO_PORT'] == v['GITLAB_PORT']:
        raise ValueError('Порты Dojo и GitLab должны отличаться')
    if v.get('DEPLOY_GITLAB', 'true') not in ('true', 'false'):
        raise ValueError('DEPLOY_GITLAB: true или false')
    if v.get('SERVER_RESTART', 'unless-stopped') not in ('no', 'unless-stopped', 'always'):
        raise ValueError('SERVER_RESTART: no, unless-stopped или always')
    if not re.fullmatch(r'[0-9a-fA-F]{32}', v['DOJO_AES_KEY']):
        raise ValueError('DOJO_AES_KEY: нужны 32 шестнадцатеричных символа')
    state = root / 'infra/defectdojo/.state'
    # Validate every immutable setting before writing anything. No implicit DB/password rotation.
    expected = {'postgres.env': {'POSTGRES_PASSWORD': v['POSTGRES_PASSWORD']},
                'admin.env': {'DD_ADMIN_USER': v['DOJO_ADMIN_USER'], 'DD_ADMIN_PASSWORD': v['DOJO_ADMIN_PASSWORD']},
                'dojo.env': {'DD_SECRET_KEY': v['DOJO_SECRET_KEY'], 'DD_CREDENTIAL_AES_256_KEY': v['DOJO_AES_KEY']}}
    names = {'POSTGRES_PASSWORD': 'POSTGRES_PASSWORD', 'DD_ADMIN_USER': 'DOJO_ADMIN_USER',
             'DD_ADMIN_PASSWORD': 'DOJO_ADMIN_PASSWORD', 'DD_SECRET_KEY': 'DOJO_SECRET_KEY',
             'DD_CREDENTIAL_AES_256_KEY': 'DOJO_AES_KEY'}
    if state.exists() and any((state / name).exists() for name in expected):
        if not all((state / name).is_file() for name in (*expected, 'admin-password')):
            raise ValueError('Неполная конфигурация Dojo; автоматическая перезапись запрещена')
        for name, settings in expected.items():
            existing = read_env(state / name)
            for key, value in settings.items():
                if existing.get(key) != value:
                    raise ValueError(f'{names[key]}: ротация существующего секрета требует отдельной процедуры; файл не изменён')
    git_password = root / 'lab/local-gitlab/.state/root-password'
    if git_password.exists() and git_password.read_text().strip() != v['GITLAB_ROOT_PASSWORD']:
        raise ValueError('GITLAB_ROOT_PASSWORD: нельзя сменить пароль существующего GitLab редактированием .env')
    files = {
        'postgres.env': {'PGDATA': '/var/lib/postgresql/data', 'POSTGRES_DB': 'defectdojo',
                         'POSTGRES_USER': 'defectdojo', 'POSTGRES_PASSWORD': v['POSTGRES_PASSWORD']},
        'admin.env': {'DD_ADMIN_USER': v['DOJO_ADMIN_USER'], 'DD_ADMIN_PASSWORD': v['DOJO_ADMIN_PASSWORD'],
                      'DD_ADMIN_MAIL': v['DOJO_ADMIN_MAIL'], 'DD_INITIALIZE': 'true'},
        'dojo.env': {'DD_DATABASE_URL': f"postgresql://defectdojo:{quote(v['POSTGRES_PASSWORD'], safe='')}@postgres:5432/defectdojo",
                     'DD_SECRET_KEY': v['DOJO_SECRET_KEY'], 'DD_CREDENTIAL_AES_256_KEY': v['DOJO_AES_KEY'],
                     'DD_CELERY_BROKER_URL': 'redis://valkey:6379/0', 'DD_CACHE_URL': 'redis://valkey:6379/1',
                     'DD_DEBUG': 'False', 'DD_ALLOWED_HOSTS': '127.0.0.1,localhost,uwsgi,nginx',
                     'DD_CSRF_TRUSTED_ORIGINS': f"http://127.0.0.1:{v['DOJO_PORT']}",
                     'DD_DJANGO_METRICS_ENABLED': 'False', 'DD_DATABASE_READINESS_TIMEOUT': '60'},
    }
    for name, values in files.items():
        private_write(state / name, env_text(values))
    private_write(state / 'admin-password', v['DOJO_ADMIN_PASSWORD'])
    private_write(git_password, v['GITLAB_ROOT_PASSWORD'])
    path.chmod(0o600)
    return v


def main():
    parser = argparse.ArgumentParser(description='Серверный пилот из .env: секреты не выводятся.')
    parser.add_argument('command', choices=('init', 'check', 'up', 'status', 'stop', 'scan', 'provision'))
    args = parser.parse_args()
    root = repository_root()
    if args.command == 'init':
        initialize(root)
        return
    v = configure(root)
    # Only non-secret Compose knobs enter the process environment.
    env = dict(os.environ, DOJO_PORT=v['DOJO_PORT'], GITLAB_PORT=v['GITLAB_PORT'],
               SERVER_RESTART=v.get('SERVER_RESTART', 'unless-stopped'))
    if args.command == 'provision':
        from securecode.integrations.defectdojo import setup_dojo
        os.environ.update({key: env[key] for key in ('DOJO_PORT', 'GITLAB_PORT', 'SERVER_RESTART')})
        setup_dojo.provision()
        print('CI-токен сохранён в infra/defectdojo/.state/ci-token (600).')
        return
    if args.command == 'scan':
        keys = ('SOURCE_DIR', 'SCAN_MODE', 'SCAN_PROFILE', 'LANGUAGE_PROFILE', 'LOCAL_UID', 'LOCAL_GID')
        env.update({key: v[key] for key in keys if key in v})
        subprocess.run(['bash', str(root / 'scripts/scan.sh')], cwd=root, env=env, check=True)
        return
    folders = ['infra/defectdojo']
    if v.get('DEPLOY_GITLAB', 'true') == 'true':
        folders.append('lab/local-gitlab')
    command = {'check': ['config', '--quiet'], 'up': ['up', '-d'], 'status': ['ps', '-a'], 'stop': ['stop']}[args.command]
    for folder in folders:
        subprocess.run(['docker', 'compose', '--env-file', str(root / '.env'), '-f',
                        str(root / folder / 'compose.yaml'), *command], cwd=root, env=env, check=True)
    if args.command == 'up':
        print(f"Dojo: http://127.0.0.1:{v['DOJO_PORT']} ; первая инициализация занимает несколько минут.")
        print('Для создания CI-токена после готовности: python3 scripts/server.py provision')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError):
        # Validation errors identify a key, never include its value or subprocess environments.
        import sys
        error = sys.exc_info()[1]
        if isinstance(error, ValueError):
            print(str(error), file=sys.stderr)
        else:
            print('Не удалось прочитать/записать настройки или запустить команду; проверьте файлы и права.', file=sys.stderr)
        raise SystemExit(1)
