"""Local, allowlisted language profiles. JS and TS share a tested rule pack."""
from pathlib import Path

PROFILES = {
    'java': {'extensions': ('.java',), 'rules': 'java-security.yaml'},
    'python': {'extensions': ('.py',), 'rules': 'python-security.yaml'},
    'javascript': {'extensions': ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'rules': 'javascript-security.yaml'},
}


def language_of(path):
    path = Path(path)
    if any(part in ('.git', 'node_modules', '.venv', 'venv', '__pycache__', 'target', 'dist') for part in path.parts):
        return None
    suffix = path.suffix.lower()
    return next((name for name, config in PROFILES.items() if suffix in config['extensions']), None)


def select_languages(counts, requested):
    if requested == 'typescript':
        requested = 'javascript'
    if requested == 'auto':
        result = [name for name in PROFILES if counts.get(name, 0)]
    elif requested in PROFILES:
        if not counts.get(requested, 0):
            raise ValueError('Нет файлов выбранного языкового профиля')
        result = [requested]
    else:
        raise ValueError('LANGUAGE_PROFILE: auto, java, python или javascript (включает TypeScript)')
    if not result:
        raise ValueError('Нет поддерживаемых исходников Java/Python/JavaScript/TypeScript')
    return result


def semgrep_arguments(languages):
    if not languages or any(name not in PROFILES for name in languages):
        raise ValueError('Unknown language profile')
    args = ['scan', '--jobs', '2']
    for name in languages:
        args += ['--config', '/rules/' + PROFILES[name]['rules']]
    return args + ['--metrics=off', '--disable-version-check', '--strict', '--json',
                   '--output', '/reports/semgrep.json', '/src']


def coverage(data, languages):
    counts = {name: 0 for name in languages}
    for path in data['paths']['scanned']:
        name = language_of(path)
        if name in counts:
            counts[name] += 1
    if any(count == 0 for count in counts.values()):
        raise ValueError('Нулевое покрытие одного из выбранных языков')
    return counts
