"""Explicit path scope for SAST only; operates on an already bounded source snapshot."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat

from securecode.scanning.language_profiles import PROFILES, language_of


def require(condition):
    if not condition:
        raise ValueError('Некорректная область SAST: проверьте include_paths, exclude_paths и причины исключений')


def path_field(value, allow_root=False):
    require(isinstance(value, str) and 0 < len(value) <= 4096)
    path = PurePosixPath(value)
    require(not path.is_absolute() and '..' not in path.parts and str(path) == value)
    require(not any(c in value for c in '\\:*?[]') and all(ord(c) >= 32 for c in value))
    require(allow_root or value != '.')
    return value


def read_scope(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        raw = stream.read(65537)
    require(len(raw) <= 65536)
    data = json.loads(raw)
    require(isinstance(data, dict) and set(data) <= {'schema_version', 'include_paths', 'exclude_paths'})
    require(type(data.get('schema_version')) is int and data['schema_version'] == 1)
    include, exclude = data.get('include_paths', ['.']), data.get('exclude_paths', [])
    require(isinstance(include, list) and include and isinstance(exclude, list))
    include = [path_field(p, True) for p in include]
    require(len(include) == len(set(include)))
    for row in exclude:
        require(isinstance(row, dict) and set(row) == {'path', 'reason'})
        path_field(row['path'])
        reason = row['reason']
        require(isinstance(reason, str) and reason.strip() and len(reason) <= 500 and all(ord(c) >= 32 for c in reason))
    require(len({row['path'] for row in exclude}) == len(exclude))
    return dict(include_paths=include, exclude_paths=exclude), hashlib.sha256(raw).hexdigest()


def matches(path, prefix):
    return prefix == '.' or path == prefix or path.startswith(prefix + '/')


def prepare_scope(source, destination, config_file):
    config, digest = read_scope(config_file)
    included, excluded = [], []
    counts = {name: 0 for name in PROFILES}
    omitted = {name: 0 for name in PROFILES}
    used_includes, used_excludes = set(), set()
    for path in sorted(source.rglob('*')):
        require(not path.is_symlink())
        if path.is_dir():
            continue
        require(path.is_file())
        relative = path.relative_to(source).as_posix()
        prefixes = [p for p in config['include_paths'] if matches(relative, p)]
        used_includes.update(prefixes)
        reasons = [row for row in config['exclude_paths'] if matches(relative, row['path'])]
        used_excludes.update(row['path'] for row in reasons)
        language = language_of(relative)
        if not prefixes or reasons:
            reason = '; '.join(row['reason'] for row in reasons) if reasons else 'Вне include_paths'
            excluded.append(dict(path=relative, reason=reason))
            if language:
                omitted[language] += 1
        else:
            included.append((path, relative))
            if language:
                counts[language] += 1
    require(used_includes == set(config['include_paths']))
    require(used_excludes == {row['path'] for row in config['exclude_paths']})
    require(sum(counts.values()) > 0)
    destination.mkdir(parents=True, exist_ok=False, mode=0o700)
    try:
        for path, relative in included:
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(path, target)
            target.chmod(0o600)
    except Exception:
        shutil.rmtree(destination)
        raise
    return dict(configured=True, config_sha256=digest, **config, files_in_scope=len(included),
        language_files=counts, excluded_language_files=omitted,
        excluded_files_total=len(excluded), excluded_files=excluded[:1000],
        excluded_files_truncated=len(excluded) > 1000,
        excluded_files_sha256=hashlib.sha256(json.dumps(excluded, sort_keys=True, ensure_ascii=False).encode()).hexdigest())
