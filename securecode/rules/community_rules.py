"""Pinned upstream Community rules with explicitly verified internal amendments."""
from securecode.shared.paths import repository_root
import hashlib
import json
from pathlib import Path, PurePosixPath

ROOT = repository_root()
LOCK = ROOT / 'config/community-rules.lock.json'
INSTALLED = ROOT / 'rules/community'


def lock_data():
    return json.loads(LOCK.read_text())


def verify(root, lock):
    expected = lock['files']
    if root.is_symlink() or not expected:
        raise ValueError('Community rules missing or invalid; run scripts/setup_community_rules.py')
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.suffix in ('.yaml', '.yml')}
    if actual != set(expected):
        raise ValueError('Community rule files differ from pinned selection; run setup_community_rules.py')
    for name, digest in expected.items():
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('Invalid Community rule path')
        if any((root / Path(*path.parts[:i])).is_symlink() for i in range(1, len(path.parts) + 1)):
            raise ValueError('Symlinked Community rule refused')
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise ValueError('Community rule hash mismatch')
    return expected


def rule_digests(languages):
    files = verify(INSTALLED, lock_data())
    prefixes = tuple(name + '/' for name in languages) + (('typescript/',) if 'javascript' in languages else ())
    return {'community/' + path: digest for path, digest in files.items() if path.startswith(prefixes)}


def load_catalog():
    lock = lock_data()
    path = INSTALLED / 'catalog.json'
    suffix = '+' + ','.join(p['id'] for p in lock.get('patches', [])) if lock.get('patches') else ''
    if not path.exists():
        return {'version': 'community-' + lock['commit'][:12] + suffix, 'rules': {}}
    data = path.read_bytes()
    if path.is_symlink() or hashlib.sha256(data).hexdigest() != lock['catalog_sha256']:
        raise ValueError('Community metadata hash mismatch')
    catalog = json.loads(data)
    catalog['version'] += suffix
    return catalog


def guidance(rule_id, catalog=None):
    catalog = catalog if catalog is not None else load_catalog()
    matches = [key for key in catalog['rules'] if rule_id == key or rule_id.endswith('.' + key)]
    if not matches:
        return {}
    from securecode.findings.finding_guidance import explain
    result = dict(catalog['rules'][max(matches, key=len)])
    result['review'] = explain(rule_id, result)
    return result


def retired_ids():
    return set(json.loads((ROOT / 'config/retired-semgrep-rule-ids.json').read_text()))
