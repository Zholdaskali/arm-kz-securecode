"""Small, pinned internal amendments to upstream rules; retain upstream licensing."""
import hashlib
from pathlib import Path
import re

JWT_PATH = 'java/java-jwt/security/jwt-none-alg.yaml'
PATCH_ID = 'jwt-local-hmac256-overwrite-v1'
SQL_PATH = 'java/lang/security/audit/sqli/tainted-sql-from-http-request.yaml'
SQL_PATCH_ID = 'sql-bounded-constant-ternary-v1'


def patched_jwt(source):
    marker = '  pattern-either:\n'
    text = source.decode()
    if text.count(marker) != 1:
        raise ValueError('Unexpected JWT rule structure')
    head, body = text.split(marker)
    # Only the exact local declaration + immediate overwrite + return sequence.
    # No ellipsis: branches, intervening writes and class fields are not excluded.
    exclusion = '''  - pattern-not: |
      com.auth0.jwt.algorithms.Algorithm $NONE = com.auth0.jwt.algorithms.Algorithm.none();
      $NONE = com.auth0.jwt.algorithms.Algorithm.HMAC256(...);
      return $JWT.sign($NONE);
'''
    notice = '# Modified by AFM KZ SecureCode: jwt-local-hmac256-overwrite-v1.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n'
    return (notice + head + '  patterns:\n  - pattern-either:\n' +
            ''.join('  ' + line if line.strip() else line for line in body.splitlines(keepends=True)) + exclusion).encode()


def patched_sql(source):
    text = source.decode()
    if '  pattern-sanitizers:' in text or text.count('- id: tainted-sql-from-http-request') != 1:
        raise ValueError('Unexpected SQL rule structure')
    notice = '# Modified by AFM KZ SecureCode: sql-bounded-constant-ternary-v1.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n'
    sanitizer = r"""  pattern-sanitizers:
  - exact: true
    patterns:
    - pattern-inside: |
        int $N = $INIT;
        $OUT = ($A * $B) + $N > $D ? $SAFE : $BAD;
    - pattern: |
        ($A * $B) + $N > $D ? $SAFE : $BAD
    - metavariable-regex:
        metavariable: $N
        regex: '^[A-Za-z_$][A-Za-z0-9_$]*$'
        constant-propagation: false
    - metavariable-regex:
        metavariable: $OUT
        regex: '^[A-Za-z_$][A-Za-z0-9_$]*$'
        constant-propagation: false
    - metavariable-regex:
        metavariable: $INIT
        regex: '^-?(0|[1-9][0-9]*)$'
        constant-propagation: false
    - metavariable-regex:
        metavariable: $A
        regex: '^(0|[1-9][0-9]*)$'
        constant-propagation: false
    - metavariable-regex:
        metavariable: $B
        regex: '^(0|[1-9][0-9]*)$'
        constant-propagation: false
    - metavariable-regex:
        metavariable: $D
        regex: '^(0|[1-9][0-9]*)$'
        constant-propagation: false
    - metavariable-regex:
        metavariable: $SAFE
        regex: '^"([^"\\]|\\.)*"$'
        constant-propagation: false
    - metavariable-comparison:
        comparison: $A <= 10000 and $B <= 10000 and $D <= 10000 and $INIT >= -10000 and $INIT <= 10000 and ($A * $B) + $INIT > $D
"""
    return (notice + text + sanitizer).encode()


RECIPES = {PATCH_ID: (JWT_PATH, patched_jwt), SQL_PATCH_ID: (SQL_PATH, patched_sql)}


def upstream_files(lock):
    files = dict(lock['files'])
    entries = lock.get('patches', [])
    if not isinstance(entries, list) or len(entries) > len(RECIPES):
        raise ValueError('Invalid Community patch selection')
    seen = set()
    for entry in entries:
        recipe = RECIPES.get(entry.get('id'))
        if not recipe or entry.get('path') != recipe[0] or entry['id'] in seen:
            raise ValueError('Unknown or duplicate Community patch')
        seen.add(entry['id'])
        name = recipe[0]
        digest = entry.get('upstream_sha256', '')
        if name not in files or not re.fullmatch('[a-f0-9]{64}', digest):
            raise ValueError('Missing upstream patch digest')
        files[name] = digest
    return files


def apply_patches(root, lock):
    original = upstream_files(lock)
    pending = []
    for entry in lock.get('patches', []):
        name, transform = RECIPES[entry['id']]
        path = root / name
        parts = Path(name).parts
        if root.is_symlink() or any((root / Path(*parts[:i])).is_symlink() for i in range(1, len(parts) + 1)):
            raise ValueError('Symlinked patch target refused')
        source = path.read_bytes()
        if hashlib.sha256(source).hexdigest() != original[name]:
            raise ValueError('Upstream patch hash mismatch')
        modified = transform(source)
        if hashlib.sha256(modified).hexdigest() != lock['files'][name]:
            raise ValueError('Patched rule differs from reviewed bytes')
        pending.append((path, modified))
    for path, modified in pending:
        path.write_bytes(modified)
