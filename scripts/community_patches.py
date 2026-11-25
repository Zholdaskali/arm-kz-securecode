"""Small, pinned internal amendments to upstream rules; retain upstream licensing."""
import hashlib
from pathlib import Path
import re

JWT_PATH = 'java/java-jwt/security/jwt-none-alg.yaml'
GCM_PATH = 'java/lang/security/audit/crypto/gcm-detection.yaml'
GCM_PATCH_ID = 'gcm-adjacent-explicit-decrypt-v1'


def patched_gcm_decrypt(source):
    text = source.decode()
    marker = '  severity: INFO\n'
    if text.count('- id: gcm-detection\n') != 1 or text.count(marker) != 1 or 'pattern-not-inside:' in text:
        raise ValueError('Unexpected GCM rule structure')
    exclusion = '''  - pattern-not-inside: |
      javax.crypto.Cipher $C = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding", ...);
      $C.init(javax.crypto.Cipher.DECRYPT_MODE, $KEY, new javax.crypto.spec.GCMParameterSpec(...));
'''
    notice = '# Modified by AFM KZ SecureCode: gcm-adjacent-explicit-decrypt-v1.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n'
    return (notice + text.replace(marker, exclusion + marker)).encode()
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



SPRING_PATH = 'java/spring/security/audit/spring-sqli.yaml'
SPRING_PATCH_ID = 'spring-sql-exact-identifier-allowlist-v1'

def patched_spring_allowlist(source):
    text = source.decode()
    marker = "  pattern-sanitizers:\n"
    if text.count(marker) != 1 or text.count("- id: spring-sqli") != 1:
        raise ValueError("Unexpected Spring SQL rule structure")
    addition = '  - exact: true\n    patterns:\n    - pattern: $VALUE\n    - pattern-inside: |\n        public $RETURN $NAME(..., String $VALUE, ...) { ... }\n    - pattern-inside: |\n        if (!$VALUE.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) {\n          throw new IllegalArgumentException(...);\n        }\n        $J.$METHOD($PREFIX + $VALUE + $SUFFIX, ...);\n    - metavariable-regex:\n        metavariable: $VALUE\n        regex: \'^[A-Za-z_$][A-Za-z0-9_$]*$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $PREFIX\n        regex: \'^"([^"\\\\]|\\\\.)*"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $SUFFIX\n        regex: \'^"([^"\\\\]|\\\\.)*"$\'\n        constant-propagation: false\n'
    notice = "# Modified by AFM KZ SecureCode: spring-sql-exact-identifier-allowlist-v1.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n"
    return (notice + text.replace(marker, marker + addition)).encode()


# Experimental recipe only: withdrawn from the production lock after Juliet regression.
JDBC_PATH = 'java/lang/security/audit/sqli/jdbc-sqli.yaml'
JDBC_PATCH_ID = 'jdbc-conservative-map-flow-v1'

def patched_jdbc_map(source):
    text = source.decode()
    if text.count("- id: jdbc-sqli") != 1 or text.count("  patterns:\n") != 1 or text.count("  metadata:\n") != 1 or "  mode:" in text:
        raise ValueError("Unexpected JDBC rule structure")
    start = text.index("  patterns:\n")
    end = text.index("  metadata:\n")
    if end <= start:
        raise ValueError("Unexpected JDBC boundaries")
    patterns = text[start + len("  patterns:\n"):end]
    custom = '  mode: taint\n  pattern-sources:\n  - exact: true\n    patterns:\n    - pattern: $ARG\n    - pattern-inside: |\n         $RET $METHOD(..., $ARGTYPE $ARG, ...) { ... }\n  - exact: true\n    pattern: (javax.servlet.http.HttpServletRequest $REQ).$METHOD(...)\n  - exact: true\n    pattern: (javax.servlet.http.Cookie $COOKIE).getValue()\n  - exact: true\n    pattern: System.getenv(...)\n  - exact: true\n    pattern: System.getProperty(...)\n  - exact: true\n    pattern: $OBJECT.$CALL(...)\n  - exact: true\n    pattern: $CALL(...)\n  - exact: true\n    pattern: $ARRAY[$INDEX]\n  - exact: true\n    patterns:\n    - pattern: $FIELD\n    - pattern-inside: |\n        class $CLASS { ... $TYPE $FIELD; ... }\n  - exact: true\n    pattern: $OBJECT.$FIELD\n  - exact: true\n    pattern: new $TYPE(...)\n  - exact: true\n    patterns:\n    - pattern: $FIELD\n    - pattern-inside: |\n        class $CLASS { ... $TYPE $FIELD = $INIT; ... }\n  pattern-sanitizers:\n  - exact: true\n    patterns:\n    - pattern: $MAP.get($KEY)\n    - pattern-inside: |\n        java.util.HashMap<String,Object> $MAP = new java.util.HashMap<String,Object>();\n        $MAP.put($KEY, $VALUE);\n        $MAP.put($BADKEY, $BAD);\n        $MAP.put($OTHERKEY, $OTHER);\n        $OUT = (String)$MAP.get($BADKEY);\n        $OUT = (String)$MAP.get($KEY);\n    - metavariable-regex:\n        metavariable: $KEY\n        regex: \'^"[A-Za-z0-9_-]+"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $BADKEY\n        regex: \'^"[A-Za-z0-9_-]+"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $OTHERKEY\n        regex: \'^"[A-Za-z0-9_-]+"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $VALUE\n        regex: \'^"([^"\\\\]|\\\\.)*"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $OTHER\n        regex: \'^"([^"\\\\]|\\\\.)*"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $BAD\n        regex: \'^[A-Za-z_$][A-Za-z0-9_$]*$\'\n        constant-propagation: false\n    - metavariable-comparison:\n        comparison: $KEY != $BADKEY and $KEY != $OTHERKEY\n'
    sink = "  pattern-sinks:\n  - patterns:\n    - pattern: $S.$METHOD($QUERY, ...)\n    - focus-metavariable: $QUERY\n"
    notice = "# Modified by AFM KZ SecureCode: jdbc-conservative-map-flow-v1.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n"
    return (notice + text[:start] + custom + sink + "".join("  " + line for line in patterns.splitlines(keepends=True)) + text[end:]).encode()


JDBC_RESOURCES_PATCH_ID = "jdbc-try-resources-v1"

def patched_jdbc_resources(source):
    text = source.decode()
    marker = '  - pattern-not: |\n      $S.$METHOD("..." + "...",...);'
    if text.count("- id: jdbc-sqli") != 1 or text.count(marker) != 1 or "  mode:" in text:
        raise ValueError("Unexpected JDBC pattern rule structure")
    addition = '    - pattern-inside: |\n        try (java.sql.Statement $S = ...) { ... }\n    - pattern-inside: |\n        try ($TYPE $OTHER = ...; java.sql.Statement $S = ...) { ... }\n    - pattern-inside: |\n        try (java.sql.Statement $S = ...; $TYPE $OTHER = ...) { ... }\n'
    notice = "# Modified by AFM KZ SecureCode: jdbc-try-resources-v1.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n"
    return (notice + text.replace(marker, addition + marker)).encode()


JDBC_PREPARED_PATCH_ID = "jdbc-resources-prepared-v2"

def patched_jdbc_prepared(source):
    text = patched_jdbc_resources(source).decode()
    if text.count("  patterns:\n") != 1 or text.count("  metadata:\n") != 1:
        raise ValueError("Unexpected JDBC pattern boundaries")
    start = text.index("  patterns:\n")
    end = text.index("  metadata:\n")
    old = text[start + len("  patterns:\n"):end]
    branch = '  - patterns:\n    - pattern-either:\n      - pattern: (java.sql.Connection $C).prepareStatement($X + $Y, ...)\n      - pattern: (java.sql.Connection $C).prepareStatement(String.format(...), ...)\n    - pattern-not: (java.sql.Connection $C).prepareStatement("...", ...)\n    - pattern-not: (java.sql.Connection $C).prepareStatement("..." + "...", ...)\n'
    head = text[:start]
    message_start = head.index("  message: >-\n")
    message_end = head.index("  languages:", message_start)
    message = '  message: >-\n    Возможная SQL-инъекция: проверьте происхождение данных в динамическом SQL.\n    Используйте фиксированный SQL с ? и отдельную привязку значений.\n    Сам по себе PreparedStatement не защищает от конкатенации входных данных.\n'
    head = head[:message_start] + message + head[message_end:]
    notice = "# Modified by AFM KZ SecureCode: jdbc-resources-prepared-v2.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n"
    return (notice + head + "  pattern-either:\n  - patterns:\n" + "".join("  " + line for line in old.splitlines(keepends=True)) + branch + text[end:]).encode()


JDBC_VARIABLE_PATCH_ID = "jdbc-resources-prepared-variable-v3"

def patched_jdbc_variable(source):
    text = patched_jdbc_prepared(source).decode()
    marker = "  metadata:\n"
    if text.count(marker) != 1:
        raise ValueError("Unexpected JDBC metadata boundary")
    branch = '  - patterns:\n    - pattern: (java.sql.Connection $C).prepareStatement($SQL, ...)\n    - pattern-either:\n      - pattern-inside: |\n          $RET $METHOD(..., String $INPUT, ...) {\n            String $SQL = $PREFIX + $INPUT + $SUFFIX;\n            $C.prepareStatement($SQL, ...);\n            ...\n          }\n      - pattern-inside: |\n          $RET $METHOD(..., String $INPUT, ...) {\n            String $SQL = $PREFIX + $INPUT + $SUFFIX;\n            $RESULTTYPE $RESULT = $C.prepareStatement($SQL, ...);\n            ...\n          }\n      - pattern-inside: |\n          $RET $METHOD(..., String $INPUT, ...) {\n            String $SQL = $PREFIX + $INPUT + $SUFFIX;\n            $RESULT = $C.prepareStatement($SQL, ...);\n            ...\n          }\n      - pattern-inside: |\n          $RET $METHOD(..., String $INPUT, ...) {\n            String $SQL = $PREFIX + $INPUT + $SUFFIX;\n            try (java.sql.PreparedStatement $RESULT = $C.prepareStatement($SQL, ...)) { ... }\n            ...\n          }\n    - pattern-not-inside: |\n        private $PRIVATE_RETURN $PRIVATE_METHOD(...) { ... }\n    - metavariable-regex:\n        metavariable: $PREFIX\n        regex: \'^"([^"\\\\]|\\\\.)*"$\'\n        constant-propagation: false\n    - metavariable-regex:\n        metavariable: $SUFFIX\n        regex: \'^"([^"\\\\]|\\\\.)*"$\'\n        constant-propagation: false\n    - pattern-not: (java.sql.Connection $C).prepareStatement("...", ...)\n    - pattern-not: (java.sql.Connection $C).prepareStatement("..." + "...", ...)\n'
    notice = "# Modified by AFM KZ SecureCode: jdbc-resources-prepared-variable-v3.\n# Internal amendment; upstream Semgrep Rules License and notices remain applicable.\n"
    return (notice + text.replace(marker, branch + marker)).encode()

RECIPES = {JDBC_VARIABLE_PATCH_ID: (JDBC_PATH, patched_jdbc_variable), JDBC_PREPARED_PATCH_ID: (JDBC_PATH, patched_jdbc_prepared), JDBC_RESOURCES_PATCH_ID: (JDBC_PATH, patched_jdbc_resources), PATCH_ID: (JWT_PATH, patched_jwt), SQL_PATCH_ID: (SQL_PATH, patched_sql),
           SPRING_PATCH_ID: (SPRING_PATH, patched_spring_allowlist),
           JDBC_PATCH_ID: (JDBC_PATH, patched_jdbc_map)}


RECIPES[GCM_PATCH_ID] = (GCM_PATH, patched_gcm_decrypt)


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
