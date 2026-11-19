"""Reviewed finding-level exceptions affect the gate, never native findings."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import PurePosixPath
import re


def relative_path(value):
    value = value[5:] if value.startswith('/src/') else value
    path = PurePosixPath(value)
    if path.is_absolute() or '..' in path.parts or not path.parts:
        raise ValueError('invalid finding path')
    return path.as_posix()


def capture_file_hashes(snapshot, report):
    result = {}
    for row in report['results']:
        path = relative_path(row['path'])
        target = snapshot / path
        if target.is_symlink() or not target.is_file():
            raise ValueError('finding file is absent from snapshot')
        target.resolve().relative_to(snapshot.resolve())
        if path not in result:
            result[path] = hashlib.sha256(target.read_bytes()).hexdigest()
    return result


def identify(row, manifest, project, branch):
    path = relative_path(row['path'])
    file_hash = manifest.get('finding_file_sha256', {}).get(path)
    rules_hash = manifest.get('rules_sha256')
    if not all(isinstance(h, str) and re.fullmatch('[a-f0-9]{64}', h) for h in (file_hash, rules_hash)):
        raise ValueError('snapshot file/rule digest required for a gate exception')
    if not project or not branch or any(c in project + branch for c in '\r\n'):
        raise ValueError('explicit project and branch required')
    identity = dict(project=project, branch=branch, rule_id=row['check_id'],
                    path=path, line=row['start']['line'], file_sha256=file_hash,
                    rules_sha256=rules_hash, scope_sha256=manifest.get('sast_scope', {}).get('config_sha256'))
    if manifest.get('sast_engine'):
        identity['sast_engine_sha256'] = hashlib.sha256(json.dumps(manifest['sast_engine'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
    # Commit deliberately excluded: an unchanged file may survive later commits.
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(identity, fingerprint=fingerprint)


def apply_decisions(rows, policy, now=None):
    now = now or datetime.now(timezone.utc)
    if not isinstance(policy, dict) or type(policy.get('schema_version')) is not int or policy.get('schema_version') != 1 or not isinstance(policy.get('decisions'), list):
        raise ValueError('invalid exceptions policy')
    decisions = {}
    for entry in policy['decisions']:
        if not isinstance(entry, dict):
            raise ValueError('invalid decision record')
        fingerprint = entry.get('fingerprint', '')
        if not re.fullmatch('[a-f0-9]{64}', fingerprint) or fingerprint in decisions:
            raise ValueError('invalid/duplicate exception fingerprint')
        for name in ('decision_id', 'approved_by', 'reason', 'expires_at'):
            if not isinstance(entry.get(name), str) or not entry[name].strip() or len(entry[name]) > 2000:
                raise ValueError('missing decision metadata')
        expires = datetime.fromisoformat(entry['expires_at'].replace('Z', '+00:00'))
        if expires.tzinfo is None:
            raise ValueError('exception expiry requires timezone')
        decisions[fingerprint] = (entry, expires)
    result = []
    for row in rows:
        decision, expires = decisions.get(row['fingerprint'], (None, now))
        active = decision is not None and now < expires
        result.append(dict(row, nonblocking=active, decision=dict(decision) if active else None))
    return result
