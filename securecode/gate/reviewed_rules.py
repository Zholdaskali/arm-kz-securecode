"""Maintainer-owned Java blocking policy, independent of scanner severity."""
import hashlib
import json
from securecode.rules.community_rules import ROOT, lock_data


def approved_rules(manifest):
    path = ROOT / 'config/java-reviewed-gate.json'
    if path.is_symlink():
        raise ValueError('Reviewed policy cannot be a symlink')
    raw = path.read_bytes()
    policy = json.loads(raw)
    lock = lock_data()
    if policy.get('schema_version') != 1 or not policy.get('rules') or policy.get('upstream_commit') != lock['commit']:
        raise ValueError('Reviewed policy missing or incompatible')
    if manifest.get('sast_engine') != policy.get('sast_engine'):
        raise ValueError('Reviewed policy not validated for this SAST engine')
    if manifest.get('profile') != 'full' or manifest.get('languages') != ['java']:
        raise ValueError('Reviewed Java gate requires full Java profile')
    if manifest.get('rule_source', {}).get('commit') != policy['upstream_commit']:
        raise ValueError('Scan uses a different Community revision')
    ids = set()
    for rule in policy['rules']:
        if rule['id'] in ids or not rule['id'].startswith('rules.community.java.'):
            raise ValueError('Duplicate or invalid reviewed rule ID')
        digest = rule['sha256']
        if lock['files'].get(rule['path']) != digest or manifest.get('rule_files_sha256', {}).get('community/' + rule['path']) != digest:
            raise ValueError('Reviewed rule digest differs from scan')
        ids.add(rule['id'])
    return ids, dict(version=policy['version'], sha256=hashlib.sha256(raw).hexdigest(),
                     upstream_commit=policy['upstream_commit'], approved_rule_ids=sorted(ids))
