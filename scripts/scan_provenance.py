"""Small allowlisted scan identity; no credentials, commit bodies or email addresses."""
from urllib.parse import urlsplit


def merge_title(message):
    import re
    if not isinstance(message,str) or len(message)>16384:return {}
    parts=message.strip().split('\n\n')
    if len(parts)!=3 or not re.fullmatch(r"Merge branch '.+' into '.+'",parts[0]):return {}
    match=re.fullmatch(r'See merge request [A-Za-z0-9_./-]+!([1-9][0-9]*)',parts[2])
    title=' '.join(parts[1].split())[:300]
    if not match or not title:return {}
    return dict(change_title=title,merge_request_iid=match.group(1))


def describe(manifest):
    git = manifest.get('git') or {}
    ci = manifest.get('ci') or {}
    result = {'schema': 1}
    for key, value in {'author': git.get('author'), 'subject': git.get('subject'),
                       'rules_sha256': manifest.get('rules_sha256'),
                       'commit': git.get('commit'), 'profile': manifest.get('profile'),
                       'change_title': git.get('change_title'), 'merge_request_iid': git.get('merge_request_iid'),
                       'scan_status': manifest.get('status'), 'started_at': manifest.get('started_at'),
                       'actor': ci.get('actor'), 'pipeline_id': ci.get('pipeline_id')}.items():
        if isinstance(value, str):
            result[key] = ' '.join(value.split())[:300]
    for key in ('pipeline_url', 'job_url'):
        value = ci.get(key)
        if not isinstance(value, str):
            continue
        try:
            parsed = urlsplit(value)
            if (parsed.scheme == 'https' or parsed.scheme == 'http' and parsed.hostname in ('127.0.0.1', 'localhost')) and parsed.hostname and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment:
                result[key] = value[:1500]
        except ValueError:
            pass
    # Reuse the source-wide SAST snapshot identity. If absent, no secret decision transfer.
    guards = {r.get('source_guard') for r in manifest.get('sast_observations', [])}
    if manifest.get('secret_source_guard'):
        guards.add(manifest['secret_source_guard'])
    if len(guards) == 1:
        guard = next(iter(guards))
        image = (manifest.get('images') or {}).get('gitleaks')
        if isinstance(guard, str) and len(guard) == 64 and isinstance(image, str) and image:
            import hashlib
            result['secret_source_guard'] = guard
            result['secret_policy'] = hashlib.sha256(('gitleaks-dir-redact100-v1:' + image).encode()).hexdigest()
    return result
