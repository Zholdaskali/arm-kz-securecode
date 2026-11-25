"""Conservative identity for secret observations; contains no secret values."""
from collections import defaultdict


def secret_case_map(rows):
    groups = defaultdict(list)
    for row in rows:
        if not row.get('guard') or not row.get('policy') or not row.get('hash'):
            continue
        key = tuple(row.get(k) for k in ('branch','guard','policy','rule','path','line','hash'))
        groups[key].append(row)
    result = {}
    for group in groups.values():
        reviewed = [r for r in group if r.get('reviewed')]
        # Never silently choose between two independently reviewed records.
        if len(reviewed) > 1:
            continue
        owner = reviewed[0] if reviewed else min(group, key=lambda r:r['id'])
        result.update({r['id']:owner['id'] for r in group})
    return result
