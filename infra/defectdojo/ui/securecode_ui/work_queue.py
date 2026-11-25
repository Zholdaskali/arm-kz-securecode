"""Presentation grouping, not vulnerability identity or cross-commit suppression."""
SEVERITY_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
RESOLVED = {'false_positive', 'risk_accepted', 'fixed', 'inactive', 'duplicate', 'out_of_scope'}


def stream(row):
    return row['product'], row['branch'], row['scanner']


def signal_key(row):
    key=(stream(row), row['rule'], row['file'], row['line'], row['component'], row['version'])
    return key+(row.get('cve') or ('unknown',row['id']),) if row['scanner']=='sca' else key


def summarize(rows, latest_runs):
    groups = {}
    for row in rows:
        key = signal_key(row)
        group = groups.setdefault(key, {'history': set(), 'current': [], 'confirmed_open': []})
        group['history'].add(row['run'])
        if row['verified'] and row['status'] not in RESOLVED:
            group['confirmed_open'].append(row)
        if latest_runs.get(stream(row)) == row['run']:
            group['current'].append(row)
    result = []
    for group in groups.values():
        not_seen_latest = not group['current']
        signal_count = len({r["id"] for r in group["current"]})
        if not group['current']:
            if not group['confirmed_open']:
                continue
            group['current'] = group['confirmed_open']
        # Any unresolved occurrence keeps the group in the working queue.
        row = min(group['current'], key=lambda r: (r['status'] in RESOLVED,
                  not r['verified'], SEVERITY_ORDER.get(r['severity'], 5), r['id']))
        record = dict(row)
        record.update(signal_count=signal_count, occurrences=len(group['history']), is_new=len(group['history']) == 1 and not not_seen_latest,
                      not_seen_latest=not_seen_latest,
                      priority=row['status'] not in RESOLVED and (row['verified'] or row['scanner'] == 'secrets' or row['severity'] in ('Critical', 'High')))
        result.append(record)
    return sorted(result, key=lambda r: (r['status'] in RESOLVED, not r['priority'],
                  not r['verified'], SEVERITY_ORDER.get(r['severity'], 5), not r['is_new'], str(r['rule'])))
