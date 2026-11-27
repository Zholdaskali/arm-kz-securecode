"""Dashboard metrics describe published evidence, not security certification."""
from collections import Counter
from datetime import timedelta

from django.utils import timezone

from .work_queue import RESOLVED


SEVERITY_ORDER = ('Critical', 'High', 'Medium', 'Low', 'Info')
COVERAGE_ORDER = ('reported', 'fast', 'partial', 'unknown', 'no_data')
SEVERITY_COLORS = {
    'Critical': '#b91c1c',
    'High': '#e05252',
    'Medium': '#e3a72f',
    'Low': '#3b82f6',
    'Info': '#94a3b8',
}
SCANNER_COLORS = {
    'sast': '#2563eb',
    'sca': '#7c3aed',
    'secrets': '#e05252',
    'findsecbugs': '#0f9f8f',
    'dast': '#0891b2',
    'context': '#a16207',
    'other': '#64748b',
}
COVERAGE_COLORS = {
    'reported': '#198754',
    'fast': '#2563eb',
    'partial': '#e3a72f',
    'unknown': '#64748b',
    'no_data': '#cbd5e1',
}


def card_signal_counts(groups):
    """Queue cards and linked latest observations, never historical import totals."""
    values=[r.get('signal_count') for r in groups]
    known=[v for v in values if isinstance(v,int) and not isinstance(v,bool) and v>=0]
    return dict(cards=len(groups), signals=sum(known), unknown=len(values)-len(known))


def metrics(groups):
    opened=[r for r in groups if r['status'] not in RESOLVED]
    return dict(signal_totals=card_signal_counts(opened), open=len(opened), priority=sum(bool(r['priority']) for r in opened),
                review=sum(not r['priority'] for r in opened),
                confirmed=sum(bool(r['verified']) for r in opened),
                new=sum(bool(r['is_new']) for r in opened),
                fixed=sum(r['status'] == 'fixed' for r in groups),
                critical_high=sum(r.get('severity') in ('Critical', 'High') for r in opened))


def _donut_chart(keys, counts, labels, colors):
    total = sum(counts.values())
    offset = 0.0
    segments = []
    for key in keys:
        count = counts.get(key, 0)
        arc = count * 100 / total if total else 0
        segments.append(dict(
            key=key,
            label=labels.get(key, key),
            count=count,
            percent=round(count * 100 / total) if total else 0,
            color=colors[key],
            dasharray=f'{arc:.3f} {100 - arc:.3f}',
            dashoffset=f'{-offset:.3f}',
        ))
        offset += arc
    return dict(total=total, segments=segments)


def _distribution_rows(keys, counts, labels):
    return [
        dict(key=key, label=labels.get(key, key), count=counts.get(key, 0))
        for key in keys
    ]


def severity_chart(groups):
    counts = Counter(
        row['severity'] for row in groups
        if row['status'] not in RESOLVED and row['severity'] in SEVERITY_ORDER
    )
    return _donut_chart(SEVERITY_ORDER, counts, {}, SEVERITY_COLORS)


def scanner_chart(groups, scanner_labels):
    counts = Counter(
        row['scanner'] for row in groups
        if row['status'] not in RESOLVED and row['scanner'] in scanner_labels
    )
    keys = sorted(counts, key=lambda key: scanner_labels[key])
    colors = {key: SCANNER_COLORS[key] for key in keys}
    return _donut_chart(keys, counts, scanner_labels, colors)


def cwe_chart(groups, limit=8):
    counts = Counter(
        f"CWE-{row['cwe']}" for row in groups
        if row.get('status') not in RESOLVED and row.get('cwe')
    )
    rows = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]
    total = sum(counts.values())
    return dict(total=total, segments=[
        dict(key=key, label=key, count=count,
             percent=round(count * 100 / max((value for value in counts.values()), default=1)))
        for key, count in rows
    ])


def coverage_chart(project_rows, state_labels):
    counts = Counter(row['state'] for row in project_rows)
    return _donut_chart(COVERAGE_ORDER, counts, state_labels, COVERAGE_COLORS)


def activity_chart(run_groups, days=14, today=None):
    today = today or timezone.localdate()
    dates = [today - timedelta(days=offset) for offset in range(days - 1, -1, -1)]
    counts = Counter()
    for rows in run_groups:
        if not rows:
            continue
        day = timezone.localtime(max(row.created for row in rows)).date()
        if day in dates:
            counts[day] += 1
    maximum = max(counts.values(), default=0)
    return [
        dict(date=day, label=day.strftime('%d.%m'), count=counts[day],
             percent=round(counts[day] * 100 / maximum) if maximum else 0)
        for day in dates
    ]


def project_state(reports):
    if not reports:
        return 'no_data'
    latest=reports[0]
    if latest.get('status') != 'complete':
        return 'unknown'
    scanners=set(latest.get('scanners',()))
    if latest.get('profile')=='fast' and {'sast','secrets'} <= scanners:
        return 'fast'
    if latest.get('profile')=='full' and {'sast','sca','secrets'} <= scanners:
        return 'reported'
    return 'partial'


def has_review_result(row):
    return row['status'] in ('false_positive', 'risk_accepted', 'fixed') or (
        row['status'] == 'open' and bool(row['verified']))


def company_analytics(groups, activity=None):
    """Current permission-scoped groups. Frequency and severity are separate rankings."""
    opened = [r for r in groups if r['status'] not in RESOLVED]
    levels = {key: i for i, key in enumerate(SEVERITY_ORDER)}
    problems = sorted(opened, key=lambda r: (
        levels.get(r['severity'], 5), not bool(r['verified']), not bool(r['priority']),
        r.get('project_name', ''), r.get('rule', ''), r.get('id', 0)))[:6]
    projects, rules = {}, {}
    for row in opened:
        project = projects.setdefault(row['product'], dict(
            product=row['product'], name=row.get('project_name', ''),
            critical=0, high=0, confirmed=0, open=0, priority=0))
        project['open'] += 1
        project['critical'] += row['severity'] == 'Critical'
        project['high'] += row['severity'] == 'High'
        project['confirmed'] += has_review_result(row)
        project['priority'] += bool(row['priority'])
        key = row['scanner'], row['rule']
        rule = rules.setdefault(key, dict(scanner=row['scanner'], rule=row['rule'],
            label=row['rule'].rsplit('.', 1)[-1], count=0, projects=set()))
        rule['count'] += 1
        rule['projects'].add(row['product'])
    project_rows = sorted(projects.values(), key=lambda r: (
        -r['critical'], -r['high'], -r['confirmed'], -r['open'], r['name']))[:5]
    rule_rows = sorted(rules.values(), key=lambda r: (-r['count'], r['scanner'], r['rule']))[:5]
    maximum = max((r['count'] for r in rule_rows), default=1)
    for row in rule_rows:
        row['projects'] = len(row['projects'])
        row['percent'] = round(row['count'] * 100 / maximum)
    status_keys = ('unreviewed', 'confirmed', 'false_positive', 'risk_accepted', 'fixed', 'other')
    status_labels = dict(unreviewed='Требует разбора', confirmed='Подтверждено и открыто',
        false_positive='Ложное срабатывание', risk_accepted='Риск принят',
        fixed='Отмечено исправленным', other='Прочие неактивные статусы')
    status_colors = dict(unreviewed='#94a3b8', confirmed='#e05252', false_positive='#2563eb',
        risk_accepted='#e3a72f', fixed='#198754', other='#7c3aed')
    counts = Counter()
    reviewed = 0
    for row in groups:
        if row['status'] in ('false_positive', 'risk_accepted', 'fixed'):
            key = row['status']
            reviewed += 1
        elif row['status'] in RESOLVED:
            key = 'other'
        elif has_review_result(row):
            key = 'confirmed'
            reviewed += 1
        else:
            key = 'unreviewed'
        counts[key] += 1
    activity = activity or []
    last_week = sum(r['count'] for r in activity[-7:])
    previous_week = sum(r['count'] for r in activity[-14:-7])
    peak = max((r['count'] for r in activity), default=0) or 1
    points = ' '.join(f'{i * 600 / max(len(activity)-1,1):.1f},{68-r["count"]*56/peak:.1f}'
                      for i, r in enumerate(activity))
    return dict(top_problems=problems, top_projects=project_rows, top_rules=rule_rows,
        statuses=_donut_chart(status_keys, counts, status_labels, status_colors),
        reviewed=reviewed, reviewed_percent=round(reviewed*100/len(groups),1) if groups else 0,
        last_week=last_week, previous_week=previous_week,
        publication_delta=last_week-previous_week, sparkline=points)
