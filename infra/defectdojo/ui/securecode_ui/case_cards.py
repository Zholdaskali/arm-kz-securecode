"""Category cards are navigation only. Decisions always belong to individual cases."""
from .work_queue import RESOLVED, SEVERITY_ORDER

LABELS={'CWE-89':'Возможная SQL-инъекция','CWE-78':'Возможное выполнение команд',
        'CWE-79':'Возможный XSS','CWE-918':'Возможный SSRF','CWE-22':'Возможный обход пути',
        'CWE-502':'Небезопасная десериализация','CWE-1333':'Возможный ReDoS',
        'CWE-327':'Использование слабой криптографии'}

def summarize_cases(rows):
    cards={}
    for row in rows:
        category=row.get('category') or row['rule']
        is_sca=row['scanner']=='sca'
        if is_sca:
            identity=(row.get('ecosystem') or 'unknown',row.get('component'),row.get('version'))
            if not all(identity) or identity[0]=='unknown':identity=(*identity,row['id'])
            key=(row['product'],row['branch'],'sca',identity)
            category=(row.get('component') or 'Component unknown')+' '+(row.get('version') or 'version unknown')
        else:key=(row['product'],row['branch'],row['scanner'],category)
        card=cards.setdefault(key,dict(label=LABELS.get(category,category),category=category,kind='component' if is_sca else 'category',ecosystem=row.get('ecosystem','unknown'),component=row.get('component',''),version=row.get('version',''),scanner=row['scanner_label'],cases=[],open=0,signals=0,unknown=0))
        card['cases'].append(row)
        card['open']+=row['status'] not in RESOLVED
        value=row.get('signal_count')
        if isinstance(value,int) and not isinstance(value,bool) and value>=0:card['signals']+=value
        else:card['unknown']+=1
    for card in cards.values():
        if card['kind']!='component':continue
        cves={}
        for row in card['cases']:
            value=row.get('cve') or 'Unknown vulnerability / '+str(row['id'])
            cves.setdefault(value,[]).append(row)
        card['cve_groups']=[dict(id=value,rows=values) for value,values in sorted(cves.items())]
        card['cve_count']=sum(not k.startswith('Unknown vulnerability') for k in cves)
        card['unknown_cves']=sum(len(v) for k,v in cves.items() if k.startswith('Unknown vulnerability'))
        card['locations']=sorted({r['file'] for r in card['cases'] if r.get('file')})
        card['unknown_places']=sum(not r.get('file') for r in card['cases'])
        card['place_count']=len(card['locations'])
        opened=[r for r in card['cases'] if r['status'] not in RESOLVED]
        card['max_severity']=min((r['severity'] for r in opened),key=lambda s:SEVERITY_ORDER.get(s,99),default='None')
    return sorted(cards.values(),key=lambda c:(-c['open'],c['scanner'],c['label']))


def sca_totals(rows):
    cards=[c for c in summarize_cases(rows) if c['kind']=='component']
    return dict(components=len(cards),cves=sum(c['cve_count'] for c in cards),
                records=sum(len(c['cases']) for c in cards),places=sum(c['place_count'] for c in cards),
                manifests=len({(r['product'],r['branch'],r['file']) for c in cards for r in c['cases'] if r.get('file')}))
