"""Source-free SAST observations and persistent Dojo problem projection (v1)."""
from collections import Counter
import hashlib,json,re,os,subprocess
from pathlib import Path
from securecode.gate.gate_exceptions import relative_path

PREFIX = 'SecureCode SAST Problems v1'


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def source_guard(root):
    """Conservative content snapshot. Export hashes only; no source or secrets."""
    root=root.resolve()
    try:
        top=subprocess.check_output(['git','-C',str(root),'rev-parse','--show-toplevel'],stderr=subprocess.DEVNULL,text=True).strip()
        if Path(top).resolve()!=root:raise ValueError('not repository root')
        raw=subprocess.check_output(['git','-C',str(root),'ls-files','--cached','--others','--exclude-standard','-z'])
        names=sorted(set(os.fsdecode(x) for x in raw.split(b'\0') if x))
    except (subprocess.CalledProcessError,ValueError):
        names=[]
        ignored={'.git','.securecode-reports','__pycache__'}
        for folder,dirs,files in os.walk(root,followlinks=False):
            dirs[:]=sorted(d for d in dirs if d not in ignored)
            names.extend(str((Path(folder)/name).relative_to(root)) for name in files)
        names.sort()
    if len(names)>100000:raise ValueError('source snapshot file limit')
    records=[];total=0
    for name in names:
        f=root/name
        if f.is_symlink():
            records.append((name,'symlink',os.readlink(f)));continue
        if not f.is_file():
            records.append((name,'missing'));continue
        f.resolve().relative_to(root)
        total+=f.stat().st_size
        if total>512*1024*1024:raise ValueError('source snapshot byte limit')
        h=hashlib.sha256()
        with f.open('rb') as stream:
            for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
        records.append((name,h.hexdigest()))
    return digest(records)


def group_cases(observations,project,branch):
    cases={}
    for row in observations:
        uid=problem_id(row,project,branch)
        case=cases.setdefault(uid,dict(row,rules=[],evidence=[]))
        if row['rule'] not in case['rules']:case['rules'].append(row['rule'])
        case['evidence'].append(row)
        if {'INFO':0,'WARNING':1,'ERROR':2}[row['severity']]>{'INFO':0,'WARNING':1,'ERROR':2}[case['severity']]:
            case['severity']=row['severity']
    return cases


def observation_links(cases,by_uid):
    return [dict(row,problem_id=uid,finding_id=by_uid[uid])
            for uid,case in cases.items() for row in case['evidence']]


def capture(root, report):
    rows=[]
    guard=source_guard(root)
    for item in report['results']:
        path=relative_path(item['path']);target=root/path
        if target.is_symlink() or not target.is_file():raise ValueError('missing identity source')
        target.resolve().relative_to(root.resolve())
        data=target.read_bytes();lines=data.splitlines(keepends=True)
        start=item['start'];end=item.get('end',start);line=start['line'];last=end.get('line',line)
        if not 1 <= line <= last <= len(lines):raise ValueError('invalid identity range')
        lo=start.get('offset');hi=end.get('offset')
        if isinstance(lo,int) and isinstance(hi,int) and 0 <= lo < hi <= len(data):
            code=data[lo:hi]
        else:
            code=b''.join(lines[line-1:last]).strip()
        cwes=re.findall(r'CWE-\d+',str(item.get('extra',{}).get('metadata',{}).get('cwe','')))
        category=sorted(set(cwes))[0] if cwes else 'rule:'+item['check_id']
        rows.append(dict(rule=item['check_id'],path=path,line=line,end_line=last,
                         region=[line,start.get('col'),last,end.get('col')],category=category,
                         source_guard=guard,case_schema=2,
                         fragment_sha256=hashlib.sha256(code).hexdigest(),context_sha256=hashlib.sha256(code).hexdigest(),
                         file_sha256=hashlib.sha256(data).hexdigest(),severity=item['extra']['severity']))
    positions={}
    for r in rows:positions.setdefault((r['rule'],r['path'],r['context_sha256']),set()).add(r['line'])
    for r in rows:
        r['ambiguous']=len(positions[(r['rule'],r['path'],r['context_sha256'])])>1
        if r['ambiguous']:
            r['context_sha256']=digest((r['context_sha256'],r['file_sha256'],r['line']))
    return list({(r['rule'],r['path'],tuple(r['region']),r['fragment_sha256']):r for r in rows}.values())


def problem_id(row,project,branch):
    if row.get('case_schema')==2:
        return digest(('sast-case-v2',project,branch,row['category'],row['path'],
                       row['region'],row['fragment_sha256'],row['source_guard']))
    return digest(('sast-context-v1',project,branch,row['rule'],row['path'],row['context_sha256']))


def transition(previous, observed, complete):
    if not complete:return 'unknown'
    if observed:return 'new' if previous is None else 'observed' if previous else 'returned'
    return 'not_observed'


def bound_tests(client, product_id, title, branch):
    """Do not trust that a server supports every supplied list filter."""
    engagements={e['id'] for e in client.list('engagements',product=product_id) if e.get('product')==product_id}
    return [t for t in client.list('tests',engagement__product=product_id)
            if t.get('engagement') in engagements and t.get('title')==title and t.get('branch_tag')==branch]


def publish(client,reports,project,branch,product_id):
    """Run only after snapshot publication. No automatic mitigation/approval changes."""
    from securecode.rules.community_rules import guidance
    from securecode.findings.finding_guidance import mitigation
    from securecode.scanning.scan_provenance import describe
    manifest=json.loads((reports/'run.json').read_text())
    if manifest.get('scanners',{}).get('semgrep',{}).get('status')!='complete':
        return {'status':'unknown','reason':'incomplete_sast'}
    if 'sast_observations' not in manifest:
        return {'status':'not_available','reason':'source_identity_not_captured'}
    observations=manifest['sast_observations'];run_id=manifest['run_id']
    # Separate policy generations: never carry approvals across unreviewed engine/rule/scope changes.
    policy=digest((manifest.get('rules_sha256'),manifest.get('sast_engine'),
                   (manifest.get('sast_scope') or {}).get('config_sha256'),project['source_path'],manifest.get('sast_case_schema',2 if observations and all(r.get('case_schema')==2 for r in observations) else 1)))
    title=PREFIX+' / '+project['source_path']+' / '+policy[:16]
    engagement=PREFIX+' / '+branch+' / '+policy[:16]
    tests=bound_tests(client,product_id,title,branch)
    if len(tests)>1:raise ValueError('ambiguous canonical test')
    prior={};prior_meta={}
    if tests:
        prior={f['unique_id_from_tool']:f for f in client.list('findings',test=tests[0]['id']) if f.get('unique_id_from_tool')}
        description=tests[0].get('description') or ''
        if description.startswith('securecode-problems-v1\n'):
            prior_meta=json.loads(description.split('\n',1)[1])
        if manifest['started_at'] < prior_meta.get('started_at',''):
            return {'status':'stale','reason':'older_scan_does_not_replace_latest_state'}
    old_current=set(prior_meta.get('observed',[]))
    base_cases=group_cases(observations,project['id'],branch)
    aliases=dict(prior_meta.get('case_aliases',{}))
    current={}
    for base,row in base_cases.items():
        uid=aliases.get(base,base)
        if row.get('case_schema')==2 and uid in prior and uid not in old_current:
            uid=digest(('case-return-v2',base,run_id))
        aliases[base]=uid
        current[uid]=row
    if tests and prior_meta.get('source_run') == run_id:
        if prior_meta.get('observation_digest') != digest(observations):
            raise ValueError('same run ID with different observation evidence')
        links=observation_links(current,{uid:f['id'] for uid,f in prior.items()})
        return dict(status='complete',case_schema=prior_meta.get('case_schema',1),merge_gate='not_connected',test_id=tests[0]['id'],problems=len(prior),observed=len(current),
                    observation_links=links,states=dict(Counter(prior_meta.get('states',{}).values())),policy=policy,idempotent=True)
    findings=[]
    for uid,row in current.items():
        row['source_commit']=manifest['git']['commit']
        row['pipeline_url']=describe(manifest).get('pipeline_url')
        g=guidance(row['rule']);text=g.get('review','Требуется ручная проверка правила '+row['rule'])
        cwe=re.search(r'CWE-(\d+)',str(g.get('cwe','')))
        findings.append(dict(title=text.split('\n',1)[0],unique_id_from_tool=uid,cwe=int(cwe.group(1)) if cwe else 0,
            vuln_id_from_tool=row['rule'],file_path=row['path'],line=row['line'],
            severity={'ERROR':'High','WARNING':'Medium','INFO':'Low'}[row['severity']],
            description=text,mitigation=mitigation(row['rule'],g),
            active=True,verified=False))
    fields=dict(scan_type='Generic Findings Import',product_type_name='SecureCode',product_name='['+project['id']+'] '+project['name'],
        engagement_name=engagement,test_title=title,auto_create_context=True,
        branch_tag=branch,commit_hash=manifest['git']['commit'],build_id=run_id,
        scan_date=manifest['started_at'][:10],close_old_findings=False,
        close_old_findings_product_scope=False,do_not_reactivate=True,
        deduplication_on_engagement=True,deduplication_execution_mode='sync',minimum_severity='Info')
    if tests:fields['test_id']=tests[0]['id']
    response=client.request('reimport-scan/','POST',fields,upload=json.dumps({'findings':findings},ensure_ascii=False).encode())
    test_id=response['test']
    after=client.list('findings',test=test_id)
    states={}
    for f in after:
        uid=f.get('unique_id_from_tool')
        if not uid:continue
        states[uid]=transition(uid in old_current if uid in prior else None,uid in current,True)
        if uid in prior and uid in current and uid not in old_current and prior[uid].get('is_mitigated'):
            client.request(f'findings/{f["id"]}/','PATCH',{'is_mitigated':False,'active':True,'verified':False})
    meta=dict(describe(manifest),case_aliases=aliases,case_schema=2 if all(r.get('case_schema')==2 for r in observations) else 1,
              cases={**prior_meta.get('cases',{}),**{uid:{k:row.get(k) for k in ('category','rules','path','line','end_line','source_guard','context_sha256','case_schema','source_commit','pipeline_url')} for uid,row in current.items()}},policy=policy,observed=list(current),states=states,
              source_run=run_id,branch=branch,observation_digest=digest(observations))
    client.request(f'tests/{test_id}/','PATCH',{'description':'securecode-problems-v1\n'+json.dumps(meta,ensure_ascii=False)})
    by_uid={f['unique_id_from_tool']:f['id'] for f in after if f.get('unique_id_from_tool')}
    links=observation_links(current,by_uid)
    return dict(status='complete',case_schema=meta['case_schema'],merge_gate='not_connected',test_id=test_id,problems=len(after),observed=len(current),observation_links=links,
                states=dict(Counter(states.values())),policy=policy)
