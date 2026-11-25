"""Isolated API acceptance of v2 cases. Removes its own synthetic product in finally."""
import json,sys,tempfile,uuid,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT/'tests')]
from dojo_client import Client
from dojo_import import sync
from sast_lifecycle import capture
from test_dojo_import import DojoImportTests

def run():
    client=Client('http://127.0.0.1:8088',(ROOT/'infra/defectdojo/.state/ci-token').read_text())
    batch=uuid.uuid4().hex[:8]; pid=None
    project=dict(id='ui-acceptance-cases-'+batch,name='Case lifecycle fixture',repository='https://example.org/cases',default_branch='main',responsible_team='Acceptance',source_path='.',languages=['java'])
    def step(n,source='trusted();',empty=False):
        nonlocal pid
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);DojoImportTests().fixture(p);root=p/'code';root.mkdir();(root/'App.java').write_text('execute(a);\nexecute(b);\n');(root/'Input.java').write_text(source)
            raw=json.loads((p/'semgrep.json').read_text()); raw['results']=[]
            for rule,line in [('rules.sql-one',1),('rules.sql-two',1),('rules.sql-one',2)]:
                if not empty:raw['results'].append(dict(check_id=rule,path='/src/App.java',start={'line':line,'col':1},end={'line':line,'col':12},extra={'severity':'ERROR','message':'fixture','metadata':{'cwe':'CWE-89'}}))
            (p/'semgrep.json').write_text(json.dumps(raw))
            m=json.loads((p/'run.json').read_text());m.update(run_id=f'cases-{batch}-{n}',started_at=f'2026-11-23T00:{n:02d}:00+00:00',sast_case_schema=2,sast_observations=capture(root,raw));(p/'run.json').write_text(json.dumps(m))
            result=sync(client,p,project,'main');pid=result['product_id'];assert result['status']=='complete',result
            return result['sast_problems']
    try:
        first=step(1);links=first['observation_links']; assert len(links)==3
        ids={r['finding_id'] for r in links};assert len(ids)==2
        safe=next(r['finding_id'] for r in links if r['line']==1);danger=next(r['finding_id'] for r in links if r['line']==2)
        client.request(f'findings/{safe}/','PATCH',{'false_p':True,'active':False,'verified':False})
        again=step(2);assert {r['finding_id'] for r in again['observation_links']}==ids
        assert client.request(f'findings/{safe}/')['false_p']
        assert client.request(f'findings/{danger}/')['active'] and not client.request(f'findings/{danger}/')['false_p']
        changed=step(3,'request.getParameter("q");');new={r['finding_id'] for r in changed['observation_links']};assert not ids&new
        assert all(not client.request(f'findings/{pk}/')['false_p'] for pk in new)
        returned=step(4); returned_ids={r['finding_id'] for r in returned['observation_links']};assert not returned_ids&ids
        assert step(4)['idempotent']
        absent=step(5,empty=True);assert absent['observed']==0
        reappeared=step(6);assert not returned_ids&{r['finding_id'] for r in reappeared['observation_links']}
        print('PASS: 3 signals -> 2 independent cases; two rules share one exact case; FP isolated; unchanged decision retained; external edit/revert/return re-review; empty run and retry safe')
    finally:
        if pid:
            code="from dojo.models import Product; p=Product.objects.get(pk="+str(pid)+"); assert p.name == "+repr('['+project['id']+'] '+project['name'])+"; p.delete(); print('Fixture removed')"
            subprocess.run(['docker','compose','-f',str(ROOT/'infra/defectdojo/compose.yaml'),'exec','-T','uwsgi','python','manage.py','shell','-c',code],check=True,stdout=subprocess.DEVNULL)

if __name__=='__main__':run()
