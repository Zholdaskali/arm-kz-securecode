"""Local synthetic acceptance of native Dojo problem lifecycle; no source execution."""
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
    batch=uuid.uuid4().hex[:8]
    project=dict(id='ui-acceptance-lifecycle-'+batch,name='ТЕСТ: жизненный цикл SAST '+batch,
        repository='https://example.org/securecode/lifecycle-test',default_branch='main',
        responsible_team='Synthetic acceptance',source_path='.',languages=['java'])
    def step(n,code,line=None,failed=False):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);DojoImportTests().fixture(p);source=p/'source';source.mkdir();(source/'App.java').write_text(code)
            raw=json.loads((p/'semgrep.json').read_text())
            raw['results']=[] if line is None else [dict(check_id='rules.java-insecure-md5',path='/src/App.java',start={'line':line},end={'line':line},extra={'severity':'ERROR','message':'not copied'})]
            (p/'semgrep.json').write_text(json.dumps(raw))
            manifest=json.loads((p/'run.json').read_text());manifest.update(run_id='life-'+batch+'-'+str(n),started_at=f'2026-11-20T11:{n:02d}:00+00:00')
            manifest['sast_observations']=capture(source,raw)
            if failed:
                manifest['status']='technical_error';manifest['scanners']['semgrep']['status']='technical_error'
            (p/'run.json').write_text(json.dumps(manifest))
            return sync(client,p,project,'main')
    first=step(0,'safe();\nexecute(user);\n',2)
    assert first['status']=='complete',first.get('sast_problems')
    test=first['sast_problems']['test_id'];problem=first['sast_problems']['observation_links'][0]['finding_id']
    review_code = """import os
os.environ.setdefault('DJANGO_SETTINGS_MODULE','dojo.settings.settings')
import django;django.setup()
from django.test import Client
from django.contrib.auth import get_user_model
from dojo.models import Finding
from securecode_ui.views import _decision_revision
c=Client(HTTP_HOST='127.0.0.1',enforce_csrf_checks=True);c.force_login(get_user_model().objects.get(username='admin'))
f=Finding.objects.get(pk=PROBLEM_ID);url='/securecode/problems/'+str(f.pk)+'/review/'
assert c.get(url).status_code==200
r=c.post(url,{'decision':'confirmed','reason':'Reviewed synthetic source; confirmed the test issue.','revision':_decision_revision(f),'csrfmiddlewaretoken':c.cookies['csrftoken'].value})
assert r.status_code==302,r.status_code
assert f.notes.filter(author__username='admin').exists()
""".replace('PROBLEM_ID',str(problem))
    subprocess.run(['docker','compose','-f',str(ROOT/'infra/defectdojo/compose.yaml'),'exec','-T','uwsgi','python','-c',review_code],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    shifted=step(1,'// inserted\nsafe();\nexecute(user);\n',3)
    assert shifted['sast_problems']['observation_links'][0]['finding_id']==problem
    assert client.request(f'findings/{problem}/')['verified'], 'Reimport reset human confirmation'
    retried=step(1,'// inserted\nsafe();\nexecute(user);\n',3)
    assert retried['sast_problems']['idempotent']
    assert retried['sast_problems']['observation_links'][0]['finding_id']==problem
    changed=step(2,'// inserted\nsafe();\nexecute(other);\n',3)
    other=changed['sast_problems']['observation_links'][0]['finding_id'];assert other!=problem
    assert not client.request(f'findings/{other}/')['verified'], 'Code edit inherited old confirmation'
    assert client.request(f'findings/{problem}/')['is_mitigated'] is False
    absent=step(3,'safe();\n',None)
    assert absent['sast_problems']['observed']==0
    assert client.request(f'findings/{problem}/')['verified']
    client.request(f'findings/{other}/','PATCH',{'is_mitigated':True,'active':False})
    returned=step(4,'// inserted\nsafe();\nexecute(other);\n',3)
    assert returned['sast_problems']['observation_links'][0]['finding_id']==other
    assert returned['sast_problems']['states']['returned']==1
    assert not client.request(f'findings/{other}/')['is_mitigated']
    before=client.request(f'tests/{test}/')['description']
    failed=step(5,'safe();\n',failed=True);assert failed['status']=='incomplete'
    assert client.request(f'tests/{test}/')['description']==before
    assert len(client.list('findings',test=test))==2
    receipt={'status':'passed','synthetic':True,'product_id':first['product_id'],'canonical_test':test,
             'problem_ids':[problem,other],'cases':['repeat/line-shift','code-change','absence','return','technical-failure','decision-preserved'],
             'snapshots_preserved':True}
    out=ROOT/'reports/sast-lifecycle';out.mkdir(parents=True,exist_ok=True);(out/'acceptance.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(receipt))


if __name__=='__main__':run()
