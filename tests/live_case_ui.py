"""Rollback-only acceptance of individual case decisions and category overview."""
import json
from django.db import transaction
from django.contrib.auth import get_user_model
from django.test import Client
from django.utils import timezone
from dojo.models import Product,Product_Type,Engagement,Test,Test_Type,Finding
from securecode_ui.views import _decision_revision

def run():
    with transaction.atomic():
        now=timezone.now(); p=Product.objects.create(name='[ui-acceptance-case-ui] isolated',description='default_branch: main',prod_type=Product_Type.objects.get(name='SecureCode'))
        e=Engagement.objects.create(name='Case UI fixture',product=p,target_start=now.date(),target_end=now.date())
        t=Test.objects.create(engagement=e,title='SecureCode SAST Problems v1 / acceptance',branch_tag='main',commit_hash='a'*40,test_type=Test_Type.objects.get(name='Generic Findings Import'),target_start=now,target_end=now)
        records=[]
        for i in [1,2]:
            records.append(Finding.objects.create(test=t,title='SQL fixture '+str(i),unique_id_from_tool=str(i)*64,vuln_id_from_tool='sql',file_path='App.java',line=i,cwe=89,severity='High',date=now.date(),active=True))
        cases={f.unique_id_from_tool:dict(category='CWE-89',rules=['sql','sql-second'] if f.line==1 else ['sql'],path='App.java',line=f.line,end_line=f.line,source_guard='b'*64,case_schema=2) for f in records}
        t.description='securecode-problems-v1\n'+json.dumps(dict(case_schema=2,cases=cases,states={f.unique_id_from_tool:'observed' for f in records},source_run='fixture-run',commit='a'*40));t.save()
        c=Client(HTTP_HOST='127.0.0.1',enforce_csrf_checks=True);c.force_login(get_user_model().objects.get(username='admin'))
        url=f'/securecode/problems/{records[0].pk}/review/'
        response=c.get(url);assert response.status_code==200;assert 'Отдельный случай' in response.content.decode()
        response=c.post(url,dict(decision='false_positive',reason='Fixture: input checked and parameterized.',revision=_decision_revision(records[0]),csrfmiddlewaretoken=c.cookies['csrftoken'].value));assert response.status_code==302
        records[0].refresh_from_db();records[1].refresh_from_db();assert records[0].false_p and not records[1].false_p and records[1].active
        assert records[0].notes.filter(entry__contains='Снимок контекста: '+'b'*64).exists()
        response=c.get(f'/securecode/projects/{p.pk}/cases/');assert response.status_code==200
        html=response.content.decode();assert '2 случаев' in html;assert 'Ложное срабатывание' in html and 'Активная' in html
        assert Client(HTTP_HOST='127.0.0.1').get(f'/securecode/projects/{p.pk}/cases/').status_code==302
        transaction.set_rollback(True)
    print('PASS: category card -> two cases; independent form decision, evidence/guard audit, authentication; fixture rolled back')
