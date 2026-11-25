"""Run inside Dojo after django.setup(); fixture and decisions roll back."""
from unittest.mock import patch
from dojo.authorization.roles_permissions import Permissions
from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import Client
from django.utils import timezone
from django.urls import reverse
from dojo.models import Product,Product_Type,Engagement,Test,Test_Type,Finding
from securecode_ui.views import _decision_revision


def run():
    with transaction.atomic():
        now=timezone.now()
        product=Product.objects.create(name='[ui-acceptance-friendly] rollback',description='Rollback-only acceptance fixture',prod_type=Product_Type.objects.get(name='SecureCode'))
        eng=Engagement.objects.create(name='Friendly fixture',product=product,target_start=now.date(),target_end=now.date())
        test=Test.objects.create(engagement=eng,title='Trivy fixture',test_type=Test_Type.objects.get(name='Trivy Scan'),target_start=now,target_end=now)
        f=Finding.objects.create(test=test,title='CVE-2021-44228 log4j-core 2.14.1',severity='Critical',date=now.date(),active=True,verified=False,file_path='fixture/pom.xml',component_name='log4j-core',component_version='2.14.1',description='Fixed version: 2.15.0\nSynthetic fixture')
        other=Finding.objects.create(test=test,title='CVE-2021-45046 log4j-core 2.14.1',severity='High',date=now.date(),active=True,verified=False,file_path='fixture/pom.xml',component_name='log4j-core',component_version='2.14.1')
        c=Client(HTTP_HOST='127.0.0.1',enforce_csrf_checks=True);c.force_login(get_user_model().objects.get(username='admin'))
        url=reverse('securecode_review_problem',args=(f.pk,))
        response=c.get(url);assert response.status_code==200,response.status_code
        html=response.content.decode();assert 'Решение по этой записи' in html
        assert 'не переносится автоматически' in html
        assert c.get(reverse('view_finding',args=(f.pk,))).status_code==302
        assert c.get(reverse('view_finding',args=(f.pk,))+'?technical=1').status_code==200
        assert c.post(url,{'decision':'false_positive','reason':'Reviewed fixture: dependency does not enter deployment.'}).status_code==403
        with patch('securecode_ui.views.user_has_permission',return_value=False):
            assert c.get(url).status_code==403
        with patch('securecode_ui.views.user_has_permission',side_effect=lambda user,obj,permission:permission!=Permissions.Finding_Edit):
            assert c.post(url,{'decision':'false_positive','reason':'Reviewed fixture carefully.','revision':_decision_revision(f),'csrfmiddlewaretoken':c.cookies['csrftoken'].value}).status_code==403
        stale=_decision_revision(f)
        f.under_review=True;f.save(dedupe_option=False)
        assert c.post(url,{'decision':'false_positive','reason':'Reviewed fixture carefully.','revision':stale,'csrfmiddlewaretoken':c.cookies['csrftoken'].value}).status_code==409
        response=c.post(url,{'decision':'false_positive','reason':'Reviewed fixture: dependency does not enter deployment.','revision':_decision_revision(f),'csrfmiddlewaretoken':c.cookies['csrftoken'].value})
        assert response.status_code==302,response.status_code
        f.refresh_from_db();assert f.false_p and not f.active and not f.under_review
        assert f.notes.filter(author__username='admin',entry__startswith='Результат разбора SecureCode:').exists()
        assert 'Ложное срабатывание' in c.get(url).content.decode()
        other.refresh_from_db();assert other.active and not other.false_p and not other.is_mitigated, 'Decision leaked to another CVE of same component'
        transaction.set_rollback(True)
    print('PASS: native Trivy finding review, technical view, CSRF, decision and audit; fixture rolled back')
