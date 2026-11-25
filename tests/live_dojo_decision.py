"""Inside local Dojo after django.setup(): decisions tested in a rolled-back fixture."""
from datetime import timedelta
from unittest.mock import patch
from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import Client
from django.utils import timezone
from dojo.models import Product,Product_Type,Engagement,Test,Test_Type,Finding
from dojo.authorization.roles_permissions import Permissions
from securecode_ui import views


def run():
    now=timezone.now();user=get_user_model().objects.get(username='admin')
    with transaction.atomic():
        product=Product.objects.create(name='[ui-acceptance-decision] rollback-only fixture',prod_type=Product_Type.objects.get(name='SecureCode'),description='Rollback-only decision acceptance fixture',enable_full_risk_acceptance=True)
        eng=Engagement.objects.create(name='Decision test',product=product,target_start=now.date(),target_end=now.date())
        test=Test.objects.create(engagement=eng,title='SecureCode SAST Problems v1 / decision fixture',test_type=Test_Type.objects.get(name='Generic Findings Import'),target_start=now,target_end=now)
        finding=Finding.objects.create(test=test,title='Synthetic decision fixture',severity='High',date=now.date(),active=True,verified=False,description='Synthetic',mitigation='Use safe parameters')
        url='/securecode/problems/'+str(finding.pk)+'/review/'
        c=Client(HTTP_HOST='127.0.0.1',enforce_csrf_checks=True);c.force_login(user)
        assert c.get(url).status_code==200;token=c.cookies['csrftoken'].value
        assert c.post(url,{'decision':'confirmed','reason':'test'}).status_code==403
        def post(decision,reason='Reviewed synthetic evidence carefully.',**extra):
            finding.refresh_from_db()
            return c.post(url,dict(decision=decision,reason=reason,revision=views._decision_revision(finding),csrfmiddlewaretoken=token,**extra))
        assert post('confirmed',reason=' ').status_code==400;assert finding.notes.count()==0
        with patch.object(views,'user_has_permission',side_effect=lambda user,obj,permission:permission!=Permissions.Finding_Edit):
            assert post('confirmed').status_code==403
        stale=views._decision_revision(finding)
        assert post('confirmed').status_code==302;finding.refresh_from_db();assert finding.verified and finding.active
        note=finding.notes.filter(entry__startswith='Результат разбора SecureCode:').get();assert note.author_id==user.pk and note.date
        assert c.post(url,{'decision':'fixed','reason':'Reviewed fix carefully.','revision':stale,'csrfmiddlewaretoken':token}).status_code==409
        assert post('false_positive').status_code==302;finding.refresh_from_db();assert finding.false_p and not finding.active
        assert post('confirmed').status_code==302;finding.refresh_from_db();assert not finding.false_p
        assert post('fixed').status_code==302;finding.refresh_from_db();assert finding.is_mitigated and finding.mitigated_by_id==user.pk
        assert post('confirmed').status_code==302
        assert post('accepted').status_code==400
        with patch.object(views,'user_has_permission',side_effect=lambda user,obj,permission:permission!=Permissions.Risk_Acceptance):
            assert post('accepted',expires_at=(now+timedelta(days=1)).isoformat()).status_code==403
        assert post('accepted',expires_at=(now+timedelta(days=1)).isoformat()).status_code==302
        finding.refresh_from_db();assert finding.risk_accepted and not finding.active
        acceptance=finding.risk_acceptance_set.get();assert acceptance.owner_id==user.pk and acceptance.expiration_date
        acceptance.expiration_date=now-timedelta(seconds=1);acceptance.save()
        assert views._status(finding)[0]=='under_review','Expired acceptance disappeared from queue'
        assert Client(HTTP_HOST='127.0.0.1').get(url).status_code==302
        print('PASS: decisions, atomic note/author/time, permissions, CSRF, stale form, risk expiration; fixture rolled back')
        transaction.set_rollback(True)
