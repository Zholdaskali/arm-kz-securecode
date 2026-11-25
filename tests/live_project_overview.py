"""Project dashboard isolation, rollback-only fixture."""
from django.db import transaction
from django.test import Client
from django.test.utils import setup_test_environment
from django.contrib.auth import get_user_model
from unittest.mock import patch
from dojo.models import Product,Product_Type
from securecode_ui import views

def run():
    setup_test_environment()
    with transaction.atomic():
        p=Product.objects.create(name='[ui-acceptance-project] isolation',description='default_branch: main',prod_type=Product_Type.objects.get(name='SecureCode'))
        def row(pk,project,branch):
            return dict(id=pk,product=project,branch=branch,status='open',priority=True,verified=False,is_new=True,signal_count=3,scanner='sast',scanner_label='SAST',rule='sql',category='CWE-89',severity='High')
        c=Client(HTTP_HOST='127.0.0.1'); c.force_login(get_user_model().objects.get(username='admin'))
        with patch.object(views,'_queue_data',return_value=([row(1,p.pk,'main'),row(2,p.pk+100,'main'),row(3,p.pk,'feature')],[],{})):
            response=c.get(f'/securecode/projects/{p.pk}/')
        assert response.status_code==200
        assert response.context['project_metrics']['open']==1
        assert response.context['project_metrics']['signal_totals']['signals']==3
        assert response.context['project_scanners'][0]['cards']==1
        transaction.set_rollback(True)
    print('PASS project metrics isolate project and default branch; fixture rolled back')
