"""Inside the local Dojo container after django.setup(): reversible archive acceptance."""
from pathlib import Path
from unittest.mock import patch
from django.contrib.auth import get_user_model
from django.test import Client
from django.test.utils import setup_test_environment
from django.urls import reverse
from dojo.models import Finding, Product
from dojo.authorization.roles_permissions import Permissions
from securecode_ui import views


def run():
    setup_test_environment()
    user = get_user_model().objects.get(username='admin')
    client = Client(HTTP_HOST='127.0.0.1', enforce_csrf_checks=True)
    client.force_login(user)
    product = Product.objects.filter(name__startswith='[ui-acceptance-').order_by('-id').first()
    assert product, 'Run tests/live_dojo_run_isolation.py first'
    imports = views._visible_imports(user, product)
    row = next((r for r in imports if not views._archived([x for x in imports if views._run_key(x) == views._run_key(r) and views._commit_key(x) == views._commit_key(r)])), None)
    assert row, 'Use a test product with at least one unarchived run'
    chosen = [r for r in imports if views._run_key(r) == views._run_key(row) and views._commit_key(r) == views._commit_key(row)]
    test_ids = {r.test_id for r in chosen}
    assert not views._archived(chosen), 'Use an unarchived test run'
    counts = Finding.objects.filter(test_id__in=test_ids).count()
    args = (product.pk, views._commit_key(row), views._run_key(row))
    url = reverse('securecode_archive_report', args=args)
    queue_url = reverse('securecode_inbox') + '?project=' + str(product.pk)
    before = client.get(queue_url)
    assert before.status_code == 200
    before_counts = before.context['counts']
    assert client.get(url).status_code == 405
    assert client.post(url, {'action': 'archive'}).status_code == 403
    response = client.get(reverse('securecode_checks'))
    assert response.status_code == 200
    token = client.cookies['csrftoken'].value
    payload = {'action': 'archive', 'csrfmiddlewaretoken': token}
    with patch.object(views, 'user_has_permission', side_effect=lambda user, obj, permission: permission != Permissions.Test_Edit):
        assert client.post(url, payload).status_code == 403
    try:
        assert client.post(url, payload).status_code == 302
        fresh = [r for r in views._visible_imports(user, product) if r.test_id in test_ids]
        assert views._archived(fresh)
        assert Finding.objects.filter(test_id__in=test_ids).count() == counts
        after = client.get(queue_url)
        assert after.context['counts'] == before_counts, 'Archiving hid findings from queue'
        assert any(r['run_key'] == views._run_key(row) for r in client.get(reverse('securecode_checks') + '?archive=1').context['page_obj'])
        print('Archive: POST-only, CSRF and edit permissions enforced; findings and queue counts preserved')
    finally:
        assert client.post(url, {'action': 'restore', 'csrfmiddlewaretoken': token}).status_code == 302
    assert not views._archived([r for r in views._visible_imports(user, product) if r.test_id in test_ids])
    assert Client(HTTP_HOST='127.0.0.1').get(queue_url).status_code == 302
    print('Restore and anonymous access: passed')
    for tab in ('priority','new','review','decided'):
        response=client.get(reverse('securecode_inbox'), {'tab':tab,'project':'3'})
        assert response.status_code==200
    print('All four queue tabs: 200')
