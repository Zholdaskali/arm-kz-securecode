"""Read-only SCA grouping acceptance against the controlled demo."""
from django.test import Client
from django.test.utils import setup_test_environment
from django.contrib.auth import get_user_model
from django.urls import reverse
from dojo.models import Product
from securecode_ui import views

def run():
    setup_test_environment()
    user=get_user_model().objects.get(username='admin');product=Product.objects.get(name__startswith='[security-demo]')
    c=Client(HTTP_HOST='127.0.0.1');c.force_login(user)
    imports=views._visible_imports(user,product);latest=next(r for r in imports if views._scanner(r.test)[0]=='sca')
    url=reverse('securecode_findings',args=(product.pk,views._commit_key(latest),views._run_key(latest),'sca'))
    response=c.get(url);assert response.status_code==200
    assert response.context['sca']['components']==8,response.context['sca']
    assert response.context['sca']['cves']==80,response.context['sca']
    cards=list(response.context['page_obj']);jackson=next(r for r in cards if r['component']=='com.fasterxml.jackson.core:jackson-databind')
    assert jackson['cve_count']==59 and jackson['place_count']==1
    queue=c.get('/securecode/?project='+str(product.pk)+'&scope=default&tab=open&scanner=sca')
    assert queue.status_code==200
    assert queue.context['page_obj'].paginator.count==8
    assert all(r['is_component'] for r in queue.context['page_obj'])
    project_page=c.get(reverse('securecode_project',args=(product.pk,)))
    assert project_page.context['project_sca']['components']==8
    assert project_page.context['project_sca']['cves']==80
    run_page=c.get(reverse('securecode_run',args=(product.pk,views._commit_key(latest),views._run_key(latest))))
    sca_group=next(g for g in run_page.context['scanner_groups'] if g['key']=='sca')
    assert sca_group['card_count']==8 and sca_group['count']==80
    overview=c.get('/securecode/overview/?project='+str(product.pk))
    all_cards=c.get('/securecode/?project='+str(product.pk)+'&scope=default&tab=open')
    assert overview.context['metrics']['open']==all_cards.context['page_obj'].paginator.count
    for card in cards:
        for vulnerability in card['cve_groups']:
            for row in vulnerability['rows']:assert c.get(row['url']).status_code==200
    print('PASS: 8 component cards / 80 CVE; Jackson 59 CVE / 1 location; queue 8 cards; all individual review links reachable')
