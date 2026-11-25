"""Read-only navigation acceptance; run inside the pinned Dojo container."""
from html.parser import HTMLParser
from django.test import Client
from django.contrib.auth import get_user_model
from django.urls import reverse
from dojo.models import Product

class Links(HTMLParser):
    def __init__(self):
        super().__init__(); self.links=set()
    def handle_starttag(self, tag, attrs):
        attrs=dict(attrs)
        href=attrs.get('href','')
        if tag=='a' and href.startswith('/securecode/') and '/archive/' not in href:
            self.links.add(href)

def run():
    anonymous=Client(HTTP_HOST='127.0.0.1')
    assert anonymous.get('/securecode/help/').status_code==302
    c=Client(HTTP_HOST='127.0.0.1'); c.force_login(get_user_model().objects.get(username='admin'))
    pending=['/securecode/help/','/securecode/overview/','/securecode/projects/','/securecode/checks/','/securecode/']
    pending += [reverse(name,args=[p.pk]) for p in Product.objects.all() for name in ['securecode_project','securecode_case_groups']]
    seen=set(); kinds=set()
    while pending and len(seen)<60:
        url=pending.pop(0)
        if url in seen: continue
        response=c.get(url); assert response.status_code==200,(url,response.status_code)
        seen.add(url); kinds.add(response.resolver_match.url_name)
        html=response.content.decode(); assert 'Как работать' in html,url
        links=Links(); links.feed(html)
        pending += sorted(links.links-seen)
        pending.sort(key=lambda u: ("/findings/" not in u, "/runs/" not in u, "/commits/" not in u, "/projects/" not in u))
    required={'securecode_overview','securecode_project','securecode_commit','securecode_run','securecode_findings','securecode_review_problem','securecode_help','securecode_case_groups'}
    assert required<=kinds,(required-kinds)
    print('Read-only UI acceptance:',len(seen),'pages;',sorted(kinds))
