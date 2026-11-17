"""Run inside the pinned Dojo container after django.setup(); no scanners or builds."""
from html.parser import HTMLParser
from pathlib import Path
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from dojo.models import Test


class ScanVersions(HTMLParser):
    def __init__(self):
        super().__init__()
        self.versions = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'td' and 'data-scan-test' in attrs:
            self.versions.append((int(attrs['data-scan-test']), attrs.get('data-scan-commit', '')))


class Navigation(HTMLParser):
    def __init__(self):
        super().__init__()
        self.nav = False
        self.seen = False
        self.details = 0
        self.primary = []
        self.admin = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'nav' and not self.seen:
            self.nav = True
            self.seen = True
        if self.nav and tag == 'details':
            self.details += 1
        if self.nav and tag == 'a':
            (self.admin if self.details else self.primary).append(attrs.get('href'))

    def handle_endtag(self, tag):
        if self.nav and tag == 'details':
            self.details -= 1
        if tag == 'nav':
            self.nav = False


def run():
    client = Client(HTTP_HOST='127.0.0.1')
    client.force_login(get_user_model().objects.get(username='admin'))
    try:
        response = client.get(reverse('open_findings'))
        assert response.status_code == 200, response.status_code
        html = response.content.decode()
        nav = Navigation(); nav.feed(html)
        expected = [reverse(name) for name in ('dashboard', 'product', 'all_engagements',
                                               'open_findings', 'report_builder')]
        assert nav.primary == expected, 'Primary menu still contains extra links: ' + str(nav.primary)
        assert reverse('system_settings') in nav.admin, 'Administrator lost native configuration access'
        assert 'securecode-simple-columns' in html, 'Column defaults override not rendered'
        versions = ScanVersions(); versions.feed(html)
        assert versions.versions, 'Findings table does not show scan version/commit'
        for test_id, commit in versions.versions:
            test = Test.objects.get(pk=test_id)
            assert commit == (test.commit_hash or ''), 'Displayed commit differs from native Test'
        assert 'Коммит последней проверки' in html
        # Evaluate this rendered, data-free initialization fragment with Node on
        # the host to verify the actual column options consumed by DataTables.
        start = html.index('var percentSort =')
        end = html.index('</script>', start)
        js = html[start:end] + '''
const assert = require('node:assert/strict');
const hidden = ['epss_score', 'epss_percentile', 'known_exploited', 'used_ransomware', 'kev_date'];
for (const name of hidden) {
    assert.equal(datatables_columns.find(c => c.data === name).visible, false, name);
}
for (const name of ['severity', 'finding', 'cwe', 'cve']) {
    assert.notEqual(datatables_columns.find(c => c.data === name).visible, false, name);
}
assert.equal(datatables_columns.filter(c => c.data === 'source_version').length, 1);
const nameColumn = datatables_columns.find(c => c.data === 'finding');
assert.equal(nameColumn.render('Potential problem', 'display', {source_version: '<code>abc12345</code>'}),
             'Potential problem<code>abc12345</code>');
assert.equal(nameColumn.render('Potential problem', 'sort', {source_version: 'other metadata'}), 'Potential problem');
console.log('Rendered DataTables defaults: five extra columns hidden; core columns visible.');
'''
        Path('/tmp/securecode-ui-columns.js').write_text(js)
        for route in ('dashboard', 'product', 'all_engagements', 'report_builder'):
            page = client.get(reverse(route))
            assert page.status_code == 200, (route, page.status_code)
        client.logout()
        client.force_login(get_user_model().objects.get(username='securecode-ci'))
        response = client.get(reverse('open_findings'))
        assert response.status_code == 200
        nav = Navigation(); nav.feed(response.content.decode())
        assert nav.primary == expected
        assert not nav.admin, 'Nonadministrator sees full administration menu'
        print('Simple UI: five primary links, administrator-only full menu, column defaults and five pages OK.')
    finally:
        client.logout()


run()
