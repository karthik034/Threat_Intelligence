import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from django.conf import settings
from django.core.cache import cache
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import assess, details, feeds, geo, sources, stats
from .api import create_key
from .checker import check, combine
from .indicators import parse
from .models import Alert, ApiKey, Event, Feed, FeedEntry, FeedEvent, Report, Rule, User
from .related import graph, related
from .sources import Finding

PASSWORD = 'Correct-horse-42'


def reply(status=200, data=None):
    return MagicMock(status_code=status, json=lambda: data)


NO_KEYS = dict(MALTIVERSE_API_KEY='', VIRUSTOTAL_API_KEY='', URLHAUS_AUTH_KEY='', MISP_URL='', MISP_KEY='',
               AUTO_UPDATE_FEEDS=False, LIVE_DETAILS=False)


@override_settings(**NO_KEYS)
class Base(TestCase):
    def setUp(self):
        cache.clear()

    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_user('boss', password=PASSWORD, is_staff=True)
        cls.ravi = User.objects.create_user('ravi', password=PASSWORD)
        for domain in ('google.com', 'netflix.com', 'gmail.com'):
            Rule.objects.create(value=domain, action='allow')
        Rule.objects.create(value='bad.example', action='block', include_subdomains=True)


class AccessTests(Base):
    admin_pages = ['dashboard', 'failed_logins', 'employees', 'employee_add', 'rules', 'feeds', 'dashboard_data']

    def test_every_page_needs_login(self):
        for name in ['home', 'check', 'log', 'reports', 'report_add', 'alerts', 'api_keys', 'guide', 'search', 'find', 'password_change', *self.admin_pages]:
            for method in (self.client.get, self.client.post):
                response = method(reverse(name))
                self.assertEqual(response.status_code, 302, name)
                self.assertTrue(response.url.startswith('/login/'), name)

    def test_employee_cannot_use_admin_pages(self):
        self.client.force_login(self.ravi)
        urls = [reverse(n) for n in self.admin_pages]
        urls += [reverse(n, args=[self.admin.pk]) for n in ('employee_edit', 'employee_password')]
        for url in urls:
            self.assertEqual(self.client.get(url).status_code, 403, url)
            self.assertEqual(self.client.post(url).status_code, 403, url)

    def test_pages_render(self):
        self.client.force_login(self.admin)
        for name in ['check', 'log', 'reports', 'report_add', 'alerts', 'api_keys', 'password_change', *self.admin_pages]:
            self.assertEqual(self.client.get(reverse(name)).status_code, 200, name)
        for name in ('employee_edit', 'employee_password'):
            self.assertEqual(self.client.get(reverse(name, args=[self.ravi.pk])).status_code, 200, name)

    def test_logout_ends_session(self):
        self.client.force_login(self.ravi)
        self.client.post(reverse('logout'))
        self.assertEqual(self.client.get(reverse('log')).status_code, 302)

    def test_sql_injection_does_not_log_in(self):
        for name in ("ravi' -- ", "' or '1'='1"):
            self.client.post(reverse('login'), {'username': name, 'password': "' or '1'='1"})
            self.assertNotIn('_auth_user_id', self.client.session)

    def test_failed_admin_login_is_recorded_for_admins_only(self):
        self.client.post(reverse('login'), {'username': 'boss', 'password': 'nope'})
        event = Event.objects.get()
        self.assertEqual((event.kind, event.username, event.ip_address), ('login_failed', 'boss', '127.0.0.1'))
        self.client.force_login(self.ravi)
        self.assertNotContains(self.client.get(reverse('log')), 'boss')

    def test_repeated_failures_lock_out(self):
        for _ in range(5):
            self.client.post(reverse('login'), {'username': 'ravi', 'password': 'nope'})
        response = self.client.post(reverse('login'), {'username': 'ravi', 'password': PASSWORD})
        self.assertContains(response, 'Too many failed sign-in')
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_new_employee_must_change_password(self):
        self.client.force_login(self.admin)
        self.client.post(reverse('employee_add'), {
            'username': 'asha', 'password1': PASSWORD, 'password2': PASSWORD, 'email': 'asha@company.in'})
        asha = User.objects.get(username='asha')
        self.assertNotIn(PASSWORD, asha.password)
        self.assertFalse(asha.is_staff)
        self.client.logout()
        self.client.post(reverse('login'), {'username': 'asha', 'password': PASSWORD})
        self.assertRedirects(self.client.get(reverse('check')), reverse('password_change'))
        same = {'old_password': PASSWORD, 'new_password1': PASSWORD, 'new_password2': PASSWORD}
        self.client.post(reverse('password_change'), same)
        self.assertTrue(User.objects.get(pk=asha.pk).must_change_password)
        new = 'Another-horse-43'
        self.client.post(reverse('password_change'), {**same, 'new_password1': new, 'new_password2': new})
        self.assertEqual(self.client.get(reverse('check')).status_code, 200)

    def test_admin_cannot_demote_self_and_reset_ends_sessions(self):
        self.client.force_login(self.admin)
        self.client.post(reverse('employee_edit', args=[self.admin.pk]), {'first_name': 'B'})
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_staff and self.admin.is_active)
        other = self.client_class()
        other.force_login(self.ravi)
        new = 'Temp-horse-44'
        self.client.post(reverse('employee_password', args=[self.ravi.pk]),
                         {'new_password1': new, 'new_password2': new})
        self.ravi.refresh_from_db()
        self.assertTrue(self.ravi.must_change_password and self.ravi.check_password(new))
        self.assertEqual(other.get(reverse('log')).status_code, 302)


class InterfaceTests(Base):
    """What the pages offer, and that nobody is offered more than their role allows."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.meera = User.objects.create_user('meera', password=PASSWORD, department='Finance')
        cls.event = Event.objects.create(created_at=timezone.now(), user=cls.ravi, username='ravi', kind='domain_check', indicator='parcel-pay.example',
                                         indicator_type='domain', verdict='malicious', score=80, source='Reports')
        cls.waiting = Report.objects.create(
            title='Parcel text', indicator='parcel-pay.example', indicator_type='domain', severity='high', reported_by=cls.ravi)
        cls.feed = Feed.objects.create(name='Parcel feed', url='https://feed.test', format='text')

    def find(self, person, query):
        self.client.force_login(person)
        return [(r['group'], r['label']) for r in self.client.get(reverse('search'), {'q': query}).json()['results']]

    def test_search_follows_permissions(self):
        lookup, report = ('Earlier lookups', 'parcel-pay.example'), ('Threat reports', 'Parcel text')
        self.assertEqual(self.find(self.meera, 'parcel'), [lookup])  # A pending report is only for its reporter and administrators.
        self.assertEqual(self.find(self.ravi, 'parcel'), [report, lookup])
        self.assertEqual(self.find(self.admin, 'parcel'), [report, lookup, ('Threat feeds', 'Parcel feed')])
        for query in ('meera', 'finance', 'bad.example'):
            self.assertEqual(self.find(self.ravi, query), [], query)
            self.assertEqual(len(self.find(self.admin, query)), 1, query)
        self.assertEqual(self.find(self.admin, 'p'), [])

    def test_menu_follows_permissions(self):
        for person, shown in ((self.ravi, False), (self.admin, True)):
            self.client.force_login(person)
            page = self.client.get(reverse('check')).content.decode()
            for name in ('dashboard', 'feeds', 'rules', 'employees', 'failed_logins', 'employee_add'):
                self.assertEqual(f'href="{reverse(name)}"' in page, shown, name)

    def test_lookup_record(self):
        address = reverse('event', args=[self.event.pk])
        self.assertEqual(self.client.get(address).status_code, 302)
        self.client.force_login(self.meera)
        page = self.client.get(address)
        self.assertContains(page, 'parcel-pay.example')
        self.assertNotContains(page, 'Parcel text')
        failed = Event.objects.create(created_at=timezone.now(), kind='login_failed', username='ravi')
        self.assertEqual(self.client.get(reverse('event', args=[failed.pk])).status_code, 404)

    def test_link_fills_the_field_without_a_lookup(self):
        self.client.force_login(self.ravi)
        before = Event.objects.count()
        self.assertContains(self.client.get(reverse('check'), {'indicator': '"><script>x</script>'}), 'value="&quot;&gt;&lt;script&gt;')
        self.assertEqual(Event.objects.count(), before)

    def test_sorting(self):
        Event.objects.create(created_at=timezone.now(), user=self.ravi, username='ravi', kind='domain_check', indicator='a.example',
                             indicator_type='domain', verdict='low', score=6, source='Platform analysis')
        self.client.force_login(self.admin)

        def order(name, **query):
            return list(self.client.get(reverse(name), query).context['page'].object_list)
        self.assertEqual([e.score for e in order('log', sort='score')], [6, 80])
        self.assertEqual([e.score for e in order('log', sort='-score')], [80, 6])
        for unknown in ('password', 'user__password', '-'):
            self.assertEqual([e.score for e in order('log', sort=unknown)], [6, 80], unknown)
        User.objects.filter(pk=self.ravi.pk).update(last_login=timezone.now() - timedelta(days=400))
        for sort in ('signin', '-signin'):
            self.assertIsNone(order('employees', sort=sort)[-1].last_login)  # Never signed in goes last.
        for severity in ('low', 'critical', 'medium'):
            Report.objects.create(title=severity, indicator='x.example', indicator_type='domain', severity=severity, reported_by=self.ravi)
        self.assertEqual([r.severity for r in order('reports', sort='-severity')], ['critical', 'high', 'medium', 'low'])
        self.assertEqual([r.severity for r in order('reports', severity='high')], ['high'])

    def test_first_password_page_has_no_menu(self):
        new = User.objects.create_user('asha', password=PASSWORD, must_change_password=True)
        self.client.force_login(new)
        page = self.client.get(reverse('password_change'))
        self.assertTemplateUsed(page, 'threats/welcome.html')
        self.assertNotContains(page, reverse('log'))
        self.assertRedirects(self.client.get(reverse('search'), {'q': 'parcel'}), reverse('password_change'))

    def test_style_rules_allow_every_page(self):
        """The security policy refuses inline styles and scripts, so none may appear."""
        self.client.force_login(self.admin)
        addresses = [reverse(n) for n in ('dashboard', 'check', 'log', 'reports', 'report_add', 'alerts', 'feeds', 'rules', 'employees', 'guide')]
        for address in (*addresses, reverse('event', args=[self.event.pk]), reverse('report', args=[self.waiting.pk])):
            page = self.client.get(address).content.decode()
            self.assertNotRegex(page, r'<[^>]+\s(style|on[a-z]+)=', address)
            self.assertNotRegex(page, r'<script(?![^>]*(src=|application/json))', address)

    def test_graph_joins_what_is_related(self):
        self.assertIsNone(graph('domain', 'lonely.example', related('domain', 'lonely.example')))
        found = related('url', 'https://bad.example/pay')
        drawn = graph('url', 'https://bad.example/pay', found, ['203.0.113.9'])
        self.assertEqual([n['label'] for n in drawn['nodes']], ['https://bad.example/pay', 'bad.example', '203.0.113.9'])
        self.assertEqual(drawn['lines'], [['centre', 'bad.example'], ['centre', '203.0.113.9']])


class ParseTests(SimpleTestCase):
    def test_valid(self):
        for text, want in {
            'example.com.': ('domain', 'example.com'), 'https://WWW.Example.com/': ('domain', 'www.example.com'),
            'bücher.de': ('domain', 'xn--bcher-kva.de'), ' 8.8.8.8 ': ('ip', '8.8.8.8'),
            'http://8.8.8.8/': ('ip', '8.8.8.8'), '2001:4860:4860::8888': ('ip', '2001:4860:4860::8888'),
            'https://user:pw@Example.com:8080/A?b=1#frag': ('url', 'https://example.com:8080/A?b=1'),
            'example.com/login': ('url', 'http://example.com/login'),
            'https://google.com@evil.tk/x': ('url', 'https://evil.tk/x'), 'A' * 64: ('hash', 'a' * 64),
            'http://[2001:4860:4860::8888]:81/x': ('url', 'http://[2001:4860:4860::8888]:81/x'),
        }.items():
            self.assertEqual(parse(text), want, text)

    def test_invalid(self):
        for text in ['', 'com', '<script>alert(1)</script>', 'a b.com', 'a..com', '-a.com', 'x' * 64 + '.com',
                     "a'b.com", 'google.com\\.evil.tk', 'http://[bad', '1.2.3', 'http://a.com:99999/',
                     'javascript://a.com/x', 'ftp://a.com/', '127.0.0.1', '192.168.1.1', '::1', 'http://10.0.0.1/x',
                     'http://a.com/' + 'x' * 2048]:
            with self.assertRaises(ValueError, msg=text):
                parse(text)


class CheckerTests(Base):
    def test_lookalikes_are_not_safe(self):
        for domain in ('google.com.evil-login.tk', 'notgoogle.com', 'mail.com', 'x.com', 'sites.google.com',
                       'https://google.com/redirect'):
            self.assertEqual(check(domain).verdict, 'caution', domain)
        self.assertEqual(check('www.google.com').verdict, 'safe')
        self.assertEqual(check('a.b.bad.example').verdict, 'malicious')
        self.assertEqual(check('https://a.bad.example/x').verdict, 'malicious')
        self.assertEqual(check('notbad.example').verdict, 'caution')

    def test_block_beats_allow(self):
        Rule.objects.create(value='ok.bad.example', action='allow')
        self.assertEqual(check('ok.bad.example').verdict, 'malicious')

    def test_combine(self):
        def f(*scores):
            return combine([Finding(str(i), score, '') for i, score in enumerate(scores)])[:2]
        self.assertEqual(f(), ('caution', None))
        self.assertEqual(f(None, None), ('caution', None))
        self.assertEqual(f(None, 0), ('safe', 5))
        self.assertEqual(f(0, 30), ('suspicious', 30))
        self.assertEqual(f(0, 90), ('malicious', 90))
        self.assertEqual(f(100, 95, 50), ('malicious', 100))

    def ask(self, name, *replies, kind='domain', value='unknown.org'):
        keys = dict(MALTIVERSE_API_KEY='k', VIRUSTOTAL_API_KEY='k', URLHAUS_AUTH_KEY='k')
        cache.clear()
        with override_settings(**keys), patch('threats.sources.requests.request', side_effect=replies) as call:
            finding = sources.ask(name, kind, value)
        self.request = call.call_args
        return finding

    def test_problems_never_count_as_safe(self):
        import requests
        for name in ('Maltiverse', 'VirusTotal', 'URLhaus'):
            for bad in (reply(401), reply(429), reply(500), reply(302), reply(200, []), requests.Timeout()):
                finding = self.ask(name, bad)
                self.assertEqual((finding.score, finding.answered), (None, False), (name, bad))
            self.assertEqual(self.ask(name, reply(404)).score, None)
        for data in ({'status': 'fail', 'message': 'Quota exceeded'}, {'classification': 'neutral', 'tag': 5}, {}):
            self.assertIsNone(self.ask('Maltiverse', reply(200, data)).score)
        self.assertIsNone(self.ask('VirusTotal', reply(200, {})).score)
        self.assertIsNone(self.ask('URLhaus', reply(200, {'query_status': 'no_results'})).score)

    def test_maltiverse(self):
        for data, score in [
            ({'classification': 'malicious'}, 90), ({'classification': 'suspicious'}, 50),
            ({'classification': 'neutral'}, 0), ({'classification': 'whitelist'}, 0),
            ({'classification': 'neutral', 'is_phishing': True}, 80),
            ({'classification': 'suspicious', 'blacklist': [{'labels': ['compromised']}]}, 80),
        ]:
            self.assertEqual(self.ask('Maltiverse', reply(200, data)).score, score, data)

    def test_virustotal(self):
        def stats(**values):
            return reply(200, {'data': {'attributes': {'last_analysis_stats': values}}})
        for values, score in [(dict(malicious=12, harmless=60), 97), (dict(malicious=1, harmless=60), 30),
                              (dict(malicious=0, harmless=60), 0), (dict(undetected=2), None)]:
            self.assertEqual(self.ask('VirusTotal', stats(**values)).score, score, values)
        self.ask('VirusTotal', reply(404), kind='url', value='http://a.com/?x')
        self.assertEqual(self.request.args, ('GET', 'https://www.virustotal.com/api/v3/urls/aHR0cDovL2EuY29tLz94'))

    def test_urlhaus(self):
        ok = {'query_status': 'ok'}
        self.assertEqual(self.ask('URLhaus', reply(200, ok)).score, 55)
        self.assertEqual(self.ask('URLhaus', reply(200, {**ok, 'blacklists': {'spamhaus_dbl': 'phishing_domain'}})).score, 85)
        self.assertEqual(self.ask('URLhaus', reply(200, {**ok, 'url_status': 'online'}), kind='url').score, 95)
        self.assertEqual(self.ask('URLhaus', reply(200, ok), kind='hash', value='a' * 32).score, 100)
        self.assertEqual(self.request.kwargs['data'], {'md5_hash': 'a' * 32})

    def test_url_uses_host_reputation_and_cache(self):
        def answer(method, url, **kwargs):
            bad = kwargs['data'].get('host') == 'evil.org'
            return reply(200, {'query_status': 'ok' if bad else 'no_results'})
        with override_settings(URLHAUS_AUTH_KEY='k'), \
                patch('threats.sources.requests.request', side_effect=answer) as call:
            result = check('http://evil.org/page')
            self.assertEqual((result.verdict, result.score), ('suspicious', 55))
            check('http://evil.org/page')
            self.assertEqual(call.call_count, 2)

    def test_misp(self):
        client = MagicMock()
        with override_settings(MISP_URL='https://m', MISP_KEY='k'), patch('threats.sources.misp_client', return_value=client):
            client.search.return_value = [SimpleNamespace(value='Evil.org|1.1.1.1', event_id=4)]
            self.assertEqual(sources.ask('MISP', 'domain', 'evil.org').score, 80)
            cache.clear()
            client.search.return_value = [SimpleNamespace(value='notevil.org', event_id=4)]
            self.assertIsNone(sources.ask('MISP', 'domain', 'evil.org').score)
            cache.clear()
            client.search.return_value = {'errors': (403, 'no')}
            self.assertFalse(sources.ask('MISP', 'domain', 'evil.org').answered)


RDAP_LISTS = {'dns': [[['org', 'com'], ['https://rdap.test/']]], 'ipv4': [[['198.0.0.0/8'], ['https://wide.test/']],
                                                                        [['198.51.0.0/16'], ['https://near.test/']]]}


def rdap_domain(days, **extra):
    return {
        'status': ['active'], 'nameservers': [{'ldhName': 'NS1.TEST.'}], 'secureDNS': {'delegationSigned': True},
        'events': [{'eventAction': 'registration', 'eventDate': (timezone.now() - timedelta(days=days)).isoformat()}],
        'entities': [{'roles': ['registrar'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Good Names Ltd']]], 'entities': [
            {'roles': ['abuse'], 'vcardArray': ['vcard', [['email', {}, 'text', 'abuse@names.test']]]}]}], **extra}


class DetailTests(Base):
    """Every outside call is replaced, so these tests need no network."""

    def registration(self, record, domain='shop.example.org'):
        with patch('threats.details.rdap_servers', RDAP_LISTS.get), \
                patch('threats.details.fetch_json', return_value=record) as fetch:
            section, _ = details.fetch('registration', domain)
        return section, fetch

    def test_registration(self):
        section, fetch = self.registration(rdap_domain(4000))
        self.assertEqual(fetch.call_args[0][0], 'https://rdap.test/domain/example.org')
        rows = dict(section.rows)
        self.assertEqual((rows['Registrar'], rows['Report abuse to'], rows['DNSSEC'], rows['Name servers']),
                         (['Good Names Ltd'], ['abuse@names.test'], ['Signed'], ['ns1.test']))
        self.assertIn('10 years ago', rows['Registered'][0])
        self.assertIn('established', section.facts)
        section, _ = self.registration(rdap_domain(3, status=['client hold']))
        self.assertEqual(sorted(points for points, _ in section.warnings), [30, 35])
        self.assertNotIn('established', section.facts)

    def test_missing_and_broken_answers_are_named(self):
        self.assertEqual(self.registration(None)[0].status, 'empty')
        self.assertEqual(self.registration({}, 'name.de')[0].status, 'empty')
        self.assertEqual(self.registration({'entities': 'x'})[0].status, 'failed')
        with patch('threats.details.requests.get', side_effect=sources.requests.Timeout):
            section, keep = details.fetch('file', 'a' * 64)
        self.assertEqual((section.status, keep), ('failed', details.FAILED_SECONDS))

    def test_nearest_address_registry_is_asked(self):
        with patch('threats.details.rdap_servers', RDAP_LISTS.get), \
                patch('threats.details.fetch_json', return_value={'name': 'NET', 'startAddress': 'a', 'endAddress': 'b'}) as fetch:
            details.fetch('network', '198.51.100.7')
        self.assertEqual(fetch.call_args[0][0], 'https://near.test/ip/198.51.100.7')

    def test_internal_names_and_addresses_are_never_contacted(self):
        with patch('threats.details.resolver') as resolver, patch('threats.details.socket.create_connection') as connect:
            for name in ('postgres.railway.internal', 'server.local'):
                for key in ('dns', 'certificate', 'hosting'):
                    self.assertEqual(details.fetch(key, name)[0].status, 'empty')
            resolver.assert_not_called()
            with patch('threats.details.records', side_effect=lambda n, k: ['10.0.0.5', '127.0.0.1'] if k == 'A' else ['fd12::1']):
                self.assertEqual(details.addresses_of('example.org'), [])
                self.assertEqual(details.fetch('certificate', 'example.org')[0].status, 'empty')
            connect.assert_not_called()

    def test_only_the_host_of_a_url_is_sent_out(self):
        plan = details.plan('url', 'https://example.org/reset?token=secret')
        self.assertEqual({value for key, value in plan if key != 'url'}, {'example.org'})

    def test_certificate_log_is_asked_rarely(self):
        details._slots.clear()
        with patch('threats.details.fetch_json', return_value=[{'name_value': 'a.example.org\nevil.test', 'not_before': '2026-01-01T00:00:00'}]):
            first = [details.fetch('names', 'example.org')[0] for _ in range(5)]
        details._slots.clear()
        self.assertEqual([s.status for s in first], ['ok'] * 4 + ['failed'])
        self.assertEqual(dict(first[0].rows)['Names in use'], ['a.example.org'])

    def test_location_is_read_from_the_downloaded_files(self):
        month = timezone.localdate().replace(day=1)
        city = {'city': {'names': {'en': 'Pune'}}, 'subdivisions': [{'names': {'en': 'Maharashtra'}}], 'country': {'names': {'en': 'India'}}}
        asn = {'autonomous_system_number': 64500, 'autonomous_system_organization': 'Example Net'}
        with patch.dict(geo._readers, {'city': (month, {'198.51.100.7': city}), 'asn': (month, {'198.51.100.7': asn})}):
            self.assertEqual(geo.locate('198.51.100.7'), {'place': 'Pune, Maharashtra, India', 'network': 'AS64500 Example Net'})
            self.assertEqual(geo.locate('198.51.100.8'), {'place': None, 'network': None})


def part(key, **fields):
    return details.Section(key, key.title(), 'Test', status=fields.pop('status', 'ok'), **fields)


GOOD_SITE = [part('registration', facts=('established',)), part('dns', facts=('online',), addresses=('198.51.100.7',))]


class AssessmentTests(Base):
    def setUp(self):
        super().setUp()
        self.feed = Feed.objects.create(name='Loaded', url='https://a.test', format='text', entry_count=1)

    def verdict(self, kind, value, sections):
        result = assess.assess(kind, value, sections)
        return result.verdict, result.score

    def test_low_risk_needs_evidence(self):
        self.assertEqual(self.verdict('domain', 'plain.org', GOOD_SITE), ('low', 21))
        self.assertEqual(self.verdict('domain', 'plain.org', GOOD_SITE[:1])[0], 'caution')
        self.assertEqual(self.verdict('domain', 'plain.org', GOOD_SITE[1:])[0], 'caution')
        self.assertEqual(self.verdict('domain', 'plain.org', [part('dns', status='failed')])[0], 'caution')
        self.assertEqual(self.verdict('url', 'https://me.github.io/x', GOOD_SITE)[0], 'caution')
        self.assertEqual(self.verdict('url', 'https://sites.google.com/x', GOOD_SITE)[0], 'caution')
        self.feed.delete()
        self.assertEqual(self.verdict('domain', 'plain.org', GOOD_SITE)[0], 'caution')

    def test_warning_signs_add_up_but_never_reach_malicious(self):
        self.assertEqual(self.verdict('domain', 'paypa1.com', GOOD_SITE)[0], 'suspicious')
        self.assertEqual(self.verdict('domain', 'paypal-login.com', GOOD_SITE)[0], 'suspicious')
        many = [part('registration', warnings=((35, 'a'), (30, 'b'), (30, 'c')))]
        self.assertEqual(self.verdict('domain', 'paypal-login.com', many), ('suspicious', 65))
        FeedEntry.objects.create(feed=self.feed, indicator_type='ip', value='198.51.100.7', digest=feeds.digest('198.51.100.7'))
        self.assertEqual(self.verdict('domain', 'plain.org', GOOD_SITE), ('suspicious', 60))

    def test_every_result_has_a_score_in_the_right_band(self):
        bands = {'low': range(5, 30), 'caution': range(30, 50), 'suspicious': range(50, 66), 'malicious': range(70, 101)}
        strong = [part('registration', facts=('established', 'long established')),
                  part('dns', facts=('online', 'popular')), part('certificate', facts=('trusted certificate',))]
        address = [part('ip', facts=('checked', 'named'))]
        cases = [('domain', 'plain.org', s) for s in ([], GOOD_SITE, strong, [part('dns', warnings=((29, 'a'),))],
                                                     [*GOOD_SITE, part('x', warnings=((29, 'a'),))], [part('x', warnings=((90, 'a'),))])]
        cases += [('ip', '1.1.1.1', s) for s in ([], address)] + [('url', 'https://plain.org/a', s) for s in ([], strong)]
        cases += [('hash', 'a' * 64, [part('file', status='empty')])]
        for case in cases:
            verdict, score = self.verdict(*case)
            self.assertIn(score, bands[verdict], case)
        self.assertLess(self.verdict('domain', 'plain.org', strong)[1], self.verdict('domain', 'plain.org', GOOD_SITE)[1])

    def test_lookup_without_live_details_has_a_score(self):
        self.client.force_login(self.ravi)
        for value, score in (('plain.org', 35), ('a' * 64, 45), ('google.com', 5), ('bad.example', 100)):
            page = self.client.post(reverse('check'), {'indicator': value})
            self.assertContains(page, f'<strong>{score}</strong><small>/100</small>')
            self.assertEqual(Event.objects.first().score, score)
        self.assertFalse(Event.objects.filter(score=None).exists())

    def test_lists_cover_subdomains_and_new_endings(self):
        def add(*values):
            for value in values:
                FeedEntry.objects.create(feed=self.feed, indicator_type='domain', value=value, digest=feeds.digest(value))
        add('casino-site.org', 'github.io')
        self.assertEqual(check('m.casino-site.org').source, 'Loaded')
        self.assertEqual(check('someone.github.io').verdict, 'caution')
        add('filmsite.one', 'filmsite.xyz', 'filmsite.co.in')
        result = assess.assess('domain', 'filmsite.com', GOOD_SITE)
        self.assertEqual((result.verdict, result.score), ('suspicious', 50))
        self.assertIn('3 other addresses', result.summary)

    def test_real_brands_are_not_flagged(self):
        for host in ('google.com', 'google.co.in', 'mail.google.com', 'pineapple.org', 'chased.org', 'plain.org'):
            self.assertEqual(assess.name_warnings(host), [], host)
        for host in ('g00gle.com', 'gooogle.com', 'rnicrosoft.com', 'paypal.evil.org', 'secure-hdfcbank.net', 'xn--pple-43d.com'):
            self.assertTrue(assess.name_warnings(host), host)

    def test_unknown_file_is_never_low_risk(self):
        value = 'a' * 64
        for section in (part('file', status='empty'), part('file', status='failed'), part('file')):
            self.assertEqual(self.verdict('hash', value, [section]), ('caution', 45))
        self.assertEqual(self.verdict('hash', value, [part('file', facts=('known file',))]), ('low', 10))
        self.assertEqual(self.verdict('hash', value, [part('file', facts=('malware',))]), ('malicious', 90))

    def test_slow_certificate_log_does_not_hold_up_the_verdict(self):
        event = Event.objects.create(kind='domain_check', indicator_type='domain', indicator='plain.org', verdict='caution',
                                     source='Internal sources', created_at=timezone.now())
        self.client.force_login(self.ravi)
        with patch('threats.details.collect', return_value=[*GOOD_SITE, part('names', status='pending')]):
            page = self.client.get(reverse('check_details', args=[event.pk]))
        self.assertContains(page, 'Low risk')
        self.assertContains(page, 'data-more')

    def test_known_files(self):
        for record, fact in (({'hashlookup:trust': 0}, ()), ({'hashlookup:trust': 80}, ('known file',)),
                             ({'ProductCode': {'ApplicationType': 'Hacker Tool'}}, ()),
                             ({'KnownMalicious': 'list', 'hashlookup:trust': 90}, ('malware',))):
            with patch('threats.details.fetch_json', return_value=record):
                self.assertEqual(details.fetch('file', 'a' * 64)[0].facts, fact)

    @override_settings(LIVE_DETAILS=True)
    def test_page_fills_in_and_log_is_updated_once(self):
        waiting = [part('registration', status='pending'), GOOD_SITE[1]]
        self.client.force_login(self.ravi)
        with patch('threats.details.collect', return_value=waiting), patch('threats.details.when_ready') as when_ready:
            page = self.client.post(reverse('check'), {'indicator': 'plain.org'})
        self.assertContains(page, 'Analysing')
        self.assertNotContains(page, 'Unverified')
        event = Event.objects.get()
        url = reverse('check_details', args=[event.pk])
        self.assertContains(page, f'data-more="{url}"')
        with patch('threats.details.collect', return_value=GOOD_SITE):
            with patch('threats.activity.close_old_connections'):
                when_ready.call_args[0][2]()  # The background step, as if the user had left.
            event.refresh_from_db()
            self.assertEqual((event.verdict, event.source), ('low', assess.SOURCE))
            page = self.client.get(url)
        self.assertContains(page, 'Low risk')
        self.assertNotContains(page, 'data-more')
        with patch('threats.details.collect', return_value=[part('registration', warnings=((50, 'x'),))]):
            self.client.get(url)
        event.refresh_from_db()
        self.assertEqual(event.verdict, 'low')  # A later look doesn't rewrite the log.
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 302)

    @override_settings(LIVE_DETAILS=True)
    def test_a_known_threat_keeps_its_verdict(self):
        with patch('threats.details.collect', return_value=GOOD_SITE):
            self.client.force_login(self.ravi)
            page = self.client.post(reverse('check'), {'indicator': 'bad.example'})
        self.assertContains(page, 'Blocklist: Matches the blocked entry bad.example.')
        self.assertNotContains(page, 'It is not in any of your active threat feeds')
        event = Event.objects.get()
        self.assertEqual((event.verdict, event.score, event.source), ('malicious', 100, 'Blocklist'))

    def test_related_threats(self):
        campaign = FeedEvent.objects.create(feed=self.feed, uuid=uuid4(), title='Fake parcel', date='2026-01-01', timestamp=1)
        for value in ('evil.org', 'other-evil.org'):
            FeedEntry.objects.create(feed=self.feed, event=campaign, indicator_type='domain', value=value, digest=feeds.digest(value))
        self.client.force_login(self.ravi)
        page = self.client.post(reverse('check'), {'indicator': 'evil.org'})
        self.assertContains(page, 'other-evil.org')
        self.assertContains(page, 'Fake parcel')


class PoolTests(SimpleTestCase):
    """Many people at once: pages answer at once, and the same lookup is fetched only once."""

    @override_settings(LIVE_DETAILS=True)
    def test_shared_work(self):
        cache.clear()
        gate, calls, done = threading.Event(), [], threading.Event()

        def slow(value):
            calls.append(value)
            gate.wait(5)
            return details.Found(rows=[('A', ['b'])])
        with patch.dict(details.SECTIONS, {k: (*v[:2], slow, v[3]) for k, v in details.SECTIONS.items()}):
            started = time.monotonic()
            with ThreadPoolExecutor(20) as people:
                answers = list(people.map(lambda _: details.collect('ip', '198.51.100.7'), range(100)))
            self.assertLess(time.monotonic() - started, 2)
            self.assertTrue(all(details.is_pending(sections) for sections in answers))
            details.when_ready('ip', '198.51.100.7', done.set)
            self.assertFalse(done.wait(0.2))
            gate.set()
            self.assertTrue(done.wait(5))
            self.assertFalse(details.is_pending(details.collect('ip', '198.51.100.7')))
        self.assertEqual(len(calls), 2)
        self.assertFalse(details._running)

    @override_settings(LIVE_DETAILS=True)
    def test_overload_and_old_entries(self):
        cache.clear()
        with patch('threats.details.MAX_WAITING', 0):
            self.assertEqual({s.status for s in details.collect('ip', '198.51.100.9')}, {'failed'})
        self.assertEqual(details.collect('url', 'not a url'), [])


class LogTests(Base):
    def test_checks_are_logged_under_the_right_person(self):
        first, second = self.client_class(), self.client_class()
        first.force_login(self.ravi)
        second.force_login(self.admin)
        first.post(reverse('check'), {'indicator': 'bad.example'})
        event = Event.objects.get()
        self.assertEqual((event.user, event.verdict), (self.ravi, 'malicious'))
        self.assertContains(second.get(reverse('log')), 'bad.example')

    def test_script_is_rejected_and_escaped(self):
        self.client.force_login(self.ravi)
        attack = '<script>alert(1)</script>'
        self.assertNotContains(self.client.post(reverse('check'), {'indicator': attack}), attack)
        self.assertFalse(Event.objects.exists())
        Event.objects.create(kind='domain_check', indicator=attack, username=attack, created_at=timezone.now())
        self.assertNotContains(self.client.get(reverse('log')), attack)

    def test_only_safe_results_have_a_link(self):
        self.client.force_login(self.ravi)
        self.assertContains(self.client.post(reverse('check'), {'indicator': 'google.com'}), 'href="https://google.com"')
        self.assertNotContains(self.client.post(reverse('check'), {'indicator': 'who.org'}), 'href="https://who.org"')


class LogFilterTests(Base):
    def test_filters_and_csv(self):
        now = timezone.now()
        for user, value, verdict in [('ravi', 'one.org', 'safe'), ('asha', 'two.org', 'malicious'),
                                     ('=cmd()', 'three.org', 'malicious')]:
            Event.objects.create(kind='domain_check', indicator_type='domain', indicator=value, username=user,
                                 verdict=verdict, created_at=now)
        self.client.force_login(self.ravi)
        page = self.client.get(reverse('log'), {'q': 'two', 'verdict': 'malicious'})
        self.assertContains(page, 'two.org')
        self.assertNotContains(page, 'three.org')
        today = timezone.localdate().isoformat()
        self.assertContains(self.client.get(reverse('log'), {'start': today, 'end': today}), 'one.org')
        self.assertNotContains(self.client.get(reverse('log'), {'end': '2020-01-01'}), 'one.org')
        self.assertEqual(self.client.get(reverse('log'), {'start': 'junk'}).status_code, 200)
        self.assertEqual(self.client.get(reverse('log_export')).status_code, 403)
        self.client.force_login(self.admin)
        text = self.client.get(reverse('log_export'), {'verdict': 'malicious'}).content.decode()
        self.assertIn("'=cmd()", text)
        self.assertNotIn('one.org', text)


class RuleTests(Base):
    def test_add_and_remove(self):
        self.client.force_login(self.admin)
        url = reverse('rules')
        self.client.post(url, {'indicator': 'www.evil.org', 'action': 'block', 'include_subdomains': 'on'})
        rule = Rule.objects.get(value='evil.org')
        self.assertEqual(check('x.evil.org').verdict, 'malicious')
        self.assertContains(self.client.post(url, {'indicator': 'evil.org', 'action': 'allow'}), 'already on a list')
        self.assertContains(self.client.post(url, {'indicator': 'http://a.com/x', 'action': 'block'}), 'whole domains')
        self.client.post(url, {'indicator': '8.8.8.8', 'action': 'block', 'include_subdomains': 'on'})
        self.assertFalse(Rule.objects.get(value='8.8.8.8').include_subdomains)
        delete = reverse('rule_delete', args=[rule.pk])
        self.assertEqual(self.client.get(delete).status_code, 405)
        self.client.post(delete)
        self.assertFalse(Rule.objects.filter(value='evil.org').exists())
        self.client.force_login(self.ravi)
        self.assertEqual(self.client.post(reverse('rule_delete', args=[Rule.objects.first().pk])).status_code, 403)


class OrganisationTests(TestCase):
    @override_settings(ORGANISATION_NAME='Example Corporation')
    def test_name_is_shown(self):
        self.assertContains(self.client.get('/login/'), 'Example Corporation')
        self.client.force_login(User.objects.create_user('ann', password='x'))
        self.assertContains(self.client.get('/check/'), 'Example Corporation')


class ReportTests(Base):
    def setUp(self):
        super().setUp()
        self.asha = User.objects.create_user('asha', password=PASSWORD)
        self.client.force_login(self.ravi)
        self.client.post(reverse('report_add'), {
            'indicator': 'Evil.org', 'title': 'Fake bank page', 'severity': 'high',
            'description': 'It asked for my PIN', 'tags': 'Phishing, email,phishing,'})
        self.report = Report.objects.get()
        self.url = reverse('report', args=[self.report.pk])

    def review(self, **data):
        self.client.force_login(self.admin)
        return self.client.post(reverse('report_review', args=[self.report.pk]), data)

    def test_pending_report_is_private_and_not_used(self):
        self.assertEqual((self.report.indicator, self.report.tags, self.report.status),
                         ('evil.org', 'phishing,email', 'pending'))
        self.assertTrue(Alert.objects.filter(user=self.admin).exists())
        self.assertEqual(self.client.get(self.url).status_code, 200)
        self.assertEqual(check('evil.org').verdict, 'caution')
        self.assertContains(self.client.post(reverse('report_add'), {
            'indicator': 'evil.org', 'title': 'x', 'severity': 'low', 'description': 'x'}), 'already been reported')
        self.client.force_login(self.asha)
        self.assertEqual(self.client.get(self.url).status_code, 404)
        self.assertEqual(self.client.post(self.url, {'text': 'hi'}).status_code, 404)
        self.assertNotContains(self.client.get(reverse('reports')), 'Fake bank page')
        for name in ('report_review', 'report_share'):
            self.assertEqual(self.client.post(reverse(name, args=[self.report.pk])).status_code, 403)
        self.assertEqual(self.client.get(reverse('reports_export')).status_code, 403)

    def test_approval_shares_with_everyone(self):
        self.review(decision='approved')
        self.assertEqual({a.user.username for a in Alert.objects.filter(text__contains='Fake bank')},
                         {'boss', 'ravi', 'asha'})
        result = check('www.evil.org')
        self.assertEqual((result.verdict, result.score, result.source), ('malicious', 85, 'Internal report'))
        self.assertEqual(check('http://evil.org/x').verdict, 'malicious')
        self.client.force_login(self.asha)
        self.client.post(self.url, {'text': 'Same here <b>'})
        self.assertContains(self.client.get(self.url), 'Same here &lt;b&gt;')
        self.assertTrue(Alert.objects.filter(user=self.ravi, text__contains='commented').exists())
        self.client.post(reverse('alerts'))
        self.assertFalse(self.asha.alerts.filter(read=False).exists())
        self.assertTrue(self.ravi.alerts.filter(read=False).exists())
        self.review(decision='rejected', note='Not a threat')
        self.assertEqual(check('evil.org').verdict, 'caution')

    def test_approval_can_block(self):
        Rule.objects.create(value='evil.org', action='allow')
        self.review(decision='approved', add_to_blocklist='on')
        self.assertEqual(check('a.evil.org').source, 'Blocklist')

    def test_invalid_review_changes_nothing(self):
        self.review(decision='maybe')
        self.report.refresh_from_db()
        self.assertEqual(self.report.status, 'pending')

    def test_stix_export(self):
        import stix2
        now = timezone.now()
        for kind, value in [('url', "http://a.org/?q='x\\"), ('hash', 'a' * 64), ('hash', 'b' * 40), ('hash', 'c' * 32),
                            ('ip', '8.8.8.8'), ('ip', '2001:4860:4860::8888')]:
            Report.objects.create(indicator_type=kind, indicator=value, title='t', description='d',
                                  status='approved', reviewed_at=now)
        self.review(decision='approved')
        text = self.client.get(reverse('reports_export')).content.decode()
        bundle = stix2.parse(text)
        self.assertEqual(len(bundle.objects), 7)
        self.assertNotIn('ravi', text)
        patterns = {o['pattern'] for o in json.loads(text)['objects']}
        self.assertIn("[domain-name:value = 'evil.org']", patterns)
        self.assertIn("[ipv6-addr:value = '2001:4860:4860::8888']", patterns)

    def test_misp_share(self):
        share = reverse('report_share', args=[self.report.pk])
        client = MagicMock()
        keys = override_settings(MISP_URL='https://m', MISP_KEY='k')
        with keys, patch('threats.sources.misp_client', return_value=client):
            self.client.force_login(self.admin)
            self.assertEqual(self.client.post(share).status_code, 404)
            self.review(decision='approved')
            client.add_event.return_value, client.event_exists.return_value = {'errors': (403, 'no')}, False
            self.assertContains(self.client.post(share, follow=True), 'MISP refused')
            self.report.refresh_from_db()
            self.assertIsNone(self.report.shared_to_misp_at)
            client.add_event.return_value = {'Event': {}}
            self.client.post(share)
            self.report.refresh_from_db()
            self.assertIsNotNone(self.report.shared_to_misp_at)
            event = client.add_event.call_args.args[0].to_json()
            self.assertIn('evil.org', event)
            self.assertNotIn('ravi', event)
            client.publish.assert_not_called()


MISP_ID = '39c01a8b-90c3-4b92-bc20-77756ad24c39'


class FeedTests(Base):
    def setUp(self):
        super().setUp()
        self.feed = Feed.objects.create(name='F', url='https://feed.example', format='misp')
        self.files = {
            'manifest.json': {MISP_ID: {'timestamp': '100'}, '../../etc/passwd': {'timestamp': '1'}},
            f'{MISP_ID}.json': {'Event': {
                'info': 'Campaign <x>', 'date': '2026-12-10', 'Tag': [{'name': 'tlp:clear'}],
                'Attribute': [
                    {'type': 'domain', 'value': 'Evil-feed.org', 'to_ids': True},
                    {'type': 'domain', 'value': 'news.org', 'to_ids': False},
                    {'type': 'domain|ip', 'value': 'two.org|9.9.9.9', 'to_ids': True},
                    {'type': 'ip-dst', 'value': '10.0.0.1', 'to_ids': True},
                    {'type': 'comment', 'value': 'x', 'to_ids': True}],
                'Object': [{'Attribute': [{'type': 'sha256', 'value': 'a' * 64, 'to_ids': True}]}]}}}

    def update(self, feed=None):
        self.asked = []

        def get(url, **kwargs):
            name = url.rsplit('/', 1)[-1]
            self.asked.append(url)
            body = self.files.get(name)
            response = MagicMock(status_code=200 if body is not None else 404, url=url)
            response.iter_content.return_value = [body.encode() if isinstance(body, str) else json.dumps(body).encode()]
            response.__enter__.return_value = response
            return response
        with patch('threats.feeds.requests.get', side_effect=get):
            worked = feeds.update(feed or self.feed)
        (feed or self.feed).refresh_from_db()
        return worked

    def test_misp_feed(self):
        self.assertTrue(self.update())
        self.assertEqual(set(FeedEntry.objects.values_list('value', flat=True)),
                         {'evil-feed.org', 'two.org', '9.9.9.9', 'a' * 64})
        self.assertFalse(any('passwd' in url for url in self.asked))
        result = check('www.evil-feed.org')
        self.assertEqual((result.verdict, result.score, result.source, result.detail), ('malicious', 80, 'F', 'Campaign <x>'))
        self.assertEqual(check('https://evil-feed.org/login').verdict, 'malicious')
        self.assertEqual(check('A' * 64).verdict, 'malicious')
        self.assertEqual(check('news.org').verdict, 'caution')
        self.client.force_login(self.ravi)
        self.assertContains(self.client.get(reverse('feed', args=[self.feed.pk])), 'Campaign &lt;x&gt;')
        self.update()
        self.assertEqual(len(self.asked), 1)
        self.files['manifest.json'] = {}
        self.update()
        self.assertFalse(FeedEntry.objects.exists())

    def test_turned_off_feed_is_ignored(self):
        self.update()
        self.client.force_login(self.admin)
        self.client.post(reverse('feed_action', args=[self.feed.pk]), {'action': 'disable'})
        self.assertEqual(check('evil-feed.org').verdict, 'caution')

    def test_text_feed_keeps_old_entries_on_failure(self):
        feed = Feed.objects.create(name='T', url='https://feed.example/list.txt', format='text')
        self.files['list.txt'] = '# note\n9.9.9.9\t5\nhttp://a.org/x\njunk\n'
        self.assertTrue(self.update(feed))
        self.assertEqual(feed.entry_count, 2)
        for bad in ('', None):
            self.files['list.txt'] = bad
            self.assertFalse(self.update(feed))
            self.assertTrue(feed.error)
            self.assertEqual(feed.entry_count, 2)

    def test_titles_made_from_file_names(self):
        for title, want in (('lost_parcel_20261210_iocs', 'Lost parcel'), ('APT_x report', 'APT_x report'),
                            ('plain', 'plain'), ('_20261210', '_20261210')):
            self.assertEqual(feeds.readable(title), want)

    def test_running_update_is_not_started_twice(self):
        Feed.objects.filter(pk=self.feed.pk).update(started_at=timezone.now())
        self.assertFalse(self.update())
        self.assertEqual(self.asked, [])

    def test_updates_only_when_due(self):
        with override_settings(AUTO_UPDATE_FEEDS=True), patch('threats.feeds.update_in_background') as start:
            feeds.update_if_due()
            self.assertEqual(start.call_args.args[0], [self.feed])
            Feed.objects.update(updated_at=timezone.now(), attempted_at=timezone.now())
            feeds.update_if_due()
            self.assertEqual(start.call_args.args[0], [])


class ApiTests(Base):
    def setUp(self):
        super().setUp()
        self.key = create_key(self.ravi, 'script')

    def call(self, name, data=None, key=None, **query):
        headers = {'Authorization': f'Bearer {key or self.key}'}
        url = reverse('api_' + name)
        if data is None:
            return self.client.get(url, query, headers=headers)
        return self.client.post(url, data, content_type='application/json', headers=headers)

    def test_key_is_required_and_not_stored(self):
        self.assertFalse(ApiKey.objects.filter(digest=self.key).exists())
        self.client.force_login(self.admin)
        for name in ('check', 'reports', 'log', 'indicators', 'stats'):
            self.assertEqual(self.client.get(reverse('api_' + name)).status_code, 401, name)
            self.assertEqual(self.call(name, key='wrong').status_code, 401, name)
        User.objects.filter(pk=self.ravi.pk).update(is_active=False)
        self.assertEqual(self.call('log').status_code, 401)

    def test_check_and_log(self):
        reply = self.call('check', {'indicator': 'bad.example'})
        self.assertEqual((reply.status_code, reply.json()['verdict'], reply.json()['score']), (200, 'malicious', 100))
        self.assertEqual(Event.objects.get().user, self.ravi)
        self.assertEqual(self.call('log', verdict='malicious').json()['count'], 1)
        self.assertEqual(self.call('log', verdict='safe').json()['count'], 0)
        for bad in ({}, {'indicator': 'x y'}, {'indicator': 5}, []):
            self.assertEqual(self.call('check', bad).status_code, 400, bad)
        self.assertEqual(self.call('check').status_code, 405)

    def test_reports_follow_the_same_rules(self):
        reply = self.call('reports', {'indicator': 'evil.org', 'title': 'T', 'description': 'D', 'tags': ['a', 'b']})
        self.assertEqual((reply.status_code, reply.json()['status'], reply.json()['tags']), (201, 'pending', ['a', 'b']))
        other = create_key(User.objects.create_user('asha', password=PASSWORD), 'k')
        self.assertEqual(self.call('reports', key=other).json()['count'], 0)
        self.assertEqual(self.call('reports').json()['count'], 1)
        self.assertNotIn('evil.org', [i['indicator'] for i in self.call('indicators').json()['results']])
        Report.objects.update(status='approved')
        self.assertEqual({i['indicator'] for i in self.call('indicators').json()['results']}, {'evil.org', 'bad.example'})
        self.assertEqual(self.call('stats').status_code, 403)
        self.assertEqual(self.call('stats', key=create_key(self.admin, 'k')).status_code, 200)

    def test_rate_limit(self):
        with patch('threats.api.REQUESTS_PER_MINUTE', 2):
            codes = [self.call('log').status_code for _ in range(4)]
        self.assertIn(429, codes)

    def test_key_page(self):
        self.client.force_login(self.ravi)
        page = self.client.post(reverse('api_keys'), {'name': 'new'})
        self.assertEqual(self.call('log', key=page.context['new_key']).status_code, 200)
        self.assertNotContains(self.client.get(reverse('api_keys')), page.context['new_key'])
        self.client.force_login(self.admin)
        url = reverse('api_key_delete', args=[ApiKey.objects.first().pk])
        self.assertEqual(self.client.post(url).status_code, 404)
        self.client.force_login(self.ravi)
        self.client.post(url)
        self.assertEqual(ApiKey.objects.count(), 1)


class AddressBarTests(Base):
    def find(self, text, **headers):
        return self.client.get(reverse('find'), {'q': text}, headers=headers)

    def test_typing_in_the_address_bar_looks_it_up(self):
        self.client.force_login(self.ravi)
        page = self.find(' https://bad.example/login?a=1&b=2 ', sec_fetch_site='none')
        self.assertContains(page, 'Known threat.')
        event = Event.objects.get()
        self.assertEqual((event.user, event.indicator, event.verdict),
                         (self.ravi, 'https://bad.example/login?a=1&b=2', 'malicious'))

    def test_signing_in_first_keeps_what_was_typed(self):
        page = self.find('bad.example/a?b=1&c=2', sec_fetch_site='none')
        login = self.client.post(page.url, {'username': 'ravi', 'password': PASSWORD, 'next': parse_qs(urlsplit(page.url).query)['next'][0]})
        self.client.get(login.url, headers={'sec-fetch-site': 'same-origin'})
        self.assertEqual(Event.objects.get(kind='domain_check').indicator, 'http://bad.example/a?b=1&c=2')

    def test_other_sites_and_guesses_do_not_start_lookups(self):
        self.client.force_login(self.ravi)
        for headers in ({}, {'sec_fetch_site': 'cross-site'}, {'sec_fetch_site': 'same-site'}):
            self.assertContains(self.find('bad.example', **headers), 'value="bad.example"')
        self.assertEqual(self.find('bad.example', sec_fetch_site='none', sec_purpose='prefetch;prerender').status_code, 503)
        self.assertEqual(self.client.post(reverse('find') + '?q=bad.example').status_code, 405)
        self.assertFalse(Event.objects.exists())

    def test_ordinary_words_explain_what_to_type(self):
        self.client.force_login(self.ravi)
        page = self.find('weather <b>today', sec_fetch_site='none')
        self.assertContains(page, 'Enter a valid domain')
        self.assertContains(page, 'value="weather &lt;b&gt;today"')
        self.assertRedirects(self.find('', sec_fetch_site='none'), reverse('check'))
        self.assertFalse(Event.objects.exists())

    def test_browsers_can_discover_it(self):
        self.assertContains(self.client.get(reverse('login')), 'href="/opensearch.xml"')
        reply = self.client.get(reverse('opensearch'))
        self.assertEqual(reply['Content-Type'], 'application/opensearchdescription+xml')
        self.assertContains(reply, 'template="http://testserver/find/?q={searchTerms}"')
        self.client.force_login(self.ravi)
        self.assertContains(self.client.get(reverse('guide')), 'http://testserver/find/?q=%s')


class PageTests(Base):
    def test_guide_fits_the_role(self):
        self.client.force_login(self.ravi)
        self.assertNotContains(self.client.get(reverse('guide')), 'Initial configuration')
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse('guide')), 'Initial configuration')

    def test_error_pages(self):
        self.assertContains(self.client.get('/nothing-here/'), 'Page not found', status_code=404)
        self.client.force_login(self.ravi)
        self.assertContains(self.client.get('/nothing-here/'), 'Page not found', status_code=404)
        self.assertContains(self.client.get(reverse('dashboard')), 'administrator permissions', status_code=403)
        strict = Client(enforce_csrf_checks=True)
        self.assertContains(strict.post(reverse('login'), {}), 'session expired', status_code=403)
        broken = Client(raise_request_exception=False)
        with patch('threats.forms.client_ip', side_effect=RuntimeError):
            reply = broken.post(reverse('login'), {'username': 'x', 'password': 'x'})
        self.assertContains(reply, 'Something went wrong', status_code=500)

    def test_list_tabs_and_employee_search(self):
        self.client.force_login(self.admin)
        self.assertNotContains(self.client.get(reverse('rules'), {'list': 'allow'}), 'bad.example')
        self.assertContains(self.client.get(reverse('rules'), {'list': 'block'}), 'bad.example')
        found = self.client.get(reverse('employees'), {'q': 'RAV'}).context['page']
        self.assertEqual([p.username for p in found], ['ravi'])

    def test_recent_checks_are_your_own(self):
        self.client.force_login(self.admin)
        self.client.post(reverse('check'), {'indicator': 'mine.org'})
        self.assertContains(self.client.get(reverse('check')), 'mine.org')
        self.client.force_login(self.ravi)
        self.assertNotContains(self.client.get(reverse('check')), 'mine.org')


class DashboardTests(Base):
    def test_figures_match_the_log(self):
        now = timezone.now()
        for age, verdict in [(0, 'safe'), (0, 'malicious'), (6, 'malicious'), (7, 'safe'), (89, 'safe'), (90, 'safe')]:
            Event.objects.create(kind='domain_check', indicator_type='domain', indicator='a.org', source='S',
                                 verdict=verdict, created_at=now - timezone.timedelta(days=age))
        for days, total in (('7', 3), ('30', 4), ('90', 5), ('junk', 4)):
            data = stats.summary(days)
            self.assertEqual(data['total'], total, days)
            self.assertEqual(sum(c[v] for c in data['columns'] for v in stats.VERDICTS), total, days)
        self.assertEqual(stats.summary('7')['previous'], {'total': 1, 'malicious': 0, 'failed_logins': 0})
        self.assertEqual(stats.summary('7')['sources'], [{'key': 'S', 'label': 'S', 'count': 2}])
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse('dashboard_data'), {'days': 7}).json()['total'], 3)


class SetupTests(TestCase):
    def run_setup(self, **env):
        with patch.dict(os.environ, env):
            call_command('setup', stdout=MagicMock())

    def test_first_start_and_restart(self):
        env = {'ADMIN_USERNAME': 'chief', 'ADMIN_PASSWORD': PASSWORD}
        self.run_setup(**env)
        chief = User.objects.get()
        self.assertTrue(chief.is_staff and chief.must_change_password and chief.check_password(PASSWORD))
        self.assertEqual(Feed.objects.count(), len(feeds.DEFAULT_FEEDS))
        Feed.objects.filter(name='IPsum').update(enabled=False)
        Rule.objects.all().delete()
        self.run_setup(**env)
        self.assertEqual((User.objects.count(), Rule.objects.count()), (1, 0))
        self.assertFalse(Feed.objects.get(name='IPsum').enabled)

    def test_without_a_terminal_it_does_not_ask(self):
        with patch('sys.stdin.isatty', return_value=False):
            self.run_setup(ADMIN_PASSWORD='')
        self.assertFalse(User.objects.exists())


class HostingTests(Base):
    def test_health_check_ignores_host_and_https(self):
        with override_settings(SECURE_SSL_REDIRECT=True, ALLOWED_HOSTS=['x.example']):
            self.assertEqual(self.client.get('/health/', headers={'host': '10.1.1.1'}).status_code, 200)

    def test_client_address_header(self):
        for name, want in (('', '127.0.0.1'), ('CF-Connecting-IP', '9.9.9.9')):
            with override_settings(CLIENT_IP_HEADER=name):
                self.client.post(reverse('login'), {'username': 'x', 'password': 'x'}, headers={'CF-Connecting-IP': '9.9.9.9'})
            self.assertEqual(Event.objects.first().ip_address, want)


class AlertTests(Base):
    def test_malicious_check_and_lockout_alert_admins_once(self):
        self.client.force_login(self.ravi)
        for _ in range(3):
            self.client.post(reverse('check'), {'indicator': 'bad.example'})
        self.client.logout()
        for _ in range(8):
            self.client.post(reverse('login'), {'username': 'boss', 'password': 'nope'})
        self.assertEqual(Alert.objects.filter(user=self.admin).count(), 2)
        self.assertFalse(Alert.objects.filter(user=self.ravi).exists())


class UpgradeTests(TransactionTestCase):
    def test_stage_one_data_is_kept(self):
        executor = MigrationExecutor(connection)
        executor.migrate([('threats', '0001_initial')])
        old = executor.loader.project_state([('threats', '0001_initial')]).apps
        old.get_model('threats', 'DomainRule').objects.create(domain='bad.example', action='block')
        for kind, domain in (('domain_check', 'a.org'), ('login_failed', '')):
            old.get_model('threats', 'Event').objects.create(kind=kind, domain=domain, created_at=timezone.now())
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())
        self.assertEqual(Rule.objects.get().value, 'bad.example')
        self.assertEqual(set(Event.objects.values_list('kind', 'indicator', 'indicator_type')),
                         {('domain_check', 'a.org', 'domain'), ('login_failed', '', '')})

    def test_env_file_gets_new_settings(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for name in ('first_run.py', '.env.example'):
                (folder / name).write_text((settings.BASE_DIR / name).read_text(encoding='utf-8'), encoding='utf-8')
            (folder / '.env').write_text('SECRET_KEY=mine\nMALTIVERSE_API_KEY=abc', encoding='utf-8')
            for _ in range(2):
                subprocess.run([sys.executable, folder / 'first_run.py'], check=True, capture_output=True,
                               env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})
            text = (folder / '.env').read_text(encoding='utf-8')
        self.assertTrue(text.startswith('SECRET_KEY=mine\nMALTIVERSE_API_KEY=abc\n'))
        self.assertEqual((text.count('SECRET_KEY='), text.count('MISP_URL=')), (1, 1))


class ImportTests(TestCase):
    def test_import(self):
        cursor = MagicMock()
        cursor.fetchall.side_effect = [
            [('ravi', 'plain-pw', '99', 'r@x.com', 'a', 'Sales', '5000', 'w'),
             ('odd', 'pw', None, None, None, None, 'lots', None)],
            [('ravi', '<b>x', 'malicious', date(2025, 1, 8)), ('admin', '1.2.3.4', 'Invalid Login', date(2025, 1, 8)),
             ('ravi', 'q.com', 'API Quota Exceeded', None)],
        ] * 2
        connection = MagicMock()
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch('threats.management.commands.import_legacy.pymysql.connect', return_value=connection), \
                patch('threats.management.commands.import_legacy.getpass', return_value='x'):
            call_command('import_legacy', stdout=MagicMock())
            call_command('import_legacy', stdout=MagicMock())
        ravi = User.objects.get(username='ravi')
        self.assertTrue(ravi.check_password('plain-pw') and ravi.must_change_password)
        self.assertNotIn('plain-pw', ravi.password)
        self.assertEqual(User.objects.count(), 2)
        self.assertEqual(sorted(Event.objects.values_list('kind', 'verdict')), [
            ('domain_check', 'caution'), ('domain_check', 'malicious'), ('login_failed', '')])


class DesignTests(SimpleTestCase):
    """The colours live in one file, and every pair of text and background in use can be read (WCAG 2.2 AA)."""

    folder = Path(__file__).parent / 'static/threats'

    def colours(self, theme):
        sheet = (self.folder / 'tokens.css').read_text()
        found = {}
        for block in re.findall(r':root\{(.*?)\n\}', sheet, re.S)[:1] + (re.findall(r':root\[data-theme=light\]\{(.*?)\n\}', sheet, re.S) if theme == 'light' else []):
            found.update(re.findall(r'--([\w-]+):([^;]+);', block))
        def colour(name):
            value = found[name]
            return colour(value[6:-1]) if value.startswith('var(--') else value
        return colour

    @staticmethod
    def over(front, back):
        """A see-through colour as it looks on another one."""
        def parts(value):
            value = value.lstrip('#')
            value = ''.join(c * 2 for c in value) if len(value) in (3, 4) else value
            return [int(value[i:i + 2], 16) for i in range(0, len(value), 2)]
        front, back = parts(front), parts(back)
        share = front[3] / 255 if len(front) == 4 else 1
        return '#' + ''.join(f'{round(f * share + b * (1 - share)):02x}' for f, b in zip(front, back))

    @classmethod
    def contrast(cls, one, two):
        def light(value):
            parts = [int(cls.over(value, '#000')[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            red, green, blue = (p / 12.92 if p <= .04045 else ((p + .055) / 1.055) ** 2.4 for p in parts)
            return .2126 * red + .7152 * green + .0722 * blue
        high, low = sorted((light(one), light(two)), reverse=True)
        return (high + .05) / (low + .05)

    def test_text_is_readable(self):
        page, card = ('bg', 'canvas', 'inset'), ('surface', 'surface-2', 'surface-3', 'inset')
        pairs = [(text, back) for text in ('text', 'text-2', 'text-3', 'accent') for back in page]
        pairs += [(text, back) for text in ('text', 'text-2-raised', 'accent-raised') for back in card]
        pairs += [('text-3-raised', 'surface'), ('text-3-raised', 'inset'), ('code-text', 'code')]
        pairs += [('on-button', back) for back in ('button', 'button-hover', 'button-pressed')]
        pairs += [('on-danger', back) for back in ('danger', 'danger-hover')]
        pairs += [(text, back) for text in ('side-text', 'side-dim', 'side-strong') for back in ('side', 'side-hover')]
        for theme in ('dark', 'light'):
            colour = self.colours(theme)
            for text, back in pairs:
                with self.subTest(theme=theme, text=text, back=back):
                    self.assertGreaterEqual(self.contrast(colour(text), colour(back)), 4.5)
            for name in ('critical', 'high', 'medium', 'low', 'good'):  # Badges, on a card and on a card row under the pointer
                for back in ('surface', 'surface-2'):
                    with self.subTest(theme=theme, badge=name, back=back):
                        badge = self.over(colour(f'{name}-wash'), colour(back))
                        self.assertGreaterEqual(self.contrast(colour(f'{name}-text'), badge), 4.5)
            for name in ('chart', 'chart-malicious'):  # Marks need 3 to 1
                with self.subTest(theme=theme, mark=name):
                    self.assertGreaterEqual(self.contrast(colour(name), colour('inset')), 3)

    def test_colours_are_only_in_the_token_file(self):
        for file in [*self.folder.glob('*.css'), *self.folder.glob('*.js')]:
            if file.name != 'tokens.css':
                found = re.findall(r'(?<![\w&-])#(?!0000\b)[0-9a-f]{3,8}\b|rgba?\(\s*\d', file.read_text(), re.I)
                self.assertEqual(found, [], file.name)
