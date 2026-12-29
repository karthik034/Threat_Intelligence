import json
import os
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.conf import settings
from django.core.cache import cache
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import sources
from .checker import check, combine
from .indicators import parse
from .models import Alert, Event, Report, Rule, User
from .sources import Finding

PASSWORD = 'Correct-horse-42'


def reply(status=200, data=None):
    return MagicMock(status_code=status, json=lambda: data)


NO_KEYS = dict(MALTIVERSE_API_KEY='', VIRUSTOTAL_API_KEY='', URLHAUS_AUTH_KEY='', MISP_URL='', MISP_KEY='')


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
    admin_pages = ['dashboard', 'failed_logins', 'employees', 'employee_add', 'rules']

    def test_every_page_needs_login(self):
        for name in ['home', 'check', 'log', 'reports', 'report_add', 'alerts', 'password_change', *self.admin_pages]:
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
        for name in ['check', 'log', 'reports', 'report_add', 'alerts', 'password_change', *self.admin_pages]:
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
        self.assertContains(response, 'Too many failed logins')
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
            self.assertEqual(check(domain).verdict, 'unverified', domain)
        self.assertEqual(check('www.google.com').verdict, 'safe')
        self.assertEqual(check('a.b.bad.example').verdict, 'malicious')
        self.assertEqual(check('https://a.bad.example/x').verdict, 'malicious')
        self.assertEqual(check('notbad.example').verdict, 'unverified')

    def test_block_beats_allow(self):
        Rule.objects.create(value='ok.bad.example', action='allow')
        self.assertEqual(check('ok.bad.example').verdict, 'malicious')

    def test_combine(self):
        def f(*scores):
            return combine([Finding(str(i), score, '') for i, score in enumerate(scores)])[:2]
        self.assertEqual(f(), ('unverified', None))
        self.assertEqual(f(None, None), ('unverified', None))
        self.assertEqual(f(None, 0), ('safe', 0))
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
        self.assertEqual(check('evil.org').verdict, 'unverified')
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
        self.assertEqual((result.verdict, result.score, result.source), ('malicious', 85, 'Employee report'))
        self.assertEqual(check('http://evil.org/x').verdict, 'malicious')
        self.client.force_login(self.asha)
        self.client.post(self.url, {'text': 'Same here <b>'})
        self.assertContains(self.client.get(self.url), 'Same here &lt;b&gt;')
        self.assertTrue(Alert.objects.filter(user=self.ravi, text__contains='commented').exists())
        self.client.post(reverse('alerts'))
        self.assertFalse(self.asha.alerts.filter(read=False).exists())
        self.assertTrue(self.ravi.alerts.filter(read=False).exists())
        self.review(decision='rejected', note='Not a threat')
        self.assertEqual(check('evil.org').verdict, 'unverified')

    def test_approval_can_block(self):
        Rule.objects.create(value='evil.org', action='allow')
        self.review(decision='approved', add_to_blocklist='on')
        self.assertEqual(check('a.evil.org').source, 'Local blocklist')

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
            ('domain_check', 'malicious'), ('domain_check', 'unverified'), ('login_failed', '')])
