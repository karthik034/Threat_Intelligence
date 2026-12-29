from datetime import date
from unittest.mock import MagicMock, patch

from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from .checker import check_domain, classify, normalize_domain
from .models import DomainRule, Event, User

PASSWORD = 'Correct-horse-42'


def reply(status=200, data=None):
    return MagicMock(status_code=status, json=lambda: data)


class Base(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_user('boss', password=PASSWORD, is_staff=True)
        cls.ravi = User.objects.create_user('ravi', password=PASSWORD)
        for domain in ('google.com', 'netflix.com', 'gmail.com'):
            DomainRule.objects.create(domain=domain, action='allow')
        DomainRule.objects.create(domain='bad.example', action='block', include_subdomains=True)


@override_settings(MALTIVERSE_API_KEY='')
class AccessTests(Base):
    admin_pages = ['dashboard', 'failed_logins', 'employees', 'employee_add']

    def test_every_page_needs_login(self):
        for name in ['home', 'check', 'log', 'password_change', *self.admin_pages]:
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
        for name in ['check', 'log', 'password_change', *self.admin_pages]:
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


class CheckerTests(Base):
    def test_normalize(self):
        for text, want in {
            'https://WWW.Example.com:8080/a?b#c': 'www.example.com', 'example.com.': 'example.com',
            'https://google.com@evil.tk/': 'evil.tk', 'bücher.de': 'xn--bcher-kva.de',
        }.items():
            self.assertEqual(normalize_domain(text), want)
        for text in ['', 'com', '<script>alert(1)</script>', 'a b.com', '127.0.0.1', '[::1]', 'a..com', '-a.com',
                     'x' * 64 + '.com', "a'b.com", 'google.com\\.evil.tk', 'http://[bad']:
            with self.assertRaises(ValueError, msg=text):
                normalize_domain(text)

    @override_settings(MALTIVERSE_API_KEY='')
    def test_lookalikes_are_not_safe(self):
        for domain in ('google.com.evil-login.tk', 'notgoogle.com', 'mail.com', 'x.com', 'sites.google.com'):
            self.assertEqual(check_domain(domain).verdict, 'unverified', domain)
        self.assertEqual(check_domain('www.google.com').verdict, 'safe')
        self.assertEqual(check_domain('a.b.bad.example').verdict, 'malicious')
        self.assertEqual(check_domain('notbad.example').verdict, 'unverified')

    def test_block_beats_allow(self):
        DomainRule.objects.create(domain='ok.bad.example', action='allow')
        self.assertEqual(check_domain('ok.bad.example').verdict, 'malicious')

    @override_settings(MALTIVERSE_API_KEY='k')
    def test_maltiverse_problems_are_never_safe(self):
        import requests
        cases = [reply(404), reply(401), reply(429), reply(200, []), reply(200, {}),
                 reply(200, {'status': 'fail', 'message': 'Quota exceeded'}),
                 reply(200, {'classification': 'neutral', 'tag': 5}), requests.Timeout()]
        for case in cases:
            with patch('threats.checker.requests.get', side_effect=[case]):
                self.assertEqual(check_domain('unknown.org').verdict, 'unverified', case)
        with patch('threats.checker.requests.get', return_value=reply(200, {'classification': 'neutral'})):
            self.assertEqual(check_domain('unknown.org').verdict, 'safe')

    def test_classify(self):
        self.assertEqual(classify({'classification': 'malicious'})[0], 'malicious')
        self.assertEqual(classify({'classification': 'suspicious'})[0], 'suspicious')
        self.assertEqual(classify({'classification': 'neutral', 'is_phishing': True})[0], 'malicious')
        self.assertEqual(classify(
            {'classification': 'suspicious', 'blacklist': [{'labels': ['compromised']}]})[0], 'malicious')


@override_settings(MALTIVERSE_API_KEY='')
class LogTests(Base):
    def test_checks_are_logged_under_the_right_person(self):
        first, second = self.client_class(), self.client_class()
        first.force_login(self.ravi)
        second.force_login(self.admin)
        first.post(reverse('check'), {'domain': 'bad.example'})
        event = Event.objects.get()
        self.assertEqual((event.user, event.verdict), (self.ravi, 'malicious'))
        self.assertContains(second.get(reverse('log')), 'bad.example')

    def test_script_is_rejected_and_escaped(self):
        self.client.force_login(self.ravi)
        attack = '<script>alert(1)</script>'
        self.assertNotContains(self.client.post(reverse('check'), {'domain': attack}), attack)
        self.assertFalse(Event.objects.exists())
        from django.utils import timezone
        Event.objects.create(kind='domain_check', domain=attack, username=attack, created_at=timezone.now())
        self.assertNotContains(self.client.get(reverse('log')), attack)

    def test_only_safe_results_have_a_link(self):
        self.client.force_login(self.ravi)
        self.assertContains(self.client.post(reverse('check'), {'domain': 'google.com'}), 'href="https://google.com"')
        self.assertNotContains(self.client.post(reverse('check'), {'domain': 'who.org'}), 'href="https://who.org"')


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
