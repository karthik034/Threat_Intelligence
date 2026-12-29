from datetime import datetime, time
from decimal import Decimal, InvalidOperation
from getpass import getpass

import pymysql
from django.contrib.auth.hashers import make_password
from django.core.management import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from threats.checker import LEVEL_SCORES
from threats.indicators import parse
from threats.models import Event, IndicatorType, User

VERDICTS = {
    'malicious': Event.Verdict.MALICIOUS, 'suspicious': Event.Verdict.SUSPICIOUS,
    'whitelist': Event.Verdict.SAFE, 'neutral': Event.Verdict.SAFE, 'safe (local)': Event.Verdict.SAFE,
}


def kind_of(text):
    try:
        return parse(text or '')[0]
    except ValueError:
        return IndicatorType.DOMAIN


class Command(BaseCommand):
    help = 'Copy employees and logs from the original MySQL database. The original is only read.'

    def add_arguments(self, parser):
        parser.add_argument('--host', default='127.0.0.1')
        parser.add_argument('--port', type=int, default=3306)
        parser.add_argument('--user', default='root')
        parser.add_argument('--database', default='threat')

    def handle(self, *args, **options):
        try:
            connection = pymysql.connect(
                host=options['host'], port=options['port'], user=options['user'],
                password=getpass('MySQL password: '), database=options['database'], charset='utf8mb4')
            with connection, connection.cursor() as cursor:
                cursor.execute('SELECT username, password, phone_no, email, address, department, salary, work_desc '
                               'FROM employees')
                people = cursor.fetchall()
                cursor.execute('SELECT username, visiting_url, url_classification, activity_date FROM threats')
                logs = cursor.fetchall()
        except pymysql.MySQLError as error:
            raise CommandError(f'Could not read the original database: {error}')
        with transaction.atomic():
            self.import_people(people)
            self.import_logs(logs)

    def import_people(self, rows):
        added = 0
        for username, password, phone, email, address, department, salary, work in rows:
            if not username or User.objects.filter(username__iexact=username).exists():
                self.stdout.write(f'Skipped employee {username!r}: the username is empty or already exists.')
                continue
            try:
                salary = Decimal(salary) if salary else None
                if salary is not None and (not salary.is_finite() or abs(salary) >= Decimal('1e10')):
                    salary = None
            except InvalidOperation:
                salary = None
            User.objects.create(
                username=username, password=make_password(password or None), phone=phone or '', email=email or '',
                address=address or '', department=department or '', salary=salary, job_description=work or '',
                must_change_password=True)
            added += 1
        self.stdout.write(f'Employees added: {added} of {len(rows)}')

    def import_logs(self, rows):
        if Event.objects.filter(imported=True).exists():
            self.stdout.write('Logs skipped: they were imported before.')
            return
        users = {user.username: user for user in User.objects.all()}
        events = []
        for username, visited, classification, day in rows:
            login = classification == 'Invalid Login'
            # The original stored only a date, so the time is recorded as midnight.
            when = timezone.make_aware(datetime.combine(day, time())) if day else timezone.now()
            events.append(Event(
                kind=Event.Kind.LOGIN_FAILED if login else Event.Kind.CHECK,
                user=None if login else users.get(username), username=username or '',
                indicator_type='' if login else kind_of(visited),
                indicator='' if login else visited or '',
                verdict='' if login else VERDICTS.get(classification, Event.Verdict.CAUTION),
                score=None if login else LEVEL_SCORES[VERDICTS.get(classification, Event.Verdict.CAUTION)],
                source='' if login else 'Original app',
                detail=(f'From {visited}' if login else classification or '')[:255],
                imported=True, created_at=when))
        Event.objects.bulk_create(events, batch_size=500)
        self.stdout.write(f'Log entries added: {len(events)}')
