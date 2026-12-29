import os
import sys

from django.conf import settings
from django.core.management import BaseCommand, call_command

from threats.feeds import DEFAULT_FEEDS
from threats.indicators import normalize_domain, strip_www
from threats.models import Feed, Rule, User


class Command(BaseCommand):
    help = 'Prepare the database, load the starter lists and create the first administrator.'

    def handle(self, *args, **options):
        call_command('migrate', verbosity=0)
        # Only on a new installation, so entries an administrator removed don't come back.
        if not Rule.objects.exists() and not User.objects.exists():
            self.load('blocklist.txt', Rule.Action.BLOCK, include_subdomains=True)
            # Subdomains of big sites can host other people's pages, so they are still looked up.
            self.load('safelist.txt', Rule.Action.ALLOW, include_subdomains=False)
        for feed in DEFAULT_FEEDS:
            Feed.objects.get_or_create(name=feed['name'], defaults=feed)
        if not User.objects.filter(is_staff=True, is_active=True).exists():
            password = os.environ.get('ADMIN_PASSWORD')
            if password:
                User.objects.create_superuser(
                    os.environ.get('ADMIN_USERNAME') or 'admin', password=password, must_change_password=True)
                self.stdout.write('Created the administrator from ADMIN_USERNAME and ADMIN_PASSWORD.')
                return
            if not sys.stdin.isatty():
                self.stdout.write('No administrator yet. Create one with: python manage.py createsuperuser')
                return
            self.stdout.write('Create the first administrator account.')
            call_command('createsuperuser')
        self.stdout.write('Ready.')

    def load(self, name, action, include_subdomains):
        for line in (settings.BASE_DIR / 'data' / name).read_text(encoding='utf-8').splitlines():
            if line.strip() and not line.startswith('#'):
                Rule.objects.get_or_create(
                    value=strip_www(normalize_domain(line)),
                    defaults={'action': action, 'include_subdomains': include_subdomains})
