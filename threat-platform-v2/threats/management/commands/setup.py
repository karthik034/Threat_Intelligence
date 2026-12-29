from django.conf import settings
from django.core.management import BaseCommand, call_command

from threats.checker import normalize_domain, strip_www
from threats.models import DomainRule, User


class Command(BaseCommand):
    help = 'Prepare the database, load the starter lists and create the first administrator.'

    def handle(self, *args, **options):
        call_command('migrate', verbosity=0)
        if not DomainRule.objects.exists():
            self.load('blocklist.txt', DomainRule.Action.BLOCK, include_subdomains=True)
            # Subdomains of big sites can host other people's pages, so they are still looked up.
            self.load('safelist.txt', DomainRule.Action.ALLOW, include_subdomains=False)
        if not User.objects.filter(is_staff=True, is_active=True).exists():
            self.stdout.write('Create the first administrator account.')
            call_command('createsuperuser')
        self.stdout.write('Ready.')

    def load(self, name, action, include_subdomains):
        for line in (settings.BASE_DIR / 'data' / name).read_text(encoding='utf-8').splitlines():
            if line.strip() and not line.startswith('#'):
                DomainRule.objects.get_or_create(
                    domain=strip_www(normalize_domain(line)),
                    defaults={'action': action, 'include_subdomains': include_subdomains})
