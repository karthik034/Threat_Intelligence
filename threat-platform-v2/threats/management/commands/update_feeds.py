from django.core.management import BaseCommand

from threats import feeds
from threats.models import Feed


class Command(BaseCommand):
    help = 'Download the enabled threat feeds now.'

    def handle(self, *args, **options):
        for feed in Feed.objects.filter(enabled=True):
            feeds.update(feed)
            feed.refresh_from_db()
            self.stdout.write(f'{feed.name}: {feed.error or f"{feed.entry_count} entries"}')
