"""Download public threat feeds and keep their entries in the database, so checks work without any key."""
import hashlib
import json
import logging
import re
import threading
import uuid
from datetime import date, datetime, timedelta, timezone as tz

import requests
from django.conf import settings
from django.db import close_old_connections, transaction
from django.db.models import Q
from django.utils import timezone

from .indicators import parse
from .models import Feed, FeedEntry, FeedEvent

logger = logging.getLogger(__name__)
TIMEOUT = 30
MAX_BYTES = 20 * 1024 * 1024
MAX_EVENTS = 100          # The newest events kept from each MISP feed.
MAX_ENTRIES = 20_000      # Per event, or per text list.
UPDATE_EVERY = timedelta(hours=24)
RETRY_AFTER = timedelta(hours=1)

DEFAULT_FEEDS = [
    {'name': 'Infoblox Threat Intelligence', 'format': 'misp', 'enabled': True, 'score': 80,
     'url': 'https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/misp',
     'terms': 'CC BY 4.0, by Infoblox'},
    {'name': 'CIRCL OSINT', 'format': 'misp', 'enabled': True, 'score': 80,
     'url': 'https://www.circl.lu/doc/misp/feed-osint', 'terms': 'TLP:CLEAR, by CIRCL Luxembourg'},
    # Off because its terms don't allow reselling the data, on its own or in a larger package.
    {'name': 'Botvrij.eu', 'format': 'misp', 'enabled': False, 'score': 80,
     'url': 'https://www.botvrij.eu/data/feed-osint', 'terms': 'Free for commercial use. Resale is not allowed'},
    {'name': 'IPsum', 'format': 'text', 'enabled': True, 'score': 75,
     'url': 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt',
     'terms': 'Public domain. IP addresses on 5 or more blocklists'},
]

# MISP attribute types, with the position of the useful part in combined values such as "domain|ip".
TYPES = {
    'domain': [0], 'hostname': [0], 'url': [0], 'ip-dst': [0], 'ip-src': [0], 'md5': [0], 'sha1': [0], 'sha256': [0],
    'domain|ip': [0, 1], 'ip-dst|port': [0], 'ip-src|port': [0], 'hostname|port': [0],
    'filename|md5': [1], 'filename|sha1': [1], 'filename|sha256': [1],
}


class FeedError(Exception):
    """The message is safe to show."""


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def download(url):
    with requests.get(url, timeout=TIMEOUT, stream=True) as response:
        if not response.url.startswith('https://'):
            raise FeedError('The feed redirected to an address that is not secure.')
        if response.status_code != 200:
            raise FeedError(f'The feed answered with error {response.status_code}.')
        body = bytearray()
        for chunk in response.iter_content(65536):
            body += chunk
            if len(body) > MAX_BYTES:
                raise FeedError('The feed sent a file that is too large.')
    return body.decode('utf-8', 'replace')


def make_entries(feed, values, event=None):
    entries = {}
    for value in values:
        try:
            kind, value = parse(value)
        except ValueError:
            continue
        entries.setdefault((kind, value), FeedEntry(
            feed=feed, event=event, indicator_type=kind, value=value, digest=digest(value)))
        if len(entries) >= MAX_ENTRIES:
            break
    return list(entries.values())


def event_values(event):
    attributes = list(event.get('Attribute') or [])
    for item in event.get('Object') or []:
        attributes += item.get('Attribute') or []
    for attribute in attributes:
        # to_ids marks values meant for detection. Others are only context, such as a link to an article.
        if attribute.get('to_ids') in (True, '1', 1) and attribute.get('type') in TYPES:
            parts = str(attribute.get('value', '')).split('|')
            yield from (parts[i] for i in TYPES[attribute['type']] if i < len(parts))


def readable(title):
    """Turn a file name such as "lost_parcel_20261210_iocs" into "Lost parcel"."""
    if ' ' in title or '_' not in title:
        return title
    words = re.sub(r'(_\d{8}|_iocs?)+$', '', title).replace('_', ' ').strip()
    return words[:1].upper() + words[1:] if words else title


def load_misp(feed):
    manifest = json.loads(download(f'{feed.url}/manifest.json'))
    listed = {}
    for key, info in manifest.items():
        try:
            listed[str(uuid.UUID(key))] = int(info['timestamp'])
        except (ValueError, KeyError, TypeError):
            continue
    newest = sorted(listed, key=listed.get, reverse=True)[:MAX_EVENTS]
    known = {str(e.uuid): e.timestamp for e in feed.events.all()}
    for key in newest:
        if known.get(key) == listed[key]:
            continue
        try:
            data = json.loads(download(f'{feed.url}/{key}.json'))['Event']
            title = readable(str(data.get('info') or 'Untitled'))[:300]
            tags = ', '.join(str(tag['name']) for tag in data.get('Tag') or [])[:500]
            values = list(event_values(data))
        except (FeedError, ValueError, KeyError, TypeError, AttributeError) as error:
            logger.warning('Skipped an event in %s: %s', feed.name, type(error).__name__)
            continue
        try:
            day = date.fromisoformat(str(data.get('date')))
        except ValueError:
            day = datetime.fromtimestamp(listed[key], tz.utc).date()
        with transaction.atomic():
            feed.events.filter(uuid=key).delete()
            event = FeedEvent.objects.create(
                feed=feed, uuid=key, title=title, tags=tags, date=day, timestamp=listed[key])
            FeedEntry.objects.bulk_create(make_entries(feed, values, event), batch_size=500)
    # Drop events the publisher withdrew, and old ones past the limit.
    for event in feed.events.all():
        if str(event.uuid) not in newest:
            event.delete()


def load_text(feed):
    lines = (line.strip() for line in download(feed.url).splitlines())
    entries = make_entries(feed, (line.split()[0] for line in lines if line and line[0] not in '#;/'))
    if not entries:
        raise FeedError('The feed was empty, so the earlier entries were kept.')
    with transaction.atomic():
        feed.entries.all().delete()
        FeedEntry.objects.bulk_create(entries, batch_size=500)


def update(feed):
    """Update one feed. Return True if it worked."""
    now = timezone.now()
    # Claiming the feed in one step stops two updates from running at once.
    claimed = Feed.objects.filter(Q(started_at=None) | Q(started_at__lt=now - RETRY_AFTER), pk=feed.pk)
    if not claimed.update(started_at=now):
        return False
    error = ''
    try:
        (load_misp if feed.format == Feed.Format.MISP else load_text)(feed)
    except FeedError as problem:
        error = str(problem)
    except requests.RequestException:
        error = 'The feed could not be reached.'
    except Exception as problem:  # One broken feed must not stop the others.
        logger.warning('Feed %s failed: %s', feed.name, type(problem).__name__)
        error = 'The feed sent something unexpected.'
    fields = {'started_at': None, 'error': error, 'attempted_at': timezone.now(),
              'entry_count': FeedEntry.objects.filter(feed=feed).count()}
    if not error:
        fields['updated_at'] = timezone.now()
    Feed.objects.filter(pk=feed.pk).update(**fields)
    return not error


def _run(ids):
    close_old_connections()
    try:
        for feed in Feed.objects.filter(pk__in=ids, enabled=True):
            update(feed)
    finally:
        close_old_connections()


def update_in_background(feeds):
    ids = [feed.pk for feed in feeds]
    if ids:
        threading.Thread(target=_run, args=(ids,), daemon=True).start()


def update_if_due():
    """Refresh once a day while people use the app, so no separate scheduler is needed."""
    if not settings.AUTO_UPDATE_FEEDS:
        return
    now = timezone.now()
    due = Feed.objects.filter(enabled=True).filter(
        Q(updated_at=None) | Q(updated_at__lt=now - UPDATE_EVERY)).filter(
        Q(attempted_at=None) | Q(attempted_at__lt=now - RETRY_AFTER)).filter(
        Q(started_at=None) | Q(started_at__lt=now - RETRY_AFTER))
    update_in_background(list(due))


def find(values):
    """Return entries of enabled feeds that match any of the values exactly."""
    found = FeedEntry.objects.filter(
        digest__in=[digest(v) for v in values], feed__enabled=True).select_related('feed', 'event')
    return [entry for entry in found if entry.value in values]
