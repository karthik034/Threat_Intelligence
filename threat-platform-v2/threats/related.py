"""What this platform already knows around an indicator: feeds, reports and earlier lookups."""
from django.db.models import Count, Max, Min

from . import feeds
from .checker import find_reports
from .indicators import host_of, strip_www
from .models import Event, FeedEntry, IndicatorType

LIMIT = 10


def related(kind, value, addresses=()):
    """addresses are the live IP addresses behind a domain, so links to known bad servers are found too."""
    names = {value}
    if kind == IndicatorType.URL:
        names.add(host_of(value)[1])
    names |= {strip_www(name) for name in names if kind in (IndicatorType.DOMAIN, IndicatorType.URL)}
    entries = feeds.find(names | set(addresses))
    matches = list({(e.value, e.feed_id, e.event_id): e for e in entries}.values())
    campaigns = {e.event_id for e in entries if e.event_id}
    others = FeedEntry.objects.filter(event__in=campaigns).exclude(value__in=names | set(addresses)) if campaigns else []
    seen = Event.objects.filter(kind=Event.Kind.CHECK, indicator_type=kind, indicator=value).aggregate(
        times=Count('id'), people=Count('user', distinct=True), first=Min('created_at'), last=Max('created_at'))
    return {
        'matches': matches[:LIMIT], 'reports': find_reports(kind, value)[:LIMIT],
        'others': others[:LIMIT], 'other_count': others.count() if campaigns else 0, 'seen': seen,
    }
