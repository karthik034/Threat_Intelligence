"""What this platform already knows around an indicator: feeds, reports and earlier lookups."""
from django.db.models import Count, Max, Min
from django.urls import reverse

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


GRAPH_LIMIT = 6


def graph(kind, value, found, addresses=()):
    """Nodes and lines for the relationship graph, or None when nothing is connected to the indicator."""
    nodes, lines = [{'id': 'centre', 'column': 'centre', 'label': value, 'icon': kind}], []

    def add(key, column, label, icon, **extra):
        if all(node['id'] != key for node in nodes):
            if sum(node['column'] == column for node in nodes) >= GRAPH_LIMIT:
                return False
            nodes.append({'id': key, 'column': column, 'label': label, 'icon': icon, **extra})
        return True

    def join(start, end):
        if [start, end] not in lines:
            lines.append([start, end])

    if kind == IndicatorType.URL:
        host_kind, host = host_of(value)
        if add(host, 'network', host, host_kind, look=host):
            join('centre', host)
    for address in addresses:
        if add(address, 'network', address, IndicatorType.IP.value, look=address):
            join('centre', address)
    known = {node['id'] for node in nodes}
    for entry in found['matches']:
        key = f'event-{entry.event_id}' if entry.event_id else f'feed-{entry.feed_id}'
        label = entry.event.title if entry.event else entry.feed.name
        if add(key, 'threats', label, 'feed', detail=entry.feed.name, url=reverse('feed', args=[entry.feed_id])):
            join(entry.value if entry.value in known else 'centre', key)
    for report in found['reports']:
        if add(f'report-{report.pk}', 'threats', report.title, 'flag', detail=report.reference,
               url=reverse('report', args=[report.pk])):
            join('centre', f'report-{report.pk}')
    for entry in found['others']:
        if add(entry.value, 'campaign', entry.value, entry.indicator_type, look=entry.value):
            join(f'event-{entry.event_id}', entry.value)
    return {'nodes': nodes, 'lines': lines} if len(nodes) > 1 else None
