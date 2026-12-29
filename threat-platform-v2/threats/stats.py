from collections import Counter
from datetime import datetime, time, timedelta

from django.utils import timezone

from .models import Event, IndicatorType, Report

RANGES = {'7': 1, '30': 1, '90': 7}  # Days shown, and how many days each column covers.
VERDICTS = [str(v) for v in Event.Verdict.values]


def summary(days):
    """Figures for the dashboard. Days are counted here because MySQL needs extra tables to do it."""
    days = days if days in RANGES else '30'
    width, today = RANGES[days], timezone.localdate()
    first = today - timedelta(days=int(days) - 1)
    since = timezone.make_aware(datetime.combine(first, time()))
    events = Event.objects.filter(created_at__gte=since)
    columns = [{'start': (first + timedelta(days=i)).isoformat(),
                'end': min(first + timedelta(days=i + width - 1), today).isoformat(),
                **dict.fromkeys(VERDICTS, 0), 'failed_logins': 0} for i in range(0, int(days), width)]
    verdicts, kinds, sources = Counter(), Counter(), Counter()
    checks = events.filter(kind=Event.Kind.CHECK)
    for created, verdict, kind, source in checks.order_by().values_list(
            'created_at', 'verdict', 'indicator_type', 'source').iterator():
        index = (timezone.localtime(created).date() - first).days // width
        if 0 <= index < len(columns) and verdict in VERDICTS:
            columns[index][verdict] += 1
        verdicts[verdict] += 1
        kinds[kind] += 1
        if verdict == Event.Verdict.MALICIOUS:
            sources[source] += 1
    for created in events.filter(kind=Event.Kind.LOGIN_FAILED).order_by().values_list('created_at', flat=True):
        index = (timezone.localtime(created).date() - first).days // width
        if 0 <= index < len(columns):
            columns[index]['failed_logins'] += 1
    before = Event.objects.filter(created_at__gte=since - timedelta(days=int(days)), created_at__lt=since)
    earlier = before.filter(kind=Event.Kind.CHECK)
    pending = Report.objects.filter(status=Report.Status.PENDING)
    return {
        'days': int(days), 'total': sum(verdicts.values()),
        'verdicts': {v: verdicts[v] for v in VERDICTS},
        'columns': columns,
        'types': [{'key': key, 'label': str(label), 'count': kinds[key]} for key, label in IndicatorType.choices],
        'sources': [{'key': key, 'label': key, 'count': count} for key, count in sources.most_common(6)],
        'failed_logins': events.filter(kind=Event.Kind.LOGIN_FAILED).count(),
        'previous': {
            'total': earlier.count(), 'malicious': earlier.filter(verdict=Event.Verdict.MALICIOUS).count(),
            'failed_logins': before.filter(kind=Event.Kind.LOGIN_FAILED).count()},
        'pending_reports': pending.count(),
        'pending': [{'id': r.pk, 'reference': r.reference, 'title': r.title, 'severity': r.severity, 'label': r.get_severity_display()}
                    for r in pending.order_by('created_at')[:6]],
        'latest': [{'date': timezone.localtime(e.created_at).strftime('%d %b, %H:%M'), 'employee': e.username,
                    'indicator': e.indicator, 'type': e.get_indicator_type_display(), 'score': e.score, 'source': e.source}
                   for e in checks.filter(verdict=Event.Verdict.MALICIOUS)[:6]],
    }
