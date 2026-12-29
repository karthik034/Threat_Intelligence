from collections import Counter
from datetime import datetime, time, timedelta

from django.utils import timezone

from .models import Event, IndicatorType, Report

RANGES = {'7': 1, '30': 1, '90': 7}  # Days shown, and how many days each column covers.
VERDICTS = [str(v) for v in Event.Verdict.values]
DETECTIONS = {'malicious', 'suspicious'}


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
    hours = [[[0, 0] for _ in range(24)] for _ in range(7)]  # Monday first. Each cell holds lookups and detections.
    repeated = {}
    checks = events.filter(kind=Event.Kind.CHECK)
    for created, verdict, kind, source, indicator, person, score in checks.order_by().values_list(
            'created_at', 'verdict', 'indicator_type', 'source', 'indicator', 'username', 'score').iterator():
        local = timezone.localtime(created)
        index = (local.date() - first).days // width
        if 0 <= index < len(columns) and verdict in VERDICTS:
            columns[index][verdict] += 1
        verdicts[verdict] += 1
        kinds[kind] += 1
        if verdict == Event.Verdict.MALICIOUS:
            sources[source] += 1
        cell = hours[local.weekday()][local.hour]
        cell[0] += 1
        if verdict in DETECTIONS:
            cell[1] += 1
            threat = repeated.setdefault((kind, indicator), {'count': 0, 'people': set(), 'verdict': verdict, 'score': 0})
            threat['count'] += 1
            threat['people'].add(person)
            if (score or 0) >= threat['score']:
                threat.update(score=score or 0, verdict=verdict)
    for created in events.filter(kind=Event.Kind.LOGIN_FAILED).order_by().values_list('created_at', flat=True):
        index = (timezone.localtime(created).date() - first).days // width
        if 0 <= index < len(columns):
            columns[index]['failed_logins'] += 1
    before = Event.objects.filter(created_at__gte=since - timedelta(days=int(days)), created_at__lt=since)
    earlier = before.filter(kind=Event.Kind.CHECK)
    pending = Report.objects.filter(status=Report.Status.PENDING)
    severities = Counter(Report.objects.filter(created_at__gte=since).order_by().values_list('severity', flat=True))
    top = sorted(repeated.items(), key=lambda item: (-item[1]['count'], -item[1]['score'], item[0][1]))[:6]
    now = timezone.now()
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
        'pending': [{'id': r.pk, 'reference': r.reference, 'title': r.title, 'severity': r.severity, 'label': r.get_severity_display(),
                     'waiting': (now - r.created_at).days}
                    for r in pending.order_by('created_at')[:6]],
        'hours': hours,
        'top': [{'indicator': indicator, 'type': IndicatorType(kind).label if kind in IndicatorType.values else kind,
                 'count': found['count'], 'people': len(found['people']), 'verdict': found['verdict'],
                 'score': found['score']} for (kind, indicator), found in top],
        'severities': [{'key': key, 'label': str(label), 'count': severities[key]}
                       for key, label in reversed(Report.Severity.choices)],
        'latest': [{'id': e.pk, 'date': timezone.localtime(e.created_at).strftime('%d %b, %H:%M'), 'employee': e.username,
                    'indicator': e.indicator, 'type': e.get_indicator_type_display(), 'score': e.score, 'source': e.source}
                   for e in checks.filter(verdict=Event.Verdict.MALICIOUS)[:6]],
    }
