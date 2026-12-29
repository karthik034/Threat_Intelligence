from datetime import datetime, time, timedelta

from django.db.models import Q
from django.utils import timezone

from .models import Event, Report


def filter_events(data):
    """Apply the cleaned values of LogFilterForm."""
    events = Event.objects.filter(kind=Event.Kind.CHECK)
    if data.get('q'):
        events = events.filter(Q(indicator__icontains=data['q']) | Q(username__icontains=data['q']))
    if data.get('verdict'):
        events = events.filter(verdict=data['verdict'])
    if data.get('kind'):
        events = events.filter(indicator_type=data['kind'])
    if data.get('source'):
        events = events.filter(source=data['source'])
    # Compared as times, because MySQL date lookups need extra time zone tables.
    if data.get('start'):
        events = events.filter(created_at__gte=timezone.make_aware(datetime.combine(data['start'], time())))
    if data.get('end'):
        events = events.filter(
            created_at__lt=timezone.make_aware(datetime.combine(data['end'] + timedelta(days=1), time())))
    return events


def visible_reports(user):
    """Employees see approved reports and their own. Administrators see everything."""
    reports = Report.objects.select_related('reported_by', 'reviewed_by')
    return reports if user.is_staff else reports.filter(Q(status=Report.Status.APPROVED) | Q(reported_by=user))
