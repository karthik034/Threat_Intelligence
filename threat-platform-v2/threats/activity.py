"""Actions shared by the website and the API."""
from django.urls import reverse
from django.utils import timezone

from .alerts import notify_admins
from .checker import check
from .models import Event


def record_check(user, value, ip):
    result = check(value)
    Event.objects.create(
        kind=Event.Kind.CHECK, user=user, username=user.username, indicator_type=result.kind,
        indicator=result.value, verdict=result.verdict, score=result.score, source=result.source,
        detail=result.detail[:255], ip_address=ip, created_at=timezone.now())
    if result.verdict == Event.Verdict.MALICIOUS:
        notify_admins(f'{user.username} looked up a malicious indicator: {result.value}',
                      reverse('log') + '?verdict=malicious', exclude=user)
    return result


def submit_report(form, user):
    form.instance.reported_by = user
    report = form.save()
    notify_admins(f'{user.username} submitted a threat report: {report.title}',
                  reverse('report', args=[report.pk]), exclude=user)
    return report
