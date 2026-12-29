"""Actions shared by the website and the API."""
import logging

from django.db import close_old_connections
from django.urls import reverse
from django.utils import timezone

from . import assess, details
from .alerts import notify_admins
from .checker import check
from .models import Event

logger = logging.getLogger(__name__)


def alert_malicious(event):
    notify_admins(f'{event.username} looked up a malicious indicator: {event.indicator}',
                  reverse('log') + '?verdict=malicious', exclude=event.user)


def record_check(user, value, ip):
    result = check(value)
    event = result.event = Event.objects.create(
        kind=Event.Kind.CHECK, user=user, username=user.username, indicator_type=result.kind,
        indicator=result.value, verdict=result.verdict, score=result.score, source=result.source,
        detail=result.detail[:255], ip_address=ip, created_at=timezone.now())
    if result.verdict == Event.Verdict.MALICIOUS:
        alert_malicious(event)
    sections = details.collect(event.indicator_type, event.indicator)
    if sections and result.verdict == Event.Verdict.CAUTION:
        # Finish the log entry even if the user leaves the page before every source has answered.
        details.when_ready(event.indicator_type, event.indicator, lambda: finish_later(event.pk))
    return result


def finish_later(pk):
    close_old_connections()
    try:
        event = Event.objects.select_related('user').get(pk=pk)
        sections = details.collect(event.indicator_type, event.indicator)
        if not details.is_undecided(sections):
            assess.finish(event, sections)
    except Exception as error:  # Runs in the background, where nobody would see the error.
        logger.warning('A lookup could not be finished: %s', type(error).__name__)
    finally:
        close_old_connections()


def submit_report(form, user):
    form.instance.reported_by = user
    report = form.save()
    notify_admins(f'{user.username} submitted a threat report: {report.title}',
                  reverse('report', args=[report.pk]), exclude=user)
    return report
