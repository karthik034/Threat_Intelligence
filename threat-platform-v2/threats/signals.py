from django.contrib.auth.signals import user_login_failed
from django.dispatch import receiver
from django.urls import reverse
from django.utils import timezone

from .alerts import notify_admins
from .forms import MAX_PER_ACCOUNT, WINDOW
from .models import Event
from .network import client_ip


@receiver(user_login_failed)
def record_failed_login(sender, credentials, request=None, **kwargs):
    username = str(credentials.get('username') or '')[:150]
    ip = client_ip(request)
    now = timezone.now()
    Event.objects.create(kind=Event.Kind.LOGIN_FAILED, username=username, ip_address=ip, created_at=now)
    failures = Event.objects.filter(
        kind=Event.Kind.LOGIN_FAILED, username__iexact=username, ip_address=ip, created_at__gte=now - WINDOW).count()
    if failures == MAX_PER_ACCOUNT:
        notify_admins(f'{failures} failed logins for "{username}" from {ip or "an unknown address"}.',
                      reverse('failed_logins'))
