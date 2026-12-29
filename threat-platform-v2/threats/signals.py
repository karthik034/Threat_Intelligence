from django.contrib.auth.signals import user_login_failed
from django.dispatch import receiver
from django.utils import timezone

from .models import Event


@receiver(user_login_failed)
def record_failed_login(sender, credentials, request=None, **kwargs):
    Event.objects.create(
        kind=Event.Kind.LOGIN_FAILED,
        username=str(credentials.get('username') or '')[:150],
        ip_address=request.META.get('REMOTE_ADDR') or None if request else None,
        created_at=timezone.now(),
    )
