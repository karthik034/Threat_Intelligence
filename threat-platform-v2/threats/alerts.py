from datetime import timedelta

from django.utils import timezone

from .models import Alert, User


def notify(users, text, link=''):
    """Send an alert, unless the person got the same one in the last hour."""
    text = text if len(text) <= 300 else text[:297] + '...'
    recent = set(Alert.objects.filter(
        text=text, created_at__gte=timezone.now() - timedelta(hours=1)).values_list('user_id', flat=True))
    Alert.objects.bulk_create(Alert(user=user, text=text, link=link) for user in users if user.pk not in recent)


def notify_admins(text, link='', exclude=None):
    users = User.objects.filter(is_staff=True, is_active=True)
    notify(users.exclude(pk=exclude.pk) if exclude else users, text, link)
