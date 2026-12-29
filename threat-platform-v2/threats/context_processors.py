from django.conf import settings
from django.db.models import Count, Max, Q

from .models import Feed
from .navigation import menu


def feed_health():
    """Whether the threat lists behind every lookup are up to date."""
    return Feed.objects.filter(enabled=True).aggregate(
        total=Count('id'), active=Count('id', filter=Q(error='', updated_at__isnull=False)),
        failing=Count('id', filter=~Q(error='')), updated=Max('updated_at'))


def platform(request):
    context = {'organisation': settings.ORGANISATION_NAME}
    user = getattr(request, 'user', None)
    if user is not None and user.is_authenticated:
        here = request.resolver_match.url_name if request.resolver_match else ''
        groups, place = menu(user, here)
        latest = list(user.alerts.all()[:5])
        context |= {
            'unread_alerts': user.alerts.filter(read=False).count(), 'latest_alerts': latest,
            'menu': groups, 'place': place, 'feed_health': feed_health()}
    return context
