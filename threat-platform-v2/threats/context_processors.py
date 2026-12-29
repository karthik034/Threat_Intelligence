from django.conf import settings


def platform(request):
    context = {'organisation': settings.ORGANISATION_NAME}
    user = getattr(request, 'user', None)
    if user is not None and user.is_authenticated:
        context['unread_alerts'] = user.alerts.filter(read=False).count()
    return context
