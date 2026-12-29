def alerts(request):
    user = getattr(request, 'user', None)
    if user is None or not user.is_authenticated:
        return {}
    return {'unread_alerts': user.alerts.filter(read=False).count()}
