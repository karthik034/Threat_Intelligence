import ipaddress

from django.conf import settings


def client_ip(request):
    """Return the visitor's address. Behind a proxy, CLIENT_IP_HEADER names the header the proxy sets."""
    if request is None:
        return None
    name = settings.CLIENT_IP_HEADER
    value = request.headers.get(name, '') if name else request.META.get('REMOTE_ADDR', '')
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None
