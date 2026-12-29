"""Recognise and normalise domains, IP addresses, web addresses and file hashes."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from .models import IndicatorType

LABEL = re.compile(r'(?!-)[a-z0-9_-]{1,63}(?<!-)')
HASH = re.compile(r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}')
HASH_NAMES = {32: 'md5', 40: 'sha1', 64: 'sha256'}
INVALID = 'Enter a valid domain, IP address, web address or file hash.'


def normalize_domain(host):
    try:
        host = host.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ValueError(INVALID) from None
    labels = host.split('.')
    if (len(host) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(LABEL.fullmatch(label) for label in labels)):
        raise ValueError(INVALID)
    return host


def normalize_host(host):
    """Return (type, value) for the host part of an address."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return IndicatorType.DOMAIN, normalize_domain(host)
    if not address.is_global or address.is_multicast or getattr(address, 'scope_id', None):
        raise ValueError('This IP address is private or reserved, so it can\'t be checked.')
    return IndicatorType.IP, str(address)


def parse(text):
    """Return (type, value), or raise ValueError with a message for the user."""
    text = text.strip()
    if HASH.fullmatch(text.lower()):
        return IndicatorType.HASH, text.lower()
    if '\\' in text or re.search(r'[\s\x00-\x1f\x7f]', text):
        raise ValueError(INVALID)
    try:
        return normalize_host(text)
    except ValueError as error:
        if str(error) != INVALID:
            raise
    try:
        parts = urlsplit(text if '://' in text else 'http://' + text)
        port = parts.port
    except ValueError:
        raise ValueError(INVALID) from None
    if parts.scheme not in ('http', 'https'):
        raise ValueError('Only http and https web addresses can be checked.')
    kind, host = normalize_host(parts.hostname or '')
    if parts.path in ('', '/') and not parts.query and port is None:
        return kind, host
    # The user name, password and fragment are dropped: they don't identify the page.
    netloc = f'[{host}]' if ':' in host else host
    if port is not None:
        netloc += f':{port}'
    url = urlunsplit((parts.scheme, netloc, parts.path or '/', parts.query, ''))
    if len(url) > 2048:
        raise ValueError('This web address is too long to check.')
    return IndicatorType.URL, url


def host_of(url):
    """Return (type, value) for the host of a normalised web address."""
    return normalize_host(urlsplit(url).hostname)


def strip_www(domain):
    bare = domain.removeprefix('www.')
    return bare if '.' in bare else domain
