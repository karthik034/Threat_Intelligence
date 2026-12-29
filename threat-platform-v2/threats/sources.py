"""Outside threat sources. Each lookup returns a Finding and never raises.

A score of None means the source had no answer, which is never treated as safe.
These functions run in threads, so they must not use the database.
"""
import base64
import hashlib
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import quote

import requests
from django.conf import settings
from django.core.cache import cache

from .indicators import HASH_NAMES
from .models import IndicatorType

logger = logging.getLogger(__name__)
TIMEOUT = 10
CACHE_SECONDS = 60 * 60

DANGEROUS_TAGS = {'phishing', 'malware', 'trojan', 'ransomware', 'botnet', 'scam'}
BAD_LABELS = {'malicious-activity', 'compromised'}


@dataclass(frozen=True)
class Finding:
    source: str
    score: int | None
    detail: str
    # False when the source failed, so the answer isn't remembered.
    answered: bool = True


class Unavailable(Exception):
    """The source could not answer. The message is safe to show."""


def request_json(method, url, **kwargs):
    """Return the parsed reply, or None when the source has no record."""
    response = requests.request(method, url, timeout=TIMEOUT, allow_redirects=False, **kwargs)
    if response.status_code == 404:
        return None
    if response.status_code in (401, 403):
        raise Unavailable('Refused the request. Check the key and its quota.')
    if response.status_code == 429:
        raise Unavailable('The request limit has been reached.')
    if response.status_code != 200:
        raise Unavailable('Could not answer right now.')
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError('unexpected reply')
    return data


def maltiverse(kind, value):
    if kind == IndicatorType.HASH:
        name = HASH_NAMES[len(value)]
        path = f'sample/{value}' if name == 'sha256' else f'sample/{name}/{value}'
    elif kind == IndicatorType.URL:
        path = 'url/' + hashlib.sha256(value.encode()).hexdigest()
    else:
        path = ('ip/' if kind == IndicatorType.IP else 'hostname/') + quote(value, safe='')
    data = request_json('GET', f'https://api.maltiverse.com/{path}', headers={
        'Authorization': f'Bearer {settings.MALTIVERSE_API_KEY}', 'Accept': 'application/json'})
    if data is None:
        return None, 'No record.'
    if data.get('status') == 'fail':
        if 'quota' in str(data.get('message', '')).lower():
            raise Unavailable('The request limit has been reached.')
        raise Unavailable('Could not check this.')
    classification = data.get('classification')
    tags = {str(tag).lower() for tag in data.get('tag') or []}
    phishing = data.get('is_phishing') or data.get('is_storing_phishing')
    listed = any(BAD_LABELS & set(item.get('labels') or []) for item in data.get('blacklist') or [])
    if classification == 'malicious':
        return 90, 'Listed as malicious.'
    if classification == 'whitelist':
        return 0, 'Listed as trusted.'
    if phishing or tags & DANGEROUS_TAGS or (classification == 'suspicious' and listed):
        return 80, 'Linked to phishing or malware.'
    if classification == 'suspicious':
        return 50, 'Listed as suspicious.'
    if classification == 'neutral':
        return 0, 'No known threats.'
    return None, 'No classification.'


def virustotal(kind, value):
    path = {
        IndicatorType.DOMAIN: 'domains', IndicatorType.IP: 'ip_addresses',
        IndicatorType.URL: 'urls', IndicatorType.HASH: 'files',
    }[kind]
    if kind == IndicatorType.URL:
        value = base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
    # Reads an existing report only. Nothing is submitted for scanning.
    data = request_json('GET', f'https://www.virustotal.com/api/v3/{path}/{quote(value, safe="")}',
                        headers={'x-apikey': settings.VIRUSTOTAL_API_KEY})
    if data is None:
        return None, 'No record.'
    stats = data['data']['attributes'].get('last_analysis_stats') or {}
    malicious, suspicious = int(stats.get('malicious', 0)), int(stats.get('suspicious', 0))
    clean = int(stats.get('harmless', 0)) + int(stats.get('undetected', 0))
    total = malicious + suspicious + clean
    detail = f'{malicious + suspicious} of {total} scanners flagged this.'
    if malicious >= 3:
        return min(100, 70 + 3 * (malicious - 3)), detail
    if malicious == 2:
        return 50, detail
    if malicious == 1 or suspicious >= 2:
        return 30, detail
    if clean >= 10:
        return 0, detail
    return None, 'Too few scanner results.'


def urlhaus(kind, value):
    if kind == IndicatorType.HASH:
        name = HASH_NAMES[len(value)]
        if name == 'sha1':
            return None, 'SHA-1 hashes are not supported.'
        endpoint, form = 'payload', {f'{name}_hash': value}
    elif kind == IndicatorType.URL:
        endpoint, form = 'url', {'url': value}
    else:
        endpoint, form = 'host', {'host': value}
    data = request_json('POST', f'https://urlhaus-api.abuse.ch/v1/{endpoint}/', data=form,
                        headers={'Auth-Key': settings.URLHAUS_AUTH_KEY})
    status = data.get('query_status') if data else 'no_results'
    if status == 'no_results':
        # URLhaus only lists bad addresses, so a missing entry doesn't mean safe.
        return None, 'Not on the malware list.'
    if status != 'ok':
        raise Unavailable('Could not check this.')
    if endpoint == 'payload':
        return 100, 'Known malware file.'
    if endpoint == 'url':
        if data.get('url_status') == 'online':
            return 95, 'Currently spreading malware.'
        return 75, 'Known for spreading malware.'
    if str((data.get('blacklists') or {}).get('spamhaus_dbl', '')).endswith('_domain'):
        return 85, 'On the Spamhaus blocklist and has hosted malware.'
    # Large file-sharing sites end up here too, so the host alone is only suspicious.
    return 55, 'Malware has been hosted here.'


_misp = None
_misp_lock = threading.Lock()


def misp_client():
    """Connect once and reuse the connection. Connecting makes several requests."""
    global _misp
    from pymisp import PyMISP
    with _misp_lock:
        if _misp is None:
            _misp = PyMISP(settings.MISP_URL, settings.MISP_KEY, ssl=settings.MISP_VERIFY_SSL, timeout=TIMEOUT)
        return _misp


def misp(kind, value):
    from pymisp import PyMISPError
    try:
        found = misp_client().search(
            controller='attributes', value=value, to_ids=True, enforce_warninglist=True, limit=100, pythonify=True)
    except PyMISPError:
        raise Unavailable('Could not answer right now.') from None
    if not isinstance(found, list):
        raise Unavailable('Refused the request. Check the key and its permissions.')
    # MISP treats % as a wildcard, so keep exact matches only. Combined values look like "domain|ip".
    exact = [a for a in found if value.lower() in (str(a.value).lower(), *str(a.value).lower().split('|'))]
    if not exact:
        return None, 'Not in MISP.'
    events = len({a.event_id for a in exact})
    return 80, f'Found in {events} MISP event{"" if events == 1 else "s"}.'


SOURCES = {'MISP': misp, 'Maltiverse': maltiverse, 'URLhaus': urlhaus, 'VirusTotal': virustotal}


def configured():
    ready = {
        'MISP': settings.MISP_URL and settings.MISP_KEY, 'Maltiverse': settings.MALTIVERSE_API_KEY,
        'URLhaus': settings.URLHAUS_AUTH_KEY, 'VirusTotal': settings.VIRUSTOTAL_API_KEY,
    }
    return [name for name in SOURCES if ready[name]]


def ask(name, kind, value):
    key = 'lookup:' + hashlib.sha256(f'{name}|{kind}|{value}'.encode()).hexdigest()
    finding = cache.get(key)
    if finding:
        return finding
    try:
        finding = Finding(name, *SOURCES[name](kind, value))
        cache.set(key, finding, CACHE_SECONDS)
        return finding
    except Unavailable as error:
        detail = str(error)
    except requests.RequestException as error:
        logger.warning('%s lookup failed: %s', name, type(error).__name__)
        detail = 'Could not be reached.'
    except Exception as error:  # A malformed reply must not break the check or count as safe.
        logger.warning('%s gave an unexpected reply: %s', name, type(error).__name__)
        detail = 'Gave an unexpected reply.'
    return Finding(name, None, detail, answered=False)


def ask_all(kind, value):
    names = configured()
    if not names:
        return []
    with ThreadPoolExecutor(len(names)) as pool:
        return list(pool.map(lambda name: ask(name, kind, value), names))


def share_report(report):
    """Create a MISP event for a report. Names of employees and comments are not included."""
    from pymisp import MISPEvent, PyMISPError
    event = MISPEvent()
    event.uuid = str(report.uuid)
    event.info = report.title
    event.distribution = int(settings.MISP_DISTRIBUTION)
    event.threat_level_id = {'critical': 1, 'high': 1, 'medium': 2, 'low': 3}[report.severity]
    event.analysis = 2
    kind = {
        IndicatorType.DOMAIN: 'domain', IndicatorType.IP: 'ip-dst', IndicatorType.URL: 'url',
    }.get(report.indicator_type) or HASH_NAMES[len(report.indicator)]
    event.add_attribute(kind, report.indicator, to_ids=True)
    event.add_attribute('comment', report.description, to_ids=False)
    for tag in report.tag_list:
        event.add_tag(tag)
    try:
        client = misp_client()
        reply = client.add_event(event)
        # An earlier attempt may have worked even though its reply was lost.
        if 'errors' in reply and not client.event_exists(event):
            raise Unavailable('MISP refused the report. Check the key and its permissions.')
        if settings.MISP_PUBLISH and 'errors' in client.publish(event):
            raise Unavailable('MISP saved the report but could not publish it.')
    except (PyMISPError, requests.RequestException) as error:
        logger.warning('Sharing to MISP failed: %s', type(error).__name__)
        raise Unavailable('MISP could not be reached.') from None
