"""Decide whether a domain is safe. Anything that can't be confirmed is never called safe."""
import ipaddress
import logging
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import requests
from django.conf import settings

from .models import DomainRule, Event

logger = logging.getLogger(__name__)
Verdict = Event.Verdict

LABEL = re.compile(r'(?!-)[a-z0-9_-]{1,63}(?<!-)')
DANGEROUS_TAGS = {'phishing', 'malware', 'trojan', 'ransomware', 'botnet', 'scam'}
BAD_LABELS = {'malicious-activity', 'compromised'}


@dataclass
class Result:
    domain: str
    verdict: str
    source: str
    detail: str


def normalize_domain(text):
    """Return the bare host name from a domain or web address, or raise ValueError."""
    text = text.strip()
    if '\\' in text or re.search(r'\s', text):
        raise ValueError('Enter a valid domain, such as example.com.')
    try:
        host = urlsplit(text if '://' in text else '//' + text).hostname or ''
    except ValueError:
        host = ''
    host = host.rstrip('.')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('Enter a domain name, not an IP address.')
    try:
        host = host.encode('idna').decode('ascii').lower()
    except UnicodeError:
        host = ''
    labels = host.split('.')
    if (len(host) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(LABEL.fullmatch(label) for label in labels)):
        raise ValueError('Enter a valid domain, such as example.com.')
    return host


def strip_www(domain):
    bare = domain.removeprefix('www.')
    return bare if '.' in bare else domain


def find_rule(domain):
    """Match whole domain labels only. A block rule always beats an allow rule."""
    bare = strip_www(domain)
    labels = domain.split('.')
    parents = {'.'.join(labels[i:]) for i in range(1, len(labels) - 1)}
    matches = [
        rule for rule in DomainRule.objects.filter(domain__in={domain, bare} | parents)
        if rule.domain in (domain, bare) or rule.include_subdomains
    ]
    return next((r for r in matches if r.action == DomainRule.Action.BLOCK), matches[0] if matches else None)


def classify(data):
    """Turn a Maltiverse record into (verdict, detail)."""
    classification = data.get('classification')
    tags = {str(tag).lower() for tag in data.get('tag') or []}
    phishing = data.get('is_phishing') or data.get('is_storing_phishing')
    listed = any(BAD_LABELS & set(item.get('labels') or []) for item in data.get('blacklist') or [])

    if classification == 'malicious':
        return Verdict.MALICIOUS, 'Maltiverse lists this domain as malicious.'
    if classification == 'whitelist':
        return Verdict.SAFE, 'Maltiverse lists this domain as trusted.'
    if phishing or tags & DANGEROUS_TAGS or (classification == 'suspicious' and listed):
        return Verdict.MALICIOUS, 'Maltiverse links this domain to phishing or malware.'
    if classification == 'suspicious':
        return Verdict.SUSPICIOUS, 'Maltiverse lists this domain as suspicious.'
    if classification == 'neutral':
        return Verdict.SAFE, 'Maltiverse has no known threats for this domain.'
    return Verdict.UNVERIFIED, 'Maltiverse has no classification for this domain.'


def ask_maltiverse(domain):
    if not settings.MALTIVERSE_API_KEY:
        return Verdict.UNVERIFIED, 'No Maltiverse key is set up, so only the local lists were checked.'
    try:
        response = requests.get(
            f'https://api.maltiverse.com/hostname/{quote(domain, safe="")}',
            headers={'Authorization': f'Bearer {settings.MALTIVERSE_API_KEY}', 'Accept': 'application/json'},
            timeout=10, allow_redirects=False,
        )
        if response.status_code == 404:
            return Verdict.UNVERIFIED, 'Maltiverse has no record of this domain.'
        if response.status_code in (401, 403):
            return Verdict.UNVERIFIED, 'Maltiverse refused the request. Check the key and its quota.'
        if response.status_code == 429:
            return Verdict.UNVERIFIED, 'The Maltiverse request limit has been reached.'
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError('unexpected response')
        if data.get('status') == 'fail':
            if 'quota' in str(data.get('message', '')).lower():
                return Verdict.UNVERIFIED, 'The Maltiverse request limit has been reached.'
            return Verdict.UNVERIFIED, 'Maltiverse could not check this domain.'
        return classify(data)
    except (requests.RequestException, ValueError, TypeError, AttributeError) as error:
        logger.warning('Maltiverse lookup failed: %s', type(error).__name__)
        return Verdict.UNVERIFIED, 'Maltiverse could not be reached.'


def check_domain(text):
    domain = normalize_domain(text)
    rule = find_rule(domain)
    if rule:
        if rule.action == DomainRule.Action.BLOCK:
            return Result(domain, Verdict.MALICIOUS, 'Local blocklist', f'Matches the blocked domain {rule.domain}.')
        return Result(domain, Verdict.SAFE, 'Local safelist', f'Matches the trusted domain {rule.domain}.')
    verdict, detail = ask_maltiverse(strip_www(domain))
    source = 'Maltiverse' if settings.MALTIVERSE_API_KEY else 'Local lists'
    return Result(domain, verdict, source, detail)
