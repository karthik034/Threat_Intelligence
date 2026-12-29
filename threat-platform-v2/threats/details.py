"""Live details about an indicator: registration, DNS, certificate, hosting and known files.

Each section is fetched in a shared background pool, so a slow outside service never holds up a page.
People who look up the same thing share one request. These functions must not use the database.
Only the domain, IP address or file hash is sent out. The path of a URL never is, and no page is opened.
"""
import hashlib
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone as tz
from urllib.parse import parse_qsl, urlsplit

import dns.exception
import dns.resolver
import dns.reversename
import requests
import tldextract
from cryptography import x509
from cryptography.x509.oid import NameOID
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

from . import geo
from .indicators import HASH_NAMES, host_of
from .models import IndicatorType

logger = logging.getLogger(__name__)
TIMEOUT = (5, 12)
WORKERS = 32
MAX_WAITING = 300
FAILED_SECONDS = 60
MAX_REPLY = 6 * 1024 * 1024
HOUR = 60 * 60
HEADERS = {'User-Agent': 'threat-intelligence-platform/2', 'Accept': 'application/rdap+json, application/json'}

# Uses the list that comes with the package, so nothing is downloaded.
suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
# This one also treats hosting services such as github.io as endings, so each customer's site counts separately.
domain_parts = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


class Missing(Exception):
    """The source answered, and has nothing. The message is safe to show."""


class Failed(Exception):
    """The source could not answer. The message is safe to show."""


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    source: str
    status: str = 'pending'  # pending, ok, empty or failed
    rows: tuple = ()  # (label, list of values)
    warnings: tuple = ()  # (risk points, reason)
    good: tuple = ()  # Reasons that lower the concern.
    facts: tuple = ()  # Short words that the risk assessment looks for.
    addresses: tuple = ()
    message: str = ''
    fetched_at: datetime | None = None


@dataclass
class Found:
    rows: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    good: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    addresses: list = field(default_factory=list)
    partial: bool = False  # True when something is still missing, so ask again soon.

    def add(self, label, values, limit=8):
        """Add a row, leaving out empty values."""
        values = [values] if isinstance(values, str) or not hasattr(values, '__iter__') else values
        values = list(dict.fromkeys(str(value).strip()[:300] for value in values if value not in (None, '')))
        values = [value for value in values if value]
        if values:
            extra = len(values) - limit
            self.rows.append((label, values[:limit] + ([f'and {extra} more'] if extra > 0 else [])))


def fetch_json(url, params=None, timeout=TIMEOUT):
    """Return the parsed reply, or None when there is no record. Large replies are refused."""
    with requests.get(url, params=params, headers=HEADERS, timeout=timeout, stream=True) as response:
        if response.status_code == 404:
            return None
        if response.status_code == 429:
            raise Failed('This source has reached its request limit. Try again in a minute.')
        if response.status_code != 200:
            raise Failed('This source could not answer right now.')
        body, deadline = b'', time.monotonic() + 25
        for chunk in response.iter_content(65536):
            body += chunk
            if len(body) > MAX_REPLY or time.monotonic() > deadline:
                raise Failed('This source sent more data than can be shown.')

    return json.loads(body)


# Dates

def parse_date(text):
    try:
        moment = datetime.fromisoformat(str(text).replace('Z', '+00:00'))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=tz.utc)


def days_since(moment):
    return (timezone.now() - moment).days


def span(days):
    if days < 1:
        return 'less than a day'
    for size, name in ((365, 'year'), (30, 'month'), (1, 'day')):
        if days >= size:
            count = days // size
            return f'{count} {name}{"" if count == 1 else "s"}'


def show_date(moment):
    if moment is None:
        return None
    days = days_since(moment)
    text = f'{moment.day} {moment:%b %Y}'
    return f'{text} ({span(days)} ago)' if days >= 0 else f'{text} (in {span(-days)})'


# Registration (RDAP, the official replacement for WHOIS)

def rdap_servers(name):
    """The official list of which registry answers for what, from IANA."""
    key = f'rdap:{name}'
    services = cache.get(key)
    if services is None:
        services = (fetch_json(f'https://data.iana.org/rdap/{name}.json') or {}).get('services') or []
        cache.set(key, services, 24 * 60 * 60)
    return services


def pick_server(urls):
    url = next((u for u in urls if u.startswith('https://')), None)
    if url is None:
        raise Missing('This registry does not publish live registration data.')
    return url.rstrip('/')


def card(entity):
    """Read the contact card of an RDAP entity as {name: value}."""
    values = {}
    for item in (entity.get('vcardArray') or [None, []])[1]:
        if len(item) < 4:
            continue
        value = item[3]
        if item[0] == 'adr' and isinstance(value, list):
            value = value[-1] or (item[1] or {}).get('cc')
        if isinstance(value, list):
            value = ' '.join(str(part) for part in value if part)
        if value:
            values.setdefault(item[0], str(value))
    return values


def people(entities, depth=0):
    """Yield (roles, contact card) for every entity, including nested ones."""
    for entity in entities or []:
        yield entity.get('roles') or [], card(entity)
        if depth < 3:
            yield from people(entity.get('entities'), depth + 1)


def contact(entities, role, *names):
    for roles, values in people(entities):
        if role in roles:
            for name in names:
                if values.get(name) and 'redacted' not in values[name].lower():
                    return values[name]
    return None


def dates(record):
    return {event.get('eventAction'): parse_date(event.get('eventDate')) for event in record.get('events') or []}


def domain_registration(domain):
    parts = suffixes(domain)
    if not parts.suffix or not parts.domain:
        raise Missing('This name does not end in a public domain extension, so it cannot be registered.')
    name = parts.top_domain_under_public_suffix
    ending = name.rsplit('.', 1)[1]
    server = next((urls for endings, urls in rdap_servers('dns') if ending in endings), None)
    if server is None:
        raise Missing(f'The registry for .{ending} does not publish live registration data.')
    record = fetch_json(f'{pick_server(server)}/domain/{name}')
    if record is None:
        raise Missing(f'The registry has no record of {name}. It may not be registered.')
    found, entities, when = Found(), record.get('entities'), dates(record)
    found.add('Registered domain', name)
    found.add('Registrar', contact(entities, 'registrar', 'fn', 'org'))
    found.add('Registrant', contact(entities, 'registrant', 'org', 'fn'))
    found.add('Registrant country', contact(entities, 'registrant', 'adr'))
    created, expires = when.get('registration'), when.get('expiration')
    found.add('Registered', show_date(created))
    found.add('Expires', show_date(expires))
    found.add('Last changed', show_date(when.get('last changed')))
    found.add('Status', [str(status).capitalize() for status in record.get('status') or []])
    found.add('Name servers', [str(item.get('ldhName', '')).lower().rstrip('.')
                               for item in record.get('nameservers') or []])
    signed = (record.get('secureDNS') or {}).get('delegationSigned')
    found.add('DNSSEC', None if signed is None else 'Signed' if signed else 'Not signed')
    found.add('Report abuse to', contact(entities, 'abuse', 'email'))
    if created:
        age = days_since(created)
        if age < 90:
            found.warnings.append((35 if age < 30 else 20, f'{name} was registered {span(age)} ago. New domains are often used in attacks.'))
        else:
            found.facts.append('established')
            if age >= 5 * 365:
                found.facts.append('long established')
            found.good.append(f'{name} was registered {span(age)} ago.')
    if expires and expires < timezone.now():
        found.warnings.append((10, f'The registration of {name} has expired.'))
    if any('hold' in str(status).lower() for status in record.get('status') or []):
        found.warnings.append((30, f'{name} is on hold, which registries often use to suspend abusive domains.'))
    return found


def ip_registration(value):
    address = ipaddress.ip_address(value)
    best = None
    for ranges, urls in rdap_servers(f'ipv{address.version}'):
        for text in ranges:
            network = ipaddress.ip_network(text)
            if address in network and (best is None or network.prefixlen > best[0]):
                best = network.prefixlen, urls
    if best is None:
        raise Missing('No registry is listed for this address.')
    record = fetch_json(f'{pick_server(best[1])}/ip/{value}')
    if record is None:
        raise Missing('The registry has no record of this address.')
    found, entities, when = Found(), record.get('entities'), dates(record)
    found.add('Organisation', contact(entities, 'registrant', 'fn', 'org')
              or contact(entities, 'administrative', 'org', 'fn'))
    found.add('Network name', record.get('name'))
    blocks = [f"{item.get('v4prefix') or item.get('v6prefix')}/{item.get('length')}"
              for item in record.get('cidr0_cidrs') or []]
    found.add('Address range', blocks or f"{record.get('startAddress')} to {record.get('endAddress')}")
    found.add('Registered country', record.get('country'))
    found.add('Allocation', str(record.get('type') or '').capitalize())
    found.add('Registered', show_date(when.get('registration')))
    found.add('Last changed', show_date(when.get('last changed')))
    found.add('Report abuse to', contact(entities, 'abuse', 'email'))
    return found


# DNS

_resolver = None


def resolver():
    global _resolver
    if _resolver is None:
        made = dns.resolver.Resolver()
        made.lifetime = 6
        made.cache = dns.resolver.LRUCache(5000)
        _resolver = made
    return _resolver


def records(name, kind):
    """Return the records as text. Empty when there are none."""
    try:
        answer = resolver().resolve(name, kind, search=False)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    if kind == 'TXT':
        return [b''.join(item.strings).decode('utf-8', 'replace') for item in answer]
    if kind == 'MX':
        return [f'{str(item.exchange).rstrip(".")} (priority {item.preference})'
                for item in sorted(answer, key=lambda item: item.preference)]
    return [str(item).rstrip('.') for item in answer]


def optional(name, kind):
    """The same, for extras that must not break the section. None means it could not be read."""
    try:
        return records(name, kind)
    except dns.exception.DNSException:
        return None


def is_public_name(domain):
    return bool(suffixes(domain).suffix)


def addresses_of(domain):
    """Public addresses only, so an internal name can't reveal or reach this server's own network."""
    if not is_public_name(domain):
        raise Missing('This name does not end in a public domain extension.')
    try:
        resolver().resolve(domain, 'SOA', search=False, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        raise Missing('This name does not exist in DNS.') from None
    except dns.exception.DNSException:
        pass
    try:
        found = records(domain, 'A') + (optional(domain, 'AAAA') or [])
    except dns.exception.DNSException:
        raise Failed('The name servers for this domain did not answer.') from None
    return [text for text in found if ipaddress.ip_address(text).is_global]


def dns_records(domain):
    addresses = addresses_of(domain)
    base = suffixes(domain).top_domain_under_public_suffix or domain
    found = Found(addresses=addresses)
    found.add('IPv4 addresses', [a for a in addresses if ':' not in a])
    found.add('IPv6 addresses', [a for a in addresses if ':' in a])
    found.add('Alias of', optional(domain, 'CNAME') or [])
    mail = optional(domain, 'MX')
    found.add('Mail servers', mail or [])
    found.add('Name servers', optional(base, 'NS') or [])
    texts = optional(domain, 'TXT')
    policy = [t for t in optional(f'_dmarc.{base}', 'TXT') or [] if t.lower().startswith('v=dmarc1')]
    sender = [t for t in texts or [] if t.lower().startswith('v=spf1')]
    found.add('SPF', sender)
    found.add('DMARC', policy)
    found.add('Other text records', [t for t in texts or [] if t not in sender], limit=6)
    found.add('Allowed certificate issuers', [
        m.group(1) for m in (re.match(r'\d+ issue \"([^\";]+)', t) for t in optional(base, 'CAA') or []) if m])
    if addresses:
        found.facts.append('online')
    else:
        found.warnings.append((5, f'{domain} does not point to any public address at the moment.'))
    if mail and texts is not None and not sender:
        found.warnings.append((5, f'{domain} receives email but has no SPF record, so its sender address is easier to forge.'))
    rank = popular_sites()
    if rank is not None and domain_parts(domain).top_domain_under_public_suffix in rank:
        found.facts.append('popular')
        found.good.append(f'{base} is one of the 10,000 most used sites on the internet.')
    if not found.rows:
        raise Missing('This name has no DNS records.')
    return found


# Certificate

def handshake(address, host, verify):
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, 443), timeout=6) as plain:
        with context.wrap_socket(plain, server_hostname=host) as secure:
            return secure.getpeercert(binary_form=True), secure.version()


def name_part(name, oid):
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def certificate(domain):
    """Read the certificate the site shows. Only a secure connection is opened. No page is requested."""
    addresses = addresses_of(domain)
    if not addresses:
        raise Missing('This name does not point to a public address.')
    address, problem = addresses[0], None
    try:
        try:
            raw, version = handshake(address, domain, True)
        except ssl.SSLCertVerificationError as error:
            problem = error.verify_message or 'It could not be verified'
            raw, version = handshake(address, domain, False)
    except ssl.SSLError:
        raise Failed('The site did not complete a secure connection.') from None
    except OSError:
        raise Missing('The site does not accept secure connections on port 443.') from None
    cert = x509.load_der_x509_certificate(raw)
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    found = Found()
    found.add('Trust', f'Not trusted: {problem.rstrip(".")}' if problem else 'Trusted and valid for this name')
    found.add('Issued to', name_part(cert.subject, NameOID.ORGANIZATION_NAME) or name_part(cert.subject, NameOID.COMMON_NAME))
    found.add('Issued by', ', '.join(dict.fromkeys(filter(None, [
        name_part(cert.issuer, NameOID.COMMON_NAME), name_part(cert.issuer, NameOID.ORGANIZATION_NAME)]))))
    found.add('Valid from', show_date(start))
    found.add('Valid until', show_date(end))
    found.add('Covers', names)
    found.add('Connection', version)
    found.add('Fingerprint (SHA-256)', hashlib.sha256(raw).hexdigest())
    if problem:
        found.warnings.append((20, f'The certificate of {domain} is not trusted: {problem.rstrip(".")}.'))
    else:
        found.facts.append('trusted certificate')
        found.good.append(f'{domain} has a trusted certificate. This only means the connection is private.')
    return found


_slots = deque()
_slots_lock = threading.Lock()


def certificate_history(domain):
    """Names seen in public certificate logs. crt.sh is a free shared service, so ask it rarely."""
    if not is_public_name(domain):
        raise Missing('This name does not end in a public domain extension.')
    base = suffixes(domain).top_domain_under_public_suffix or domain
    with _slots_lock:
        now = time.monotonic()
        while _slots and now - _slots[0] > 60:
            _slots.popleft()
        if len(_slots) >= 4:
            raise Failed('The certificate log is busy. Try again in a minute.')
        _slots.append(now)
    logged = fetch_json('https://crt.sh/', {'q': f'%.{base}', 'output': 'json', 'exclude': 'expired'}, (5, 25))
    if not logged:
        raise Missing('No current certificates were found in the public logs.')
    names, newest = set(), None
    for item in logged:
        names |= {name.strip().lower() for name in str(item.get('name_value', '')).splitlines()}
        issued = parse_date(item.get('not_before'))
        newest = max(filter(None, (newest, issued)), default=None)
    names = sorted(name for name in names if name == base or name.endswith('.' + base))
    found = Found()
    found.add('Current certificates', f'{len(logged):,}')
    found.add('Newest issued', show_date(newest))
    found.add('Names in use', names, limit=20)
    return found


# Popularity

def popular_sites():
    """The 10,000 most used sites, from the free MISP warning lists. None when it could not be read."""
    sites = cache.get('popular-sites')
    if sites is None:
        try:
            data = fetch_json('https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/tranco10k/list.json')
            sites = frozenset(data['list'])
        except (Failed, requests.RequestException, ValueError, KeyError, TypeError):
            return None
        cache.set('popular-sites', sites, 24 * HOUR)
    return sites


# Hosting

def tor_exits():
    exits = cache.get('tor-exits')
    if exits is None:
        response = requests.get('https://check.torproject.org/torbulkexitlist', headers=HEADERS, timeout=TIMEOUT)
        response.raise_for_status()
        exits = frozenset(response.text.split())
        if not exits:
            raise ValueError('empty list')
        cache.set('tor-exits', exits, 60 * 60)
    return exits


def on_tor(address):
    """None when the list could not be read."""
    try:
        return address in tor_exits()
    except (requests.RequestException, ValueError):
        return None


def ip_hosting(value):
    found, where = Found(addresses=[value], partial=not geo.ready()), geo.locate(value)
    found.add('Location', where['place'])
    found.add('Network', where['network'])
    names = optional(dns.reversename.from_address(value).to_text(), 'PTR') or []
    found.add('Reverse DNS', names)
    if names:
        found.facts.append('named')
    tor = on_tor(value)
    found.add('Tor exit address', None if tor is None else 'Yes' if tor else 'No')
    if tor:
        found.warnings.append((40, f'{value} is a Tor exit address, so the real sender is hidden.'))
    elif tor is not None and where['network']:
        found.facts.append('checked')
        found.good.append(f"It belongs to {where['network']} and is not a Tor exit address.")
    if not found.rows:
        raise Missing('No hosting details were found.')
    return found


def domain_hosting(domain):
    addresses = addresses_of(domain)
    if not addresses:
        raise Missing('This name does not point to a public address.')
    found = Found(addresses=addresses, partial=not geo.ready())
    for address in addresses[:4]:
        where = geo.locate(address)
        found.add(address, [where['network'], where['place']])
    if not found.rows:
        raise Missing('Location data is still being prepared. Try again in a few minutes.')
    return found


# URL and file

def url_parts(url):
    parts = urlsplit(url)
    found = Found()
    found.add('Protocol', parts.scheme.upper())
    found.add('Host', parts.hostname)
    found.add('Port', parts.port)
    found.add('Path', parts.path)
    found.add('Parameters', [name for name, _ in parse_qsl(parts.query, keep_blank_values=True)], limit=12)
    found.add('Length', f'{len(url)} characters')
    host = parts.hostname or ''
    if parts.scheme == 'http':
        found.warnings.append((5, 'The link uses HTTP, so anything entered on the page can be read on the way.'))
    if ':' in host or host.replace('.', '').isdigit():
        found.warnings.append((25, 'The link uses an IP address instead of a name.'))
    if parts.port not in (None, 80, 443):
        found.warnings.append((15, f'The link uses the unusual port {parts.port}.'))
    if re.search(r'\.(exe|scr|msi|bat|cmd|ps1|vbs|js|jar|apk|iso|img|lnk|hta)$', parts.path, re.I):
        found.warnings.append((20, 'The link points to a type of file that can run on a computer or phone.'))
    return found


def known_file(value):
    name = HASH_NAMES[len(value)]
    record = fetch_json(f'https://hashlookup.circl.lu/lookup/{name}/{value}')
    if record is None:
        raise Missing('Not in the public list of known files. New malware is usually unknown too.')
    found = Found()
    product = record.get('ProductCode') if isinstance(record.get('ProductCode'), dict) else {}
    system = record.get('OpSystemCode') if isinstance(record.get('OpSystemCode'), dict) else {}
    found.add('File name', str(record.get('FileName') or '').replace('\\', '/').rsplit('/', 1)[-1])
    size = str(record.get('FileSize') or '')
    found.add('Size', f'{int(size):,} bytes' if size.isdigit() else None)
    found.add('Product', ' '.join(str(product.get(k) or '') for k in ('ProductName', 'ProductVersion')).strip())
    category = str(product.get('ApplicationType') or '')
    found.add('Product type', category)
    found.add('System', None if system.get('OpSystemName') == 'TBD' else system.get('OpSystemName'))
    found.add('Package', [f"{p.get('PackageName')} {p.get('PackageVersion', '')}"
                          for p in record.get('parents') or [] if isinstance(p, dict) and p.get('PackageName')])
    for label in ('MD5', 'SHA-1', 'SHA-256'):
        found.add(label, str(record.get(label) or '').lower())
    found.add('Known from', record.get('source') or record.get('db'))
    trust = record.get('hashlookup:trust')
    found.add('Source confidence', None if trust is None else f'{trust} of 100')
    if record.get('KnownMalicious'):
        found.add('Listed as malicious by', record['KnownMalicious'])
        found.facts.append('malware')
    elif 'hack' in category.lower():
        found.warnings.append((20, 'The public list files it under hacking tools.'))
    elif trust is None or (str(trust).isdigit() and int(trust) >= 50):
        found.facts.append('known file')
        found.good.append('It is a known file from a public software list, which means it is published, not that it is harmless.')
    return found


def file_hash(value):
    found = Found()
    found.add('Type', {'md5': 'MD5', 'sha1': 'SHA-1', 'sha256': 'SHA-256'}[HASH_NAMES[len(value)]])
    if len(value) < 64:
        found.warnings.append((0, 'MD5 and SHA-1 can be forged. Use the SHA-256 hash when you have it.'))
    return found


# key: (title, source, function, seconds to keep)
SECTIONS = {
    'url': ('Link structure', 'Read from the URL', url_parts, HOUR),
    'registration': ('Domain registration', 'Domain registry (RDAP)', domain_registration, 6 * HOUR),
    'dns': ('DNS records', 'Live DNS', dns_records, 5 * 60),
    'certificate': ('Website certificate', 'Read from the site', certificate, HOUR),
    'hosting': ('Hosting', 'DNS and DB-IP', domain_hosting, 5 * 60),
    'names': ('Related names', 'Certificate logs (crt.sh)', certificate_history, 24 * HOUR),
    'ip': ('Location and network', 'DB-IP, DNS and Tor Project', ip_hosting, HOUR),
    'network': ('Network registration', 'Internet registry (RDAP)', ip_registration, 6 * HOUR),
    'hash': ('Hash', 'Read from the hash', file_hash, HOUR),
    'file': ('Known file record', 'CIRCL hashlookup', known_file, 24 * HOUR),
}
DOMAIN_SECTIONS = ('registration', 'hosting', 'dns', 'certificate', 'names')
IP_SECTIONS = ('ip', 'network')


def plan(kind, value):
    """Return the (section, value) pairs to fetch."""
    if kind == IndicatorType.HASH:
        return [('file', value), ('hash', value)]
    if kind == IndicatorType.URL:
        return [('url', value), *plan(*host_of(value))]
    return [(key, value) for key in (IP_SECTIONS if kind == IndicatorType.IP else DOMAIN_SECTIONS)]


_pool = ThreadPoolExecutor(WORKERS, thread_name_prefix='details')
_running = set()
_running_lock = threading.Lock()


def cache_key(key, value):
    return 'details:' + hashlib.sha256(f'{key}|{value}'.encode()).hexdigest()


def fetch(key, value):
    title, source, function, keep = SECTIONS[key]
    section = Section(key, title, source, fetched_at=timezone.now())
    try:
        found = function(value)
        section = replace(section, status='ok', rows=tuple(found.rows), warnings=tuple(found.warnings),
                          good=tuple(found.good), facts=tuple(found.facts), addresses=tuple(found.addresses))
        keep = FAILED_SECONDS if found.partial else keep
    except Missing as problem:
        section, keep = replace(section, status='empty', message=str(problem)), min(keep, HOUR)
    except Failed as problem:
        section, keep = replace(section, status='failed', message=str(problem)), FAILED_SECONDS
    except Exception as error:  # One broken reply must not affect the other sections.
        reachable = not isinstance(error, (requests.RequestException, OSError, dns.exception.DNSException))
        logger.warning('Details %s failed: %s', key, type(error).__name__)
        section, keep = replace(section, status='failed', message='This source sent an unexpected reply.' if reachable
                                else 'This source could not be reached.'), FAILED_SECONDS
    return section, keep


_waiting = []  # (names still being fetched, function to call once they are done)


def when_ready(kind, value, callback):
    """Call the function in the background once the risk can be assessed, even if the user has left the page."""
    names = {cache_key(*item) for item in plan(kind, value) if item[0] != 'names'}
    with _running_lock:
        left = names & _running
        if left:
            _waiting.append((left, callback))
            return
    _pool.submit(callback)


def _work(key, value):
    name = cache_key(key, value)
    try:
        section, keep = fetch(key, value)
        cache.set(name, section, keep)
    finally:
        with _running_lock:
            _running.discard(name)
            for left, _ in _waiting:
                left.discard(name)
            ready = [callback for left, callback in _waiting if not left]
            _waiting[:] = [item for item in _waiting if item[0]]
        for callback in ready:
            _pool.submit(callback)


def collect(kind, value):
    """Return every section at once. Those not ready yet are pending, and are fetched in the background."""
    if not settings.LIVE_DETAILS:
        return []
    try:
        wanted = plan(kind, value)
    except (ValueError, KeyError):  # An old log entry that isn't valid any more.
        return []
    sections = []
    for key, item in wanted:
        name = cache_key(key, item)
        section = cache.get(name)
        if section is None:
            title, source, *_ = SECTIONS[key]
            section = Section(key, title, source)
            with _running_lock:
                start = name not in _running and len(_running) < MAX_WAITING
                busy = name not in _running and not start
                if start:
                    _running.add(name)
            if start:
                _pool.submit(_work, key, item)
            elif busy:
                section = replace(section, status='failed', message='Many lookups are running. Try again in a minute.')
        sections.append(section)
    return sections


def is_pending(sections):
    return any(section.status == 'pending' for section in sections)


def is_undecided(sections):
    """True while the risk can't be assessed yet. The certificate log is slow and isn't needed for that."""
    return any(section.status == 'pending' and section.key != 'names' for section in sections)


def wait(kind, value, seconds):
    """Return the sections once they are ready, or as they are when the time is up."""
    deadline = time.monotonic() + seconds
    while is_undecided(sections := collect(kind, value)) and time.monotonic() < deadline:
        time.sleep(0.25)
    return sections
