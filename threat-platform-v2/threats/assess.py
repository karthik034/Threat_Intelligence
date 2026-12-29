"""Work out a risk level from the live details when no threat source knows the indicator.

Every point has a reason that is shown to the user. Analysis alone never says "malicious" or "safe":
those need a source that knows the indicator. The one exception is a file that CIRCL lists as malware.
"""
import re
from dataclasses import dataclass, field

from django.db.models import Sum

from . import feeds
from .checker import LOWEST_SCORE, UNKNOWN_FILE_SCORE, UNKNOWN_SCORE
from .details import domain_parts
from .indicators import host_of, strip_www
from .models import Event, Feed, FeedEntry, IndicatorType

Verdict = Event.Verdict
SOURCE = 'Platform analysis'
# Warning points needed for "suspicious". The score is worked out from the points below.
SUSPICIOUS_FROM = 30
HIGHEST = 65
# A low-risk score starts here and goes down with each piece of evidence. Nothing goes below LOWEST_SCORE.
LOW_START = 25
EVIDENCE = {'established': 4, 'long established': 6, 'popular': 6, 'trusted certificate': 3, 'checked': 5, 'named': 3}
LOW_HIGHEST = 29
LISTED_ADDRESS = 40

# Names that fake sign-in pages often copy. Only the name is compared, not the ending.
BRANDS = {
    'google', 'gmail', 'youtube', 'microsoft', 'office365', 'outlook', 'onedrive', 'apple', 'icloud', 'amazon', 'paypal',
    'facebook', 'instagram', 'whatsapp', 'telegram', 'linkedin', 'netflix', 'adobe', 'dropbox', 'docusign', 'github',
    'coinbase', 'binance', 'metamask', 'visa', 'mastercard', 'americanexpress', 'chase', 'wellsfargo', 'hsbc', 'citibank',
    'dhl', 'fedex', 'usps', 'onlinesbi', 'hdfcbank', 'icicibank', 'axisbank', 'kotak', 'paytm', 'phonepe', 'flipkart',
    'razorpay', 'uidai', 'aadhaar', 'incometax', 'irctc', 'airtel', 'jio',
}
LURES = {'login', 'signin', 'logon', 'verify', 'verification', 'secure', 'security', 'account', 'update', 'support',
         'wallet', 'bank', 'banking', 'kyc', 'refund', 'reward', 'unlock', 'password', 'billing', 'invoice'}
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy',
              'shorturl.at', 't.ly', 's.id', 'tiny.cc', 'bl.ink', 'lnkd.in'}

# Popular services where anyone can publish pages or files under the same name.
SHARED_HOSTS = {
    'google.com', 'sharepoint.com', 'dropbox.com', 'github.com', 'githubusercontent.com', 'gitlab.com', 'medium.com',
    'notion.site', 'canva.com', 'typeform.com', 'jotform.com', 'telegram.org', 't.me', 'discord.com', 'discordapp.com',
    'windows.net', 'live.com', 'wordpress.com', 'weebly.com', 'wix.com', 'wixsite.com', 'mediafire.com', 'mega.nz',
    'pastebin.com', 'archive.org', 'ipfs.io', 'adobe.com', 'box.com', 'wetransfer.com',
}


@dataclass
class Assessment:
    verdict: str
    score: int
    summary: str
    warnings: list = field(default_factory=list)
    good: list = field(default_factory=list)
    unknown: list = field(default_factory=list)
    advice: str = ''


def one_edit_apart(a, b):
    """True when one letter was added, removed, changed or swapped with its neighbour."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    x, y = a[start:], b[start:]
    return x[1:] == y or x == y[1:] or x[1:] == y[1:] or (x[:2] == y[:2][::-1] and x[2:] == y[2:])


def copied_brand(name):
    """Return (brand, points) when a name imitates a well-known one."""
    if name in BRANDS:
        return None, 0
    # A 1 can stand for an i or an l.
    plain = {name.translate(str.maketrans('013457', f'o{one}east')).replace('rn', 'm').replace('vv', 'w') for one in 'il'}
    for brand in BRANDS:
        if brand in {version.replace('-', '') for version in plain}:
            return brand, 35
    for brand in BRANDS:
        if len(brand) >= 6 and one_edit_apart(name, brand):
            return brand, 25
    words = {word for version in plain | {name} for word in re.split(r'[-_]', version)}
    brand = next((brand for brand in sorted(BRANDS) if brand in words), None)
    return brand, 20 if brand else 0


def name_warnings(host):
    """Warning signs in the name itself, as (points, reason)."""
    found, base = [], domain_parts(host)
    label = base.domain
    if any(part.startswith('xn--') for part in host.split('.')):
        found.append((15, 'The name uses special characters, which can imitate ordinary letters.'))
    brand, points = copied_brand(label)
    if not brand:
        brand = next((b for part in base.subdomain.split('.') for b in BRANDS if part and b == part and b != label), None)
        points = 20
    if brand:
        found.append((points, f'The name resembles or uses "{brand}", but this may not be its real site.'))
    lures = LURES & set(re.split(r'[-_.]', f'{base.subdomain}.{label}'))
    if lures and (brand or '-' in label):
        found.append((15, f'The name uses words that are common in fake sign-in pages: {", ".join(sorted(lures))}.'))
    if base.subdomain.count('.') >= 3:
        found.append((10, 'The name has an unusually long chain of subdomains.'))
    if '.'.join(filter(None, (base.domain, base.suffix))) in SHORTENERS:
        found.append((15, 'This is a link shortener, so the real destination is hidden.'))
    return found


def is_shared(kind, host):
    """True when the owner of the domain is probably not the author of the page."""
    base = domain_parts(host)
    site = base.top_domain_under_public_suffix
    return base.is_private or (site in SHARED_HOSTS and (kind == IndicatorType.URL or strip_www(host) != site))


def listed_family(host):
    """Banned sites often return under a new ending, so count how many endings of the same name are listed."""
    name = domain_parts(host).domain
    if len(name) < 5:
        return None
    found = {}
    for value, feed in FeedEntry.objects.filter(
            feed__enabled=True, indicator_type=IndicatorType.DOMAIN, value__startswith=name + '.').values_list(
            'value', 'feed__name')[:200]:
        if domain_parts(value).domain == name:
            found.setdefault(feed, set()).add(value)
    feed = max(found, key=lambda item: len(found[item]), default=None)
    if feed is None or len(found[feed]) < 3:
        return None
    return 30, f'{len(found[feed])} other addresses named "{name}" are listed in {feed}.'


def feeds_loaded():
    return bool(Feed.objects.filter(enabled=True).aggregate(total=Sum('entry_count'))['total'])


def assess(kind, value, sections, listed_by=None):
    """sections are the finished live details. listed_by says which threat source knows the indicator, if any."""
    by_key = {section.key: section for section in sections}
    warnings, good, unknown = [(100, listed_by)] if listed_by else [], [], []
    for section in sections:
        warnings += section.warnings
        good += section.good
        if section.status == 'failed' and section.key != 'names':
            unknown.append(f'{section.title}: {section.message}')

    if kind == IndicatorType.HASH:
        return assess_file(by_key.get('file'), warnings, good, unknown)

    host_kind, host = host_of(value) if kind == IndicatorType.URL else (kind, value)
    if host_kind == IndicatorType.DOMAIN:
        facts = {fact for section in sections for fact in section.facts}
        shared = is_shared(kind, host)
        if shared or 'popular' not in facts:
            warnings = name_warnings(host) + warnings
            family = None if shared or listed_by else listed_family(host)
            if family:
                warnings.append(family)
        # A popular site needs no age. Otherwise an attacker's new site could look fine.
        known = facts >= {'established', 'online'} or facts >= {'popular', 'online'}
    else:
        known, shared = by_key.get('ip') is not None and 'checked' in by_key['ip'].facts, False
    addresses = {address for section in sections for address in section.addresses} - {value}
    listed = {entry.value: entry.feed.name for entry in feeds.find(addresses)}
    if listed:
        address, feed = next(iter(listed.items()))
        warnings.append((LISTED_ADDRESS, f'It is hosted at {address}, which is listed in {feed}.'))
    loaded = feeds_loaded()
    if listed_by:
        pass
    elif loaded:
        good.append('It is not in any of your active threat feeds, reports or lists.')
    else:
        unknown.append('Your threat feeds hold no data yet, so they could not be checked.')

    warnings = sorted(dict.fromkeys(warnings), key=lambda item: -item[0])
    points, reasons = sum(points for points, _ in warnings), [reason for _, reason in warnings]
    if points >= SUSPICIOUS_FROM:
        return Assessment(Verdict.SUSPICIOUS, min(HIGHEST, 20 + points), reasons[0], reasons, good, unknown,
                          'Do not sign in, pay or download anything. Ask your security team to review it.')
    if known and loaded and not shared:
        found = {fact for section in sections for fact in section.facts}
        score = LOW_START - sum(value for fact, value in EVIDENCE.items() if fact in found) + points
        score = max(LOWEST_SCORE, min(LOW_HIGHEST, score))
        return Assessment(Verdict.LOW, score, 'No source lists it as a threat, and no serious warning signs were found.',
                          reasons, good, unknown,
                          'Proceed with normal care. A trusted site can still be hacked, so be alert to unexpected requests.')
    if shared:
        unknown.append('Anyone can publish pages on this hosting service, so its age says nothing about this page.')
    if host_kind == IndicatorType.DOMAIN and 'online' not in facts:
        summary = 'It does not point to a working address, so it could not be analysed fully.'
    else:
        summary = 'No source lists it as a threat, but there is not enough evidence to call it low risk.'
    return Assessment(Verdict.CAUTION, UNKNOWN_SCORE + points // 3, summary, reasons, good, unknown,
                      'Confirm it with the sender through another channel before you use it.')


def assess_file(section, warnings, good, unknown):
    reasons = [reason for _, reason in warnings]
    facts = section.facts if section else ()
    if 'malware' in facts:
        return Assessment(Verdict.MALICIOUS, 90, 'CIRCL hashlookup lists this file as known malware.', reasons, good, unknown,
                          'Do not open it. Isolate any computer where it was opened and report it.')
    if 'known file' in facts:
        return Assessment(Verdict.LOW, 10, 'It matches a file from a known software package.', reasons, good, unknown,
                          'Use it only if you expected this software. Some legitimate tools are also used by attackers.')
    if section is None or section.status == 'failed':
        summary = 'The public file list could not be reached.'
    elif section.status == 'ok':
        summary = 'It is in a public file list, but the list has little confidence in it.'
    else:
        summary = 'No available source recognises this file.'
        unknown.append('A hash only identifies a file. What the file does cannot be worked out from it.')
    return Assessment(
        Verdict.CAUTION, UNKNOWN_FILE_SCORE, summary, reasons, good, unknown,
        'Do not open the file until an antivirus scan of the file itself is clean, and confirm who sent it.')


def finish(event, sections):
    """Return the assessment, and store it when no threat source had an answer. Safe to repeat."""
    known_threat = event.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS) and event.source != SOURCE
    result = assess(event.indicator_type, event.indicator, sections,
                    f'{event.source}: {event.detail}' if known_threat else None)
    if event.verdict == Verdict.CAUTION and event.source != SOURCE and not event.imported:
        fields = {'verdict': result.verdict, 'score': result.score, 'source': SOURCE, 'detail': result.summary[:255]}
        changed = Event.objects.filter(pk=event.pk, verdict=Verdict.CAUTION).exclude(source=SOURCE).update(**fields)
        for name, value in fields.items():
            setattr(event, name, value)
        if changed and result.verdict == Verdict.MALICIOUS:
            from .activity import alert_malicious
            alert_malicious(event)
    return result
