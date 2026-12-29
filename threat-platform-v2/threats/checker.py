"""Combine the local lists, approved reports and outside sources into one answer."""
from dataclasses import dataclass, field

from . import feeds, sources
from .indicators import host_of, parse, strip_www
from .models import Event, IndicatorType, Report, Rule
from .sources import Finding

Verdict = Event.Verdict
MALICIOUS_FROM = 70
SUSPICIOUS_FROM = 30
REPORT_SCORES = {'low': 40, 'medium': 60, 'high': 85, 'critical': 95}


@dataclass
class Result:
    kind: str
    value: str
    verdict: str
    score: int | None
    source: str
    detail: str
    findings: list = field(default_factory=list)
    event: Event | None = None  # The log entry, once the lookup is recorded.


def find_rule(kind, value):
    """Match whole domain labels only. A block rule always beats an allow rule."""
    if kind == IndicatorType.URL:
        kind, value = host_of(value)
    exact, parents = {value}, set()
    if kind == IndicatorType.DOMAIN:
        exact.add(strip_www(value))
        labels = value.split('.')
        parents = {'.'.join(labels[i:]) for i in range(1, len(labels) - 1)}
    matches = [rule for rule in Rule.objects.filter(value__in=exact | parents)
               if rule.value in exact or rule.include_subdomains]
    return next((r for r in matches if r.action == Rule.Action.BLOCK), matches[0] if matches else None)


def find_reports(kind, value):
    values = {value}
    if kind == IndicatorType.DOMAIN:
        values |= {strip_www(value), 'www.' + strip_www(value)}
    # MySQL ignores case when it compares, but the path of a web address is case-sensitive.
    return [report for report in Report.objects.filter(
        status=Report.Status.APPROVED, indicator_type=kind, indicator__in=values) if report.indicator in values]


def local_findings(kind, value):
    """What employees reported and what the downloaded feeds say. Nothing leaves this computer."""
    values = {value}
    if kind == IndicatorType.DOMAIN:
        values |= {strip_www(value), 'www.' + strip_www(value)}
    findings = [Finding('Internal report', REPORT_SCORES[r.severity], r.title) for r in find_reports(kind, value)]
    for name, entry in {entry.feed.name: entry for entry in feeds.find(values)}.items():
        findings.append(Finding(name, entry.feed.score, entry.event.title if entry.event else 'Listed in this feed.'))
    return findings


def combine(findings):
    """Return (verdict, score, deciding finding). The worst answer wins."""
    bad = [f for f in findings if f.score is not None and f.score >= SUSPICIOUS_FROM]
    if bad:
        worst = max(bad, key=lambda f: f.score)
        score = min(100, worst.score + 5 * (len({f.source for f in bad}) - 1))
        return (Verdict.MALICIOUS if score >= MALICIOUS_FROM else Verdict.SUSPICIOUS), score, worst
    clean = next((f for f in findings if f.score is not None), None)
    if clean:
        return Verdict.SAFE, 0, clean
    return Verdict.CAUTION, None, None


def check(text):
    kind, value = parse(text)
    rule = find_rule(kind, value)
    if rule and rule.action == Rule.Action.BLOCK:
        return Result(kind, value, Verdict.MALICIOUS, 100, 'Blocklist', f'Matches the blocked entry {rule.value}.')

    findings = local_findings(kind, value)
    trusted = Finding('Allowlist', 0, f'Matches the allowed entry {rule.value}.') if rule else None
    # A trusted site such as github.com can still host a bad page, so trust doesn't cover full web addresses.
    if trusted and kind != IndicatorType.URL and not findings:
        return Result(kind, value, Verdict.SAFE, 0, trusted.source, trusted.detail)

    lookup = strip_www(value) if kind == IndicatorType.DOMAIN else value
    findings += sources.ask_all(kind, lookup)
    if kind == IndicatorType.URL and combine(findings)[0] in (Verdict.SAFE, Verdict.CAUTION):
        # Nothing bad on the page itself, so see whether its site is known to be bad.
        host_kind, host = host_of(value)
        about_host = local_findings(host_kind, host)
        if not trusted:
            about_host += sources.ask_all(host_kind, strip_www(host) if host_kind == IndicatorType.DOMAIN else host)
        findings += [Finding(f.source, f.score, f'About {host}: {f.detail}')
                     for f in about_host if f.score and f.score >= SUSPICIOUS_FROM]

    verdict, score, deciding = combine(findings)
    if deciding:
        return Result(kind, value, verdict, score, deciding.source, deciding.detail, findings)
    if not sources.configured():
        detail = 'No match in your threat feeds, reports or lists.'
    elif any(not f.answered for f in findings):
        detail = 'Not enough sources responded to reach a verdict. Try again later.'
    else:
        detail = 'No intelligence source holds information about this indicator.'
    return Result(kind, value, verdict, score, 'Internal sources' if not findings else 'All sources', detail, findings)
