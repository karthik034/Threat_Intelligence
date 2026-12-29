import csv
import uuid

from django.http import HttpResponse
from django.utils import timezone

from .indicators import HASH_NAMES
from .models import IndicatorType


def download(content_type, name):
    response = HttpResponse(content_type=content_type)
    response['Content-Disposition'] = f'attachment; filename="{name}-{timezone.localdate():%Y-%m-%d}"'
    return response


def cell(value):
    """Stop spreadsheet programs from running text as a formula."""
    value = '' if value is None else str(value)
    return "'" + value if value[:1] in ('=', '+', '-', '@', '\t', '\r') else value


def log_csv(events):
    response = download('text/csv; charset=utf-8', 'threat-log')
    response['Content-Disposition'] = response['Content-Disposition'][:-1] + '.csv"'
    response.write('\ufeff')  # Lets Excel recognise UTF-8.
    writer = csv.writer(response)
    writer.writerow(['Date', 'Employee', 'Type', 'Checked', 'Result', 'Risk score', 'Source', 'Detail'])
    for e in events.iterator():
        writer.writerow([timezone.localtime(e.created_at).strftime('%Y-%m-%d %H:%M'), *map(cell, (
            e.username, e.get_indicator_type_display(), e.indicator, e.get_verdict_display(), e.score,
            e.source, e.detail))])
    return response


def pattern(report):
    value = report.indicator.replace('\\', '\\\\').replace("'", "\\'")
    if report.indicator_type == IndicatorType.HASH:
        name = {'md5': 'MD5', 'sha1': "'SHA-1'", 'sha256': "'SHA-256'"}[HASH_NAMES[len(report.indicator)]]
        return f"[file:hashes.{name} = '{value}']"
    kind = {IndicatorType.DOMAIN: 'domain-name', IndicatorType.URL: 'url'}.get(
        report.indicator_type) or ('ipv6-addr' if ':' in value else 'ipv4-addr')
    return f"[{kind}:value = '{value}']"


def reports_stix(reports):
    """Build a STIX 2.1 bundle. Ids stay the same between exports, so other tools can update entries."""
    import stix2
    indicators = [stix2.Indicator(
        id=f'indicator--{r.uuid}', created=r.created_at, modified=max(r.reviewed_at, r.created_at),
        name=r.title, description=r.description, pattern=pattern(r), pattern_type='stix',
        valid_from=r.created_at, indicator_types=['malicious-activity'],
        labels=[*r.tag_list, f'severity:{r.severity}'],
    ) for r in reports]
    bundle = stix2.Bundle(objects=indicators, id=f'bundle--{uuid.uuid4()}')
    response = download('application/stix+json;version=2.1', 'threat-reports')
    response['Content-Disposition'] = response['Content-Disposition'][:-1] + '.json"'
    response.write(bundle.serialize(pretty=True))
    return response
