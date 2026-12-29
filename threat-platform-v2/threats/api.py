"""A small JSON API. Every request needs a key: Authorization: Bearer <key>."""
import hashlib
import json
import secrets
from functools import wraps

from django.core.cache import cache
from django.core.paginator import Paginator
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from . import assess, details, stats
from .activity import record_check, submit_report
from .forms import CheckForm, LogFilterForm, ReportForm
from .models import ApiKey, Event, Report, Rule
from .network import client_ip
from .queries import filter_events, visible_reports

REQUESTS_PER_MINUTE = 60
DETAILS_SECONDS = 12


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(user, name):
    """Return the new key. This is the only time it can be read."""
    key = 'tip_' + secrets.token_urlsafe(32)
    ApiKey.objects.create(user=user, name=name, digest=digest(key), hint=key[:8] + '...')
    return key


def error(message, status, **extra):
    return JsonResponse({'error': message, **extra}, status=status)


def endpoint(*methods, admin=False):
    def decorate(view):
        @csrf_exempt  # Safe, because the browser session is never used here.
        @wraps(view)
        def wrapper(request):
            scheme, _, key = request.headers.get('Authorization', '').partition(' ')
            record = None
            if scheme.lower() == 'bearer' and key:
                record = ApiKey.objects.select_related('user').filter(digest=digest(key.strip())).first()
            if record is None or not record.user.is_active or record.user.must_change_password:
                response = error('A valid API key is needed.', 401)
                response['WWW-Authenticate'] = 'Bearer'
                return response
            if request.method not in methods:
                response = error('This method is not allowed.', 405)
                response['Allow'] = ', '.join(methods)
                return response
            now = timezone.now()
            counter = f'api:{record.pk}:{now:%Y%m%d%H%M}'
            cache.add(counter, 0, 120)
            if cache.incr(counter) > REQUESTS_PER_MINUTE:
                return error(f'Too many requests. The limit is {REQUESTS_PER_MINUTE} a minute.', 429)
            if admin and not record.user.is_staff:
                return error('Only administrators can use this.', 403)
            ApiKey.objects.filter(pk=record.pk).update(last_used_at=now)
            request.user = record.user
            data = None
            if request.method == 'POST':
                try:
                    data = json.loads(request.body)
                except ValueError:
                    data = None
                if not isinstance(data, dict):
                    return error('Send a JSON object.', 400)
            return view(request, data)
        return wrapper
    return decorate


def paged(request, items, show):
    page = Paginator(items, 50).get_page(request.GET.get('page'))
    return JsonResponse({'count': page.paginator.count, 'page': page.number, 'pages': page.paginator.num_pages,
                         'results': [show(item) for item in page]})


def show_report(report):
    return {
        'id': report.pk, 'indicator': report.indicator, 'type': report.indicator_type, 'title': report.title,
        'description': report.description, 'severity': report.severity, 'tags': report.tag_list,
        'status': report.status, 'reported_by': report.reported_by.username if report.reported_by else None,
        'created_at': report.created_at,
    }


@endpoint('POST')
def check(request, data):
    form = CheckForm({'indicator': data.get('indicator')})
    if not form.is_valid():
        return error('The indicator is not valid.', 400, fields=form.errors)
    result = record_check(request.user, form.cleaned_data['indicator'][1], client_ip(request))
    event = result.event
    # Wait a little for the live details. Whatever is still missing then has the status "pending".
    sections = details.wait(event.indicator_type, event.indicator, DETAILS_SECONDS)
    complete = not details.is_pending(sections)
    assessment = assess.finish(event, sections) if sections and not details.is_undecided(sections) else None
    return JsonResponse({
        'indicator': result.value, 'type': result.kind, 'verdict': event.verdict, 'score': event.score,
        'source': event.source, 'detail': event.detail,
        'findings': [{'source': f.source, 'score': f.score, 'detail': f.detail} for f in result.findings],
        'complete': complete,
        'assessment': assessment and {
            'warnings': assessment.warnings, 'in_favour': assessment.good, 'not_checked': assessment.unknown,
            'advice': assessment.advice},
        'details': {s.key: {'title': s.title, 'source': s.source, 'status': s.status, 'message': s.message,
                            'fetched_at': s.fetched_at, 'values': dict(s.rows)} for s in sections}})


@endpoint('GET', 'POST')
def reports(request, data):
    if request.method == 'GET':
        return paged(request, visible_reports(request.user), show_report)
    if isinstance(data.get('tags'), list):
        data['tags'] = ','.join(map(str, data['tags']))
    form = ReportForm({'severity': 'medium', **data})
    if not form.is_valid():
        return error('The report is not valid.', 400, fields=form.errors)
    return JsonResponse(show_report(submit_report(form, request.user)), status=201)


@endpoint('GET')
def log(request, data):
    form = LogFilterForm(request.GET)
    if not form.is_valid():
        return error('The filters are not valid.', 400, fields=form.errors)
    return paged(request, filter_events(form.cleaned_data), lambda e: {
        'date': e.created_at, 'employee': e.username, 'indicator': e.indicator, 'type': e.indicator_type,
        'verdict': e.verdict, 'score': e.score, 'source': e.source, 'detail': e.detail})


@endpoint('GET')
def indicators(request, data):
    """Everything this organisation treats as bad, for use in a firewall or another tool."""
    found = {rule.value: {'indicator': rule.value, 'type': rule.indicator_type, 'origin': 'blocklist',
                          'include_subdomains': rule.include_subdomains}
             for rule in Rule.objects.filter(action=Rule.Action.BLOCK)}
    for report in Report.objects.filter(status=Report.Status.APPROVED):
        found.setdefault(report.indicator, {
            'indicator': report.indicator, 'type': report.indicator_type, 'origin': 'report',
            'include_subdomains': False})
    return JsonResponse({'count': len(found), 'results': sorted(found.values(), key=lambda i: i['indicator'])})


@endpoint('GET', admin=True)
def statistics(request, data):
    return JsonResponse(stats.summary(request.GET.get('days')))
