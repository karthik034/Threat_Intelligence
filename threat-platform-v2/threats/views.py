from functools import wraps
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import SetPasswordForm
from django.contrib.auth.views import PasswordChangeView
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Case, Count, F, Q, Sum, When
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.templatetags.static import static
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from . import assess, details, exports, feeds, sources, stats
from .activity import record_check, submit_report
from .alerts import notify
from .api import create_key
from .checker import find_reports
from .forms import (
    ApiKeyForm, CheckForm, CommentForm, EmployeeCreateForm, EmployeeEditForm, FeedForm, LogFilterForm, ReportForm,
    ReviewForm, RuleForm, short_password_help,
)
from .indicators import strip_www
from .models import Event, Feed, IndicatorType, Report, Rule, User
from .network import client_ip
from .queries import filter_events, visible_reports
from .related import graph, related


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(request, *args, **kwargs):
        if not request.user.is_staff:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapper


@login_required
def home(request):
    return redirect('dashboard' if request.user.is_staff else 'check')


@login_required
def guide(request):
    return render(request, 'threats/guide.html', {'find': request.build_absolute_uri(reverse('find')) + '?q=%s'})


def live_details(event):
    """What to show below a verdict. The first answer may still have sections that are being fetched."""
    sections = details.collect(event.indicator_type, event.indicator)
    pending = details.is_pending(sections)
    undecided = details.is_undecided(sections)
    context = {'event': event, 'sections': sections, 'pending': pending, 'undecided': undecided}
    if not undecided:
        if sections:
            context['assessment'] = assess.finish(event, sections)
        addresses = list(dict.fromkeys(a for section in sections for a in section.addresses))
        context['related'] = related(event.indicator_type, event.indicator, addresses)
        context['graph'] = graph(event.indicator_type, event.indicator, context['related'], addresses)
    return context


@login_required
def check_details(request, pk):
    """The details below a verdict. The page asks again until nothing is pending."""
    event = get_object_or_404(Event, pk=pk, kind=Event.Kind.CHECK, imported=False)
    return render(request, 'threats/_details.html', {**live_details(event), 'fresh': True})


@login_required
def check(request):
    feeds.update_if_due()
    # An address with ?indicator= only fills in the field. Nothing is looked up until the form is sent.
    form = CheckForm(request.POST or None, initial={'indicator': request.GET.get('indicator', '')})
    return lookup_page(request, form)


@login_required
@require_safe
def find(request):
    """What browsers open when someone types the shortcut and an indicator in the address bar."""
    if 'prefetch' in request.headers.get('Sec-Purpose', ''):
        # The browser is guessing while the user still types. A lookup is recorded, so wait for Enter.
        return HttpResponse(status=503)
    text = {'indicator': request.GET.get('q', '').strip()}
    if not text['indicator']:
        return redirect('check')
    # Browsers say where a request comes from. Other sites can link here, but not start lookups in someone's name.
    typed = request.headers.get('Sec-Fetch-Site') in ('none', 'same-origin')
    return lookup_page(request, CheckForm(text) if typed else CheckForm(initial=text))


def opensearch(request):
    """Describes the search address, so browsers can offer to add it."""
    return render(request, 'threats/opensearch.xml', {
        'find': request.build_absolute_uri(reverse('find')), 'icon': request.build_absolute_uri(static('threats/icon.svg')),
    }, content_type='application/opensearchdescription+xml')


def lookup_page(request, form):
    """The lookup form. When the form was filled in and sent, the result is below it."""
    context = {'form': form, 'now': timezone.now(), 'live': settings.LIVE_DETAILS, 'outside': sources.configured()}
    if form.is_valid():
        kind, value = form.cleaned_data['indicator']
        result = record_check(request.user, value, client_ip(request))
        context |= {'result': result, 'reports': find_reports(kind, value), **live_details(result.event)}
        if kind != IndicatorType.HASH and result.verdict == Event.Verdict.SAFE:
            host = f'[{value}]' if ':' in value else value
            context['link'] = value if kind == IndicatorType.URL else f'https://{host}'
    recent = request.user.event_set.filter(kind=Event.Kind.CHECK)
    if 'event' in context:  # Already shown above.
        recent = recent.exclude(pk=context['event'].pk)
    context['recent'] = recent[:8]
    return render(request, 'threats/check.html', context)


def in_order(request, items, columns, default):
    """Sort by the column named in the address, if the page allows it. A minus sign reverses the order."""
    asked = request.GET.get('sort', '')
    name = asked.lstrip('-')
    if name not in columns:
        asked, name = default, default.lstrip('-')
    fields = [columns[name]] if isinstance(columns[name], str) else columns[name]
    request.sorted_by = asked
    # Empty cells go last either way, whatever the database does by itself.
    order = [F(field).desc(nulls_last=True) if asked.startswith('-') else F(field).asc(nulls_last=True) for field in fields]
    return items.order_by(*order, '-pk')


def page_of(request, items):
    page = Paginator(items, 25).get_page(request.GET.get('page'))
    query = request.GET.copy()
    query.pop('page', None)
    page.query = query.urlencode()
    return page


def filtered_events(request):
    form = LogFilterForm(request.GET)
    return form, filter_events(form.cleaned_data if form.is_valid() else {})


@login_required
def shared_log(request):
    form, events = filtered_events(request)
    events = in_order(request, events, {
        'indicator': 'indicator', 'type': 'indicator_type', 'score': 'score', 'source': 'source',
        'user': 'username', 'time': 'created_at'}, '-time')
    names = ('q', 'verdict', 'kind', 'source', 'start', 'end')
    return render(request, 'threats/log.html', {
        'form': form, 'page': page_of(request, events), 'filtered': any(request.GET.get(name) for name in names)})


@login_required
def event(request, pk):
    """One lookup, with everything the platform knows around it. Opens as a page or in the side panel."""
    item = get_object_or_404(Event, pk=pk, kind=Event.Kind.CHECK)
    same = Event.objects.filter(
        kind=Event.Kind.CHECK, indicator_type=item.indicator_type, indicator=item.indicator)
    found = related(item.indicator_type, item.indicator)
    return render(request, 'threats/event.html', {
        'event': item, 'related': found, 'graph': graph(item.indicator_type, item.indicator, found),
        'reports': find_reports(item.indicator_type, item.indicator),
        'timeline': same[:8], 'times': same.count()})


@login_required
def search(request):
    """Results for the command palette. Everyone finds only what their own pages already show them."""
    query = request.GET.get('q', '').strip()[:200]
    if len(query) < 2:
        return JsonResponse({'results': []})
    results = [{'group': 'Threat reports', 'icon': 'flag', 'label': r.title,
                'detail': f'{r.reference}, {r.get_status_display().lower()}', 'url': reverse('report', args=[r.pk])}
               for r in visible_reports(request.user).filter(Q(title__icontains=query) | Q(indicator__icontains=query))[:4]]
    seen = {}
    for e in Event.objects.filter(kind=Event.Kind.CHECK, indicator__icontains=query)[:40]:
        seen.setdefault((e.indicator_type, e.indicator), e)
    results += [{'group': 'Earlier lookups', 'icon': 'log', 'label': e.indicator,
                 'detail': f'{e.get_verdict_display()}, {e.score}', 'url': reverse('event', args=[e.pk])}
                for e in list(seen.values())[:4]]
    if request.user.is_staff:
        results += [{'group': 'Lists', 'icon': 'shield', 'label': r.value,
                     'detail': 'Blocked' if r.action == Rule.Action.BLOCK else 'Allowed',
                     'url': f'{reverse("rules")}?{urlencode({"q": r.value})}'}
                    for r in Rule.objects.filter(value__icontains=query).order_by('value')[:3]]
        results += [{'group': 'Threat feeds', 'icon': 'feed', 'label': f.name, 'detail': f'{f.entry_count:,} indicators',
                     'url': reverse('feed', args=[f.pk])} for f in Feed.objects.filter(name__icontains=query)[:3]]
        results += [{'group': 'Users', 'icon': 'users', 'label': u.get_full_name() or u.username, 'detail': u.username,
                     'url': reverse('employee_edit', args=[u.pk])}
                    for u in find_people(query).order_by('username')[:3]]
    return JsonResponse({'results': results})


@admin_required
def log_export(request):
    form, events = filtered_events(request)
    if not form.is_valid():
        messages.error(request, 'The filters are not valid. Nothing was exported.')
        return redirect('log')
    return exports.log_csv(events)


@admin_required
def failed_logins(request):
    events = in_order(request, Event.objects.filter(kind=Event.Kind.LOGIN_FAILED),
                      {'user': 'username', 'address': 'ip_address', 'time': 'created_at'}, '-time')
    return render(request, 'threats/failed_logins.html', {'page': page_of(request, events)})


@admin_required
def dashboard(request):
    feeds.update_if_due()
    return render(request, 'threats/dashboard.html', {
        'data': stats.summary(request.GET.get('days')), 'sources': sources.configured(),
        'feeds': Feed.objects.filter(enabled=True),
        'entries': Feed.objects.filter(enabled=True).aggregate(total=Sum('entry_count'))['total'] or 0})


@admin_required
def dashboard_data(request):
    return JsonResponse(stats.summary(request.GET.get('days')))


def find_people(query):
    return User.objects.filter(Q(username__icontains=query) | Q(first_name__icontains=query)
                               | Q(last_name__icontains=query) | Q(department__icontains=query))


@admin_required
def employees(request):
    query = request.GET.get('q', '').strip()
    people = in_order(request, find_people(query) if query else User.objects.all(), {
        'user': 'username', 'department': 'department', 'role': 'is_staff', 'signin': 'last_login'}, 'user')
    return render(request, 'threats/employees.html', {'page': page_of(request, people), 'q': query})


EMPLOYEE_SECTIONS = {
    'Account': ['username', 'password1', 'password2'],
    'Profile': ['first_name', 'last_name', 'email', 'phone', 'department', 'job_description'],
    'Access': ['is_staff', 'is_active'],
}


def employee_form(request, form, **context):
    sections = [(name, [form[field] for field in fields if field in form.fields])
                for name, fields in EMPLOYEE_SECTIONS.items()]
    return render(request, 'threats/form.html', {
        'form': form, 'sections': [s for s in sections if s[1]], 'back': 'employees', 'back_label': 'Users',
        **context})


@admin_required
def employee_add(request):
    form = EmployeeCreateForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        user = form.save()
        messages.success(request, f'{user.username} was added and must set a new password at first sign-in.')
        return redirect('employees')
    return employee_form(request, form, title='Add user', button='Add user',
                         intro='The password you set is temporary. The user must change it at first sign-in.')


@admin_required
def employee_edit(request, pk):
    user = get_object_or_404(User, pk=pk)
    form = EmployeeEditForm(request.POST or None, instance=user)
    if user == request.user:
        # Stops an administrator from locking themselves out.
        del form.fields['is_staff'], form.fields['is_active']
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, f'{user.username} was updated.')
        return redirect('employees')
    return employee_form(request, form, title=f'Edit {user.username}', button='Save changes', employee=user)


@admin_required
def employee_password(request, pk):
    user = get_object_or_404(User, pk=pk)
    if user == request.user:
        return redirect('password_change')
    form = short_password_help(SetPasswordForm(user, request.POST or None))
    if request.method == 'POST' and form.is_valid():
        user.must_change_password = True
        form.save()
        messages.success(request, f'The password for {user.username} was reset. They must change it at next sign-in.')
        return redirect('employees')
    return render(request, 'threats/form.html', {
        'form': form, 'title': f'Reset password for {user.username}', 'button': 'Reset password',
        'intro': 'The new password is temporary. The user must change it at next sign-in.',
        'back': 'employees', 'back_label': 'Users'})


class ChangePassword(PasswordChangeView):
    success_url = reverse_lazy('home')
    extra_context = {'title': 'Change password', 'button': 'Change password',
                     'intro': 'Choose a password that you do not use for any other service.'}

    def get_template_names(self):
        # Someone with a temporary password can't open anything else yet, so they get a page without the menu.
        return ['threats/welcome.html' if self.request.user.must_change_password else 'threats/form.html']

    def get_form(self, form_class=None):
        form = short_password_help(super().get_form(form_class))
        form.fields['old_password'].label = 'Current password'
        return form

    def form_valid(self, form):
        if form.cleaned_data['old_password'] == form.cleaned_data['new_password1']:
            form.add_error('new_password1', 'The new password must be different from the current one.')
            return self.form_invalid(form)
        form.user.must_change_password = False
        messages.success(self.request, 'Your password was changed.')
        return super().form_valid(form)


@admin_required
def rules(request):
    form = RuleForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        kind, value = form.cleaned_data['indicator']
        rule = Rule.objects.create(
            value=value, indicator_type=kind, action=form.cleaned_data['action'], note=form.cleaned_data['note'],
            include_subdomains=form.cleaned_data['include_subdomains'] and kind == IndicatorType.DOMAIN,
            created_by=request.user)
        messages.success(request, f'{value} was added to the {"blocklist" if rule.action == "block" else "allowlist"}.')
        return redirect('rules')
    items = in_order(request, Rule.objects.select_related('created_by'), {
        'entry': 'value', 'type': 'indicator_type', 'list': ('action', 'value'), 'added': 'created_at'}, 'list')
    query = request.GET.get('q', '').strip()
    if query:
        items = items.filter(value__icontains=query)
    chosen = request.GET.get('list', '')
    if chosen in Rule.Action.values:
        items = items.filter(action=chosen)
    return render(request, 'threats/rules.html', {
        'form': form, 'page': page_of(request, items), 'q': query, 'list': chosen})


@admin_required
@require_POST
def rule_delete(request, pk):
    rule = get_object_or_404(Rule, pk=pk)
    rule.delete()
    messages.success(request, f'{rule.value} was removed.')
    return redirect('rules')


@login_required
def reports(request):
    items = visible_reports(request.user)
    query, status = request.GET.get('q', '').strip(), request.GET.get('status', '')
    if query:
        items = items.filter(Q(title__icontains=query) | Q(indicator__icontains=query) | Q(tags__icontains=query))
    if status in Report.Status.values:
        items = items.filter(status=status)
    severity = request.GET.get('severity', '')
    if severity in Report.Severity.values:
        items = items.filter(severity=severity)
    rank = Case(*(When(severity=value, then=i) for i, value in enumerate(Report.Severity.values)))
    items = in_order(request, items.annotate(rank=rank), {
        'title': 'title', 'indicator': 'indicator', 'severity': 'rank', 'status': 'status', 'date': 'created_at'}, '-date')
    return render(request, 'threats/reports.html', {
        'page': page_of(request, items), 'q': query, 'status': status, 'statuses': Report.Status.choices,
        'severity': severity, 'severities': list(reversed(Report.Severity.choices))})


@login_required
def report_add(request):
    form = ReportForm(request.POST or None, initial={'indicator': request.GET.get('indicator', '')})
    if request.method == 'POST' and form.is_valid():
        report = submit_report(form, request.user)
        messages.success(request, 'The report was submitted for review.')
        return redirect('report', report.pk)
    return render(request, 'threats/form.html', {
        'form': form, 'title': 'New threat report', 'button': 'Submit report', 'back': 'reports',
        'back_label': 'Threat reports',
        'intro': 'Reports are reviewed by an administrator, then shared with all users.'})


@login_required
def report(request, pk):
    item = get_object_or_404(visible_reports(request.user), pk=pk)
    form = CommentForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        form.instance.report, form.instance.author = item, request.user
        form.save()
        if item.reported_by and item.reported_by.is_active and item.reported_by != request.user:
            notify([item.reported_by], f'{request.user.username} commented on your report: {item.title}',
                   reverse('report', args=[item.pk]))
        return redirect('report', item.pk)
    found = related(item.indicator_type, item.indicator)
    return render(request, 'threats/report.html', {
        'report': item, 'form': form, 'comments': item.comments.select_related('author'),
        'review': ReviewForm(report=item) if request.user.is_staff else None,
        'related': found, 'graph': graph(item.indicator_type, item.indicator, found),
        'misp_ready': 'MISP' in sources.configured()})


@admin_required
@require_POST
def report_review(request, pk):
    item = get_object_or_404(Report, pk=pk)
    form = ReviewForm(request.POST, report=item)
    if not form.is_valid():
        messages.error(request, 'The review was not saved. Choose a decision and keep the note under 500 characters.')
        return redirect('report', pk)
    newly_approved = form.cleaned_data['decision'] == Report.Status.APPROVED != item.status
    item.status, item.review_note = form.cleaned_data['decision'], form.cleaned_data['note']
    item.reviewed_by, item.reviewed_at = request.user, timezone.now()
    item.save(update_fields=['status', 'review_note', 'reviewed_by', 'reviewed_at'])
    link = reverse('report', args=[pk])
    if item.reported_by and item.reported_by.is_active and item.reported_by != request.user:
        notify([item.reported_by], f'Your report was {item.status}: {item.title}', link)
    if newly_approved:
        others = User.objects.filter(is_active=True).exclude(pk__in=[request.user.pk, item.reported_by_id or 0])
        notify(others, f'New {item.severity} severity threat: {item.title}', link)
        if form.cleaned_data.get('add_to_blocklist'):
            value = strip_www(item.indicator) if item.indicator_type == IndicatorType.DOMAIN else item.indicator
            Rule.objects.update_or_create(value=value, defaults={
                'indicator_type': item.indicator_type, 'action': Rule.Action.BLOCK, 'created_by': request.user,
                'include_subdomains': item.indicator_type == IndicatorType.DOMAIN, 'note': f'From report {pk}'})
    messages.success(request, f'The report was {item.status}.')
    return redirect('report', pk)


@admin_required
@require_POST
def report_share(request, pk):
    item = get_object_or_404(Report, pk=pk, status=Report.Status.APPROVED)
    if 'MISP' not in sources.configured():
        messages.error(request, 'MISP is not configured.')
        return redirect('report', pk)
    try:
        sources.share_report(item)
    except sources.Unavailable as error:
        messages.error(request, str(error))
    else:
        item.shared_to_misp_at = timezone.now()
        item.save(update_fields=['shared_to_misp_at'])
        messages.success(request, 'The report was shared to MISP.')
    return redirect('report', pk)


@admin_required
def reports_export(request):
    approved = list(Report.objects.filter(status=Report.Status.APPROVED))
    if not approved:
        messages.error(request, 'There are no approved reports to export yet.')
        return redirect('reports')
    return exports.reports_stix(approved)


@login_required
def alerts(request):
    if request.method == 'POST':
        request.user.alerts.filter(read=False).update(read=True)
        return redirect('alerts')
    return render(request, 'threats/alerts.html', {'page': page_of(request, request.user.alerts.all())})


@admin_required
def feed_list(request):
    form = FeedForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        feed = form.save()
        feeds.update_in_background([feed])
        messages.success(request, f'{feed.name} was added and is being downloaded.')
        return redirect('feeds')
    return render(request, 'threats/feeds.html', {'form': form, 'feeds': Feed.objects.all()})


@login_required
def feed_events(request, pk):
    feed = get_object_or_404(Feed, pk=pk)
    events = feed.events.annotate(size=Count('entries')).order_by('-date', '-id')
    return render(request, 'threats/feed.html', {'feed': feed, 'page': page_of(request, events)})


@admin_required
@require_POST
def feed_action(request, pk):
    feed = get_object_or_404(Feed, pk=pk)
    action = request.POST.get('action')
    if action == 'update' and feed.enabled:
        feeds.update_in_background([feed])
        messages.success(request, f'{feed.name} is being updated. This can take a minute.')
    elif action in ('enable', 'disable'):
        feed.enabled = action == 'enable'
        feed.save(update_fields=['enabled'])
        if feed.enabled:
            feeds.update_in_background([feed])
        messages.success(request, f'{feed.name} was {"enabled" if feed.enabled else "disabled"}.')
    return redirect('feeds')


@login_required
def api_keys(request):
    form, new_key = ApiKeyForm(request.POST or None), None
    if request.method == 'POST' and form.is_valid():
        new_key, form = create_key(request.user, form.cleaned_data['name']), ApiKeyForm()
    return render(request, 'threats/api.html', {
        'form': form, 'new_key': new_key, 'keys': request.user.api_keys.all(),
        'base': request.build_absolute_uri('/api/v1/')})


@login_required
@require_POST
def api_key_delete(request, pk):
    key = get_object_or_404(request.user.api_keys, pk=pk)
    key.delete()
    messages.success(request, f'The API key {key.name} was revoked.')
    return redirect('api_keys')
