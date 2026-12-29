from datetime import datetime, time, timedelta
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import SetPasswordForm
from django.contrib.auth.views import PasswordChangeView
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import exports, sources
from .alerts import notify, notify_admins
from .checker import check as check_indicator
from .checker import find_reports
from .forms import (
    CheckForm, CommentForm, EmployeeCreateForm, EmployeeEditForm, LogFilterForm, ReportForm, ReviewForm, RuleForm,
)
from .indicators import strip_www
from .models import Event, IndicatorType, Report, Rule, User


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
def check(request):
    form = CheckForm(request.POST or None)
    context = {'form': form}
    if request.method == 'POST' and form.is_valid():
        kind, value = form.cleaned_data['indicator']
        result = check_indicator(value)
        Event.objects.create(
            kind=Event.Kind.CHECK, user=request.user, username=request.user.username,
            indicator_type=result.kind, indicator=result.value, verdict=result.verdict, score=result.score,
            source=result.source, detail=result.detail[:255],
            ip_address=request.META.get('REMOTE_ADDR') or None, created_at=timezone.now())
        if result.verdict == Event.Verdict.MALICIOUS:
            notify_admins(f'{request.user.username} checked something malicious: {result.value}',
                          reverse('log') + '?verdict=malicious', exclude=request.user)
        context |= {'result': result, 'reports': find_reports(kind, value)}
        if kind != IndicatorType.HASH and result.verdict == Event.Verdict.SAFE:
            host = f'[{value}]' if ':' in value else value
            context['link'] = value if kind == IndicatorType.URL else f'https://{host}'
    return render(request, 'threats/check.html', context)


def page_of(request, items):
    page = Paginator(items, 25).get_page(request.GET.get('page'))
    query = request.GET.copy()
    query.pop('page', None)
    page.query = query.urlencode()
    return page


def filtered_events(request):
    form = LogFilterForm(request.GET)
    events = Event.objects.filter(kind=Event.Kind.CHECK)
    if form.is_valid():
        data = form.cleaned_data
        if data['q']:
            events = events.filter(Q(indicator__icontains=data['q']) | Q(username__icontains=data['q']))
        if data['verdict']:
            events = events.filter(verdict=data['verdict'])
        if data['kind']:
            events = events.filter(indicator_type=data['kind'])
        # Compared as times, because MySQL date lookups need extra time zone tables.
        if data['start']:
            events = events.filter(created_at__gte=timezone.make_aware(datetime.combine(data['start'], time())))
        if data['end']:
            events = events.filter(
                created_at__lt=timezone.make_aware(datetime.combine(data['end'], time())) + timedelta(days=1))
    return form, events


@login_required
def shared_log(request):
    form, events = filtered_events(request)
    return render(request, 'threats/log.html', {'form': form, 'page': page_of(request, events)})


@admin_required
def log_export(request):
    form, events = filtered_events(request)
    if not form.is_valid():
        messages.error(request, 'The filters are not valid, so nothing was exported.')
        return redirect('log')
    return exports.log_csv(events)


@admin_required
def failed_logins(request):
    events = Event.objects.filter(kind=Event.Kind.LOGIN_FAILED)
    return render(request, 'threats/failed_logins.html', {'page': page_of(request, events)})


@admin_required
def dashboard(request):
    checks = Event.objects.filter(kind=Event.Kind.CHECK)
    counts = dict(checks.order_by().values_list('verdict').annotate(Count('id')))
    return render(request, 'threats/dashboard.html', {
        'verdicts': [(value, label, counts.get(value, 0)) for value, label in Event.Verdict.choices],
        'total': sum(counts.values()),
        'failed': Event.objects.filter(kind=Event.Kind.LOGIN_FAILED).count(),
        'employees': User.objects.filter(is_active=True).count(),
        'pending': Report.objects.filter(status=Report.Status.PENDING).count(),
        'sources': sources.configured(),
        'threats': checks.filter(verdict=Event.Verdict.MALICIOUS)[:10],
    })


@admin_required
def employees(request):
    return render(request, 'threats/employees.html', {'page': page_of(request, User.objects.order_by('username'))})


@admin_required
def employee_add(request):
    form = EmployeeCreateForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        user = form.save()
        messages.success(request, f'{user.username} was added. They will choose a new password at first login.')
        return redirect('employees')
    return render(request, 'threats/form.html', {'form': form, 'title': 'Add employee', 'button': 'Add employee'})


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
    return render(request, 'threats/form.html', {
        'form': form, 'title': f'Edit {user.username}', 'button': 'Save changes', 'employee': user})


@admin_required
def employee_password(request, pk):
    user = get_object_or_404(User, pk=pk)
    if user == request.user:
        return redirect('password_change')
    form = SetPasswordForm(user, request.POST or None)
    if request.method == 'POST' and form.is_valid():
        user.must_change_password = True
        form.save()
        messages.success(request, f'{user.username} has a temporary password and will choose a new one at next login.')
        return redirect('employees')
    return render(request, 'threats/form.html', {
        'form': form, 'title': f'Reset password for {user.username}', 'button': 'Reset password'})


class ChangePassword(PasswordChangeView):
    template_name = 'threats/form.html'
    success_url = reverse_lazy('home')
    extra_context = {'title': 'Choose a new password', 'button': 'Change password'}

    def form_valid(self, form):
        if form.cleaned_data['old_password'] == form.cleaned_data['new_password1']:
            form.add_error('new_password1', 'Choose a password different from the current one.')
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
        messages.success(request, f'{value} was added to the {"blocklist" if rule.action == "block" else "safelist"}.')
        return redirect('rules')
    items = Rule.objects.select_related('created_by').order_by('action', 'value')
    query = request.GET.get('q', '').strip()
    if query:
        items = items.filter(value__icontains=query)
    return render(request, 'threats/rules.html', {'form': form, 'page': page_of(request, items), 'q': query})


@admin_required
@require_POST
def rule_delete(request, pk):
    rule = get_object_or_404(Rule, pk=pk)
    rule.delete()
    messages.success(request, f'{rule.value} was removed.')
    return redirect('rules')


def visible_reports(user):
    """Employees see approved reports and their own. Administrators see everything."""
    reports = Report.objects.select_related('reported_by', 'reviewed_by')
    return reports if user.is_staff else reports.filter(Q(status=Report.Status.APPROVED) | Q(reported_by=user))


@login_required
def reports(request):
    items = visible_reports(request.user)
    query, status = request.GET.get('q', '').strip(), request.GET.get('status', '')
    if query:
        items = items.filter(Q(title__icontains=query) | Q(indicator__icontains=query) | Q(tags__icontains=query))
    if status in Report.Status.values:
        items = items.filter(status=status)
    return render(request, 'threats/reports.html', {
        'page': page_of(request, items), 'q': query, 'status': status, 'statuses': Report.Status.choices})


@login_required
def report_add(request):
    form = ReportForm(request.POST or None, initial={'indicator': request.GET.get('indicator', '')})
    if request.method == 'POST' and form.is_valid():
        form.instance.reported_by = request.user
        report = form.save()
        notify_admins(f'{request.user.username} reported a threat: {report.title}',
                      reverse('report', args=[report.pk]), exclude=request.user)
        messages.success(request, 'Your report was sent. An administrator will review it.')
        return redirect('report', report.pk)
    return render(request, 'threats/form.html', {'form': form, 'title': 'Report a threat', 'button': 'Send report'})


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
    return render(request, 'threats/report.html', {
        'report': item, 'form': form, 'comments': item.comments.select_related('author'),
        'review': ReviewForm(report=item) if request.user.is_staff else None,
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
        notify(others, f'New {item.severity} threat: {item.title}', link)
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
        messages.error(request, 'MISP is not set up yet.')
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
