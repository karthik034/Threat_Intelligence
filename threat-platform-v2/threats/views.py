from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import SetPasswordForm
from django.contrib.auth.views import PasswordChangeView
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.utils import timezone

from .checker import check_domain
from .forms import CheckForm, EmployeeCreateForm, EmployeeEditForm
from .models import Event, User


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
    result = None
    if request.method == 'POST' and form.is_valid():
        try:
            result = check_domain(form.cleaned_data['domain'])
        except ValueError as error:
            form.add_error('domain', str(error))
        else:
            Event.objects.create(
                kind=Event.Kind.DOMAIN_CHECK, user=request.user, username=request.user.username,
                domain=result.domain, verdict=result.verdict, source=result.source, detail=result.detail,
                ip_address=request.META.get('REMOTE_ADDR') or None, created_at=timezone.now())
    return render(request, 'threats/check.html', {'form': form, 'result': result})


def page_of(request, items):
    return Paginator(items, 25).get_page(request.GET.get('page'))


@login_required
def shared_log(request):
    events = Event.objects.filter(kind=Event.Kind.DOMAIN_CHECK)
    return render(request, 'threats/log.html', {'page': page_of(request, events)})


@admin_required
def failed_logins(request):
    events = Event.objects.filter(kind=Event.Kind.LOGIN_FAILED)
    return render(request, 'threats/failed_logins.html', {'page': page_of(request, events)})


@admin_required
def dashboard(request):
    checks = Event.objects.filter(kind=Event.Kind.DOMAIN_CHECK)
    counts = dict(checks.order_by().values_list('verdict').annotate(Count('id')))
    return render(request, 'threats/dashboard.html', {
        'verdicts': [(value, label, counts.get(value, 0)) for value, label in Event.Verdict.choices],
        'total': sum(counts.values()),
        'failed': Event.objects.filter(kind=Event.Kind.LOGIN_FAILED).count(),
        'employees': User.objects.filter(is_active=True).count(),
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
