from datetime import timedelta

from django import forms
from django.contrib.auth.forms import AuthenticationForm, BaseUserCreationForm
from django.utils import timezone

from .models import Event, User

WINDOW = timedelta(minutes=15)
MAX_PER_ACCOUNT = 5
MAX_PER_ADDRESS = 30


class LoginForm(AuthenticationForm):
    """Stop password guessing, counting recent failures from the same address."""

    def clean(self):
        ip = self.request.META.get('REMOTE_ADDR') or None
        username = self.cleaned_data.get('username') or ''
        recent = Event.objects.filter(
            kind=Event.Kind.LOGIN_FAILED, ip_address=ip, created_at__gte=timezone.now() - WINDOW)
        if (recent.filter(username__iexact=username).count() >= MAX_PER_ACCOUNT
                or recent.count() >= MAX_PER_ADDRESS):
            raise forms.ValidationError('Too many failed logins. Try again in 15 minutes.')
        return super().clean()


class CheckForm(forms.Form):
    domain = forms.CharField(
        max_length=2000, label='Domain or web address',
        widget=forms.TextInput(attrs={'placeholder': 'example.com', 'autofocus': True}))


DETAILS = ['first_name', 'last_name', 'email', 'phone', 'address', 'department', 'salary', 'job_description']
STAFF_LABELS = {'is_staff': 'Administrator'}
STAFF_HELP = {'is_staff': 'Can manage employees and see failed logins.'}


class EmployeeCreateForm(BaseUserCreationForm):
    class Meta:
        model = User
        fields = ['username', *DETAILS, 'is_staff']
        labels = STAFF_LABELS
        help_texts = STAFF_HELP

    def clean_username(self):
        username = self.cleaned_data['username']
        if User.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError('This username is already taken.')
        return username

    def save(self, commit=True):
        self.instance.must_change_password = True
        return super().save(commit)


class EmployeeEditForm(forms.ModelForm):
    class Meta:
        model = User
        fields = [*DETAILS, 'is_staff', 'is_active']
        labels = {**STAFF_LABELS, 'is_active': 'Can log in'}
        help_texts = {**STAFF_HELP, 'is_active': ''}
