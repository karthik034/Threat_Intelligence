from datetime import timedelta

from django import forms
from django.contrib.auth.forms import AuthenticationForm, BaseUserCreationForm
from django.utils import timezone

from .indicators import parse, strip_www
from .models import Comment, Event, Feed, IndicatorType, Report, Rule, User
from .network import client_ip

WINDOW = timedelta(minutes=15)
MAX_PER_ACCOUNT = 5
MAX_PER_ADDRESS = 30


class LoginForm(AuthenticationForm):
    """Stop password guessing, counting recent failures from the same address."""

    def clean(self):
        ip = client_ip(self.request)
        username = self.cleaned_data.get('username') or ''
        recent = Event.objects.filter(
            kind=Event.Kind.LOGIN_FAILED, ip_address=ip, created_at__gte=timezone.now() - WINDOW)
        if (recent.filter(username__iexact=username).count() >= MAX_PER_ACCOUNT
                or recent.count() >= MAX_PER_ADDRESS):
            raise forms.ValidationError('Too many failed sign-in attempts. Try again in 15 minutes.')
        return super().clean()


class IndicatorField(forms.CharField):
    """Accepts a domain, IP address, web address or file hash. Cleans to (type, value)."""

    def __init__(self, **kwargs):
        kwargs.setdefault('max_length', 3000)
        kwargs.setdefault('label', 'Domain, IP address, URL or file hash')
        super().__init__(**kwargs)

    def clean(self, value):
        try:
            return parse(super().clean(value))
        except ValueError as error:
            raise forms.ValidationError(str(error)) from None


class CheckForm(forms.Form):
    indicator = IndicatorField(widget=forms.TextInput(attrs={'placeholder': 'example.com', 'autofocus': True}))


class LogFilterForm(forms.Form):
    q = forms.CharField(required=False, max_length=200, label='Search')
    verdict = forms.ChoiceField(required=False, label='Verdict', choices=[('', 'All'), *Event.Verdict.choices])
    kind = forms.ChoiceField(required=False, label='Type', choices=[('', 'All'), *IndicatorType.choices])
    source = forms.CharField(required=False, max_length=50, widget=forms.HiddenInput)
    start = forms.DateField(required=False, label='From', widget=forms.DateInput(attrs={'type': 'date'}))
    end = forms.DateField(required=False, label='To', widget=forms.DateInput(attrs={'type': 'date'}))


class RuleForm(forms.Form):
    indicator = IndicatorField(label='Domain, IP address or file hash')
    action = forms.ChoiceField(label='List', choices=[('block', 'Blocklist'), ('allow', 'Allowlist')])
    include_subdomains = forms.BooleanField(
        required=False, label='Include subdomains', help_text='Applies to domains only.')
    note = forms.CharField(required=False, max_length=200)

    def clean_indicator(self):
        kind, value = self.cleaned_data['indicator']
        if kind == IndicatorType.URL:
            raise forms.ValidationError('Lists apply to whole domains, not single pages. Enter the domain only.')
        if kind == IndicatorType.DOMAIN:
            value = strip_www(value)
        if Rule.objects.filter(value=value).exists():
            raise forms.ValidationError(f'{value} is already on a list. Remove that entry first.')
        return kind, value


class ReportForm(forms.ModelForm):
    indicator = IndicatorField()

    class Meta:
        model = Report
        fields = ['title', 'indicator', 'severity', 'description', 'tags']
        labels = {'description': 'Description'}
        widgets = {'description': forms.Textarea(attrs={'rows': 6})}
        help_texts = {'tags': 'Separate tags with commas, for example phishing, email.',
            'description': 'How it was found, who was affected and any action taken.'}

    field_order = ['indicator', 'title', 'severity', 'description', 'tags']

    def clean_indicator(self):
        self.instance.indicator_type, value = self.cleaned_data['indicator']
        same = Report.objects.filter(indicator_type=self.instance.indicator_type, indicator=value).exclude(
            status=Report.Status.REJECTED)
        if any(report.indicator == value for report in same):
            raise forms.ValidationError('This has already been reported.')
        return value

    def clean_tags(self):
        tags = [' '.join(tag.split()).lower() for tag in self.cleaned_data['tags'].split(',')]
        return ','.join(dict.fromkeys(tag for tag in tags if tag))


class FeedForm(forms.ModelForm):
    class Meta:
        model = Feed
        fields = ['name', 'url', 'format', 'terms']
        help_texts = {'url': 'For a MISP feed, the folder that holds manifest.json.'}

    def clean_url(self):
        url = self.cleaned_data['url'].rstrip('/')
        if not url.startswith('https://'):
            raise forms.ValidationError('The address must start with https://.')
        return url


class ApiKeyForm(forms.Form):
    name = forms.CharField(max_length=100, label='Key name')


class CommentForm(forms.ModelForm):
    class Meta:
        model = Comment
        fields = ['text']
        labels = {'text': 'Add a comment'}
        widgets = {'text': forms.Textarea(attrs={'rows': 3})}


class ReviewForm(forms.Form):
    decision = forms.ChoiceField(choices=[('approved', 'Approve'), ('rejected', 'Reject')])
    note = forms.CharField(required=False, max_length=500, label='Note to the reporter')
    add_to_blocklist = forms.BooleanField(required=False, label='Add to the blocklist')

    def __init__(self, *args, report, **kwargs):
        super().__init__(*args, **kwargs)
        if report.indicator_type == IndicatorType.URL:
            # The lists hold whole domains, and one bad page doesn't make its whole site bad.
            del self.fields['add_to_blocklist']


# The original app also stored home addresses and salaries. They stay in the database but aren't shown here.
DETAILS = ['first_name', 'last_name', 'email', 'phone', 'department', 'job_description']
STAFF_LABELS = {'is_staff': 'Administrator'}
STAFF_HELP = {'is_staff': 'Can review reports and manage feeds, lists and users.'}


def short_password_help(form):
    """Replace Django's long list of rules. The rules themselves still apply."""
    for name, text in (('password1', PASSWORD_HELP), ('new_password1', PASSWORD_HELP),
                       ('password2', ''), ('new_password2', '')):
        if name in form.fields:
            form.fields[name].help_text = text
    return form


PASSWORD_HELP = 'At least 8 characters. Common passwords are refused.'


class EmployeeCreateForm(BaseUserCreationForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].help_text = 'Letters, numbers and @ . + - _ only.'
        short_password_help(self)

    class Meta:
        model = User
        fields = ['username', *DETAILS, 'is_staff']
        labels = {**STAFF_LABELS, 'job_description': 'Job title'}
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
        labels = {**STAFF_LABELS, 'job_description': 'Job title', 'is_active': 'Active'}
        help_texts = {**STAFF_HELP, 'is_active': 'Inactive users cannot sign in.'}
