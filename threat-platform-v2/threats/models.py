import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """Employees and administrators. Administrators have is_staff set."""

    phone = models.CharField(max_length=50, blank=True)
    address = models.CharField(max_length=200, blank=True)
    department = models.CharField(max_length=200, blank=True)
    salary = models.DecimalField(max_digits=12, decimal_places=2, null=True, blank=True)
    job_description = models.CharField(max_length=200, blank=True)
    must_change_password = models.BooleanField(default=False)


class IndicatorType(models.TextChoices):
    DOMAIN = 'domain', 'Domain'
    IP = 'ip', 'IP address'
    URL = 'url', 'Web address'
    HASH = 'hash', 'File hash'


class Rule(models.Model):
    class Action(models.TextChoices):
        BLOCK = 'block', 'Block'
        ALLOW = 'allow', 'Allow'

    value = models.CharField(max_length=253, unique=True)
    indicator_type = models.CharField(
        max_length=10, choices=IndicatorType.choices, default=IndicatorType.DOMAIN)
    action = models.CharField(max_length=5, choices=Action.choices)
    include_subdomains = models.BooleanField(default=False)
    note = models.CharField(max_length=200, blank=True)
    created_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f'{self.action} {self.value}'


class Event(models.Model):
    class Kind(models.TextChoices):
        CHECK = 'domain_check', 'Check'
        LOGIN_FAILED = 'login_failed', 'Failed login'

    class Verdict(models.TextChoices):
        MALICIOUS = 'malicious', 'Malicious'
        SUSPICIOUS = 'suspicious', 'Suspicious'
        SAFE = 'safe', 'Safe'
        UNVERIFIED = 'unverified', 'Unverified'

    kind = models.CharField(max_length=20, choices=Kind.choices)
    user = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    # Kept as text too, so the log survives account removal and records unknown usernames.
    username = models.CharField(max_length=150, blank=True)
    indicator_type = models.CharField(max_length=10, choices=IndicatorType.choices, blank=True)
    indicator = models.CharField(max_length=2048, blank=True)
    score = models.PositiveSmallIntegerField(null=True, blank=True)
    verdict = models.CharField(max_length=20, choices=Verdict.choices, blank=True)
    source = models.CharField(max_length=50, blank=True)
    detail = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    imported = models.BooleanField(default=False)
    created_at = models.DateTimeField(db_index=True)

    class Meta:
        ordering = ['-created_at', '-id']


class Report(models.Model):
    class Severity(models.TextChoices):
        LOW = 'low', 'Low'
        MEDIUM = 'medium', 'Medium'
        HIGH = 'high', 'High'
        CRITICAL = 'critical', 'Critical'

    class Status(models.TextChoices):
        PENDING = 'pending', 'Waiting for review'
        APPROVED = 'approved', 'Approved'
        REJECTED = 'rejected', 'Rejected'

    # Also used as the MISP event id, so sharing twice can't create two events.
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    indicator_type = models.CharField(max_length=10, choices=IndicatorType.choices)
    indicator = models.CharField(max_length=2048)
    title = models.CharField(max_length=150)
    description = models.TextField(max_length=5000)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.MEDIUM)
    tags = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING, db_index=True)
    reported_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name='reports')
    created_at = models.DateTimeField(auto_now_add=True)
    reviewed_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name='+')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_note = models.CharField(max_length=500, blank=True)
    shared_to_misp_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at', '-id']

    @property
    def tag_list(self):
        return [tag for tag in self.tags.split(',') if tag]


class Comment(models.Model):
    report = models.ForeignKey(Report, on_delete=models.CASCADE, related_name='comments')
    author = models.ForeignKey(User, null=True, on_delete=models.SET_NULL)
    text = models.TextField(max_length=2000)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at', 'id']


class Alert(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='alerts')
    text = models.CharField(max_length=300)
    link = models.CharField(max_length=200, blank=True)
    read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at', '-id']
        indexes = [models.Index(fields=['user', 'read'])]
