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


class DomainRule(models.Model):
    class Action(models.TextChoices):
        BLOCK = 'block', 'Block'
        ALLOW = 'allow', 'Allow'

    domain = models.CharField(max_length=253, unique=True)
    action = models.CharField(max_length=5, choices=Action.choices)
    include_subdomains = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f'{self.action} {self.domain}'


class Event(models.Model):
    class Kind(models.TextChoices):
        DOMAIN_CHECK = 'domain_check', 'Domain check'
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
    domain = models.CharField(max_length=253, blank=True)
    verdict = models.CharField(max_length=20, choices=Verdict.choices, blank=True)
    source = models.CharField(max_length=50, blank=True)
    detail = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    imported = models.BooleanField(default=False)
    created_at = models.DateTimeField(db_index=True)

    class Meta:
        ordering = ['-created_at', '-id']
