from django.http import HttpResponse
from django.shortcuts import redirect


class HealthMiddleware:
    """Answer hosting health checks before the host name and HTTPS checks."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == '/health/':
            return HttpResponse('ok', content_type='text/plain')
        return self.get_response(request)


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault(
            'Content-Security-Policy',
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
        )
        return response


class PasswordChangeMiddleware:
    """Hold users with a temporary password on the change-password page."""

    allowed = {'password_change', 'logout'}

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        user = request.user
        if (user.is_authenticated and user.must_change_password
                and request.resolver_match.url_name not in self.allowed):
            return redirect('password_change')
        return None
