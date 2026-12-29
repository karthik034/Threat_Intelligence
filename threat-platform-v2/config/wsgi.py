import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
application = get_wsgi_application()

# Start downloading the location files now, so the first lookups can use them.
from django.conf import settings  # noqa: E402

if settings.LIVE_DETAILS:
    from threats import geo  # noqa: E402
    geo.prepare()
