import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')


def env(name, default=''):
    return os.environ.get(name, '').strip() or default


def env_bool(name, default='False'):
    return env(name, default).lower() in ('1', 'true', 'yes')


SECRET_KEY = os.environ.get('SECRET_KEY', '')
if not SECRET_KEY:
    raise ImproperlyConfigured('SECRET_KEY is missing. Run "python first_run.py" to create .env.')

DEBUG = env_bool('DEBUG')
ALLOWED_HOSTS = [h.strip() for h in os.environ.get('ALLOWED_HOSTS', '127.0.0.1,localhost').split(',') if h.strip()]
if env('RENDER_EXTERNAL_HOSTNAME'):  # Set by Render.
    ALLOWED_HOSTS.append(env('RENDER_EXTERNAL_HOSTNAME'))
ON_RAILWAY = bool(env('RAILWAY_PROJECT_ID'))  # Set by Railway, which always serves the app over HTTPS.
if ON_RAILWAY:
    ALLOWED_HOSTS.append('.up.railway.app')
    if env('RAILWAY_PUBLIC_DOMAIN'):
        ALLOWED_HOSTS.append(env('RAILWAY_PUBLIC_DOMAIN'))

INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'whitenoise.runserver_nostatic',
    'django.contrib.staticfiles',
    'django.contrib.humanize',
    'threats',
    'django.forms',  # After threats, so its form templates are used.
]

MIDDLEWARE = [
    'threats.middleware.HealthMiddleware',
    'django.middleware.gzip.GZipMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'threats.middleware.SecurityHeadersMiddleware',
    'threats.middleware.PasswordChangeMiddleware',
]

ROOT_URLCONF = 'config.urls'
WSGI_APPLICATION = 'config.wsgi.application'

TEMPLATES = [{
    'BACKEND': 'django.template.backends.django.DjangoTemplates',
    'APP_DIRS': True,
    'OPTIONS': {'context_processors': [
        'django.template.context_processors.request',
        'django.contrib.auth.context_processors.auth',
        'django.contrib.messages.context_processors.messages',
        'threats.context_processors.platform',
    ]},
}]

DB_ENGINE = env('DB_ENGINE', 'sqlite').lower()
if ON_RAILWAY and not env('DATABASE_URL'):
    # Without it, the data would be lost at every deployment.
    raise ImproperlyConfigured('DATABASE_URL is missing. Set it to ${{Postgres.DATABASE_URL}} in the service variables.')
if env('DATABASE_URL'):
    import dj_database_url
    DATABASES = {'default': dj_database_url.parse(env('DATABASE_URL'), conn_max_age=60, conn_health_checks=True)}
elif DB_ENGINE == 'mysql':
    import pymysql
    pymysql.install_as_MySQLdb()
    DATABASES = {'default': {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': os.environ.get('DB_NAME', 'threat_v2'),
        'USER': os.environ.get('DB_USER', ''),
        'PASSWORD': os.environ.get('DB_PASSWORD', ''),
        'HOST': os.environ.get('DB_HOST', '127.0.0.1'),
        'PORT': os.environ.get('DB_PORT', '3306'),
        'OPTIONS': {'charset': 'utf8mb4'},
    }}
elif DB_ENGINE == 'sqlite':
    DATABASES = {'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': env('SQLITE_PATH') or BASE_DIR / 'db.sqlite3',
        # Feed updates write in the background, so wait for each other instead of failing.
        'OPTIONS': {'timeout': 20, 'transaction_mode': 'IMMEDIATE'},
    }}
else:
    raise ImproperlyConfigured('DB_ENGINE must be sqlite or mysql.')

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
AUTH_USER_MODEL = 'threats.User'
AUTH_PASSWORD_VALIDATORS = [{'NAME': f'django.contrib.auth.password_validation.{name}'} for name in (
    'UserAttributeSimilarityValidator', 'MinimumLengthValidator',
    'CommonPasswordValidator', 'NumericPasswordValidator',
)]
LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'home'
LOGOUT_REDIRECT_URL = 'login'

SESSION_COOKIE_AGE = 8 * 60 * 60
HTTPS = env_bool('HTTPS', str(ON_RAILWAY))
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = SECURE_SSL_REDIRECT = HTTPS
if env_bool('BEHIND_PROXY', str(ON_RAILWAY)):
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
# Only set this when a proxy always overwrites the header. Otherwise visitors could fake their address.
CLIENT_IP_HEADER = env('CLIENT_IP_HEADER', 'X-Real-IP' if ON_RAILWAY else '')

FORM_RENDERER = 'django.forms.renderers.TemplatesSetting'
LANGUAGE_CODE = 'en-us'
TIME_ZONE = os.environ.get('TIME_ZONE', 'Asia/Kolkata')
USE_TZ = True

STATIC_URL = '/static/'
WHITENOISE_USE_FINDERS = True
if not DEBUG:
    # Style sheets and scripts are requested by an address that changes with their content, so browsers can keep them.
    WHITENOISE_MAX_AGE = 365 * 24 * 60 * 60

# Shown in the menu and on the sign-in page.
ORGANISATION_NAME = env('ORGANISATION_NAME')
# Fetch registration, DNS, certificate and hosting details for each lookup from public sources.
LIVE_DETAILS = env_bool('LIVE_DETAILS', 'True')
# Kept in memory. The default of 300 entries is too few for many users.
CACHES = {'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache', 'OPTIONS': {'MAX_ENTRIES': 20000}}}
AUTO_UPDATE_FEEDS = env_bool('AUTO_UPDATE_FEEDS', 'True')
MALTIVERSE_API_KEY = env('MALTIVERSE_API_KEY')
VIRUSTOTAL_API_KEY = env('VIRUSTOTAL_API_KEY')
URLHAUS_AUTH_KEY = env('URLHAUS_AUTH_KEY')
MISP_URL = env('MISP_URL')
MISP_KEY = env('MISP_KEY')
MISP_VERIFY_SSL = env_bool('MISP_VERIFY_SSL', 'True')
MISP_DISTRIBUTION = env('MISP_DISTRIBUTION', '0')
if MISP_DISTRIBUTION not in ('0', '1', '2', '3'):
    raise ImproperlyConfigured('MISP_DISTRIBUTION must be 0, 1, 2 or 3.')
MISP_PUBLISH = env_bool('MISP_PUBLISH')
