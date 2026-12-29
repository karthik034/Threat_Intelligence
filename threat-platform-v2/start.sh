#!/bin/sh
# Starts the app inside Docker. On Windows, use run.bat instead.
# With arguments, it runs that manage.py command, for example: sh start.sh createsuperuser
set -e
if [ -z "$SECRET_KEY" ]; then
    if [ -n "$RAILWAY_PROJECT_ID" ] && [ -n "$DATABASE_URL" ]; then
        # Railway keeps no files between deployments, so derive a stable key from the database password.
        SECRET_KEY=$(python -c "import hashlib, os; print(hashlib.sha256(b'secret-key:' + os.environ['DATABASE_URL'].encode()).hexdigest())")
    else
        # Keep the generated key with the data, so people stay logged in after a restart.
        [ -s /data/secret_key ] || python -c "import secrets; print(secrets.token_urlsafe(50))" > /data/secret_key
        SECRET_KEY=$(cat /data/secret_key)
    fi
    export SECRET_KEY
fi
if [ $# -gt 0 ]; then
    exec python manage.py "$@"
fi
python manage.py setup
# One process, because feed updates, the API limit and cached lookups share its memory.
exec gunicorn config.wsgi --bind "0.0.0.0:${PORT:-8000}" --workers 1 --threads 16 --timeout 120 --access-logfile -
