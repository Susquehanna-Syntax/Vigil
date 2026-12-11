#!/bin/sh
set -e

echo "Waiting for PostgreSQL..."
while ! python -c "
import socket, os
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((os.environ.get('POSTGRES_HOST', 'db'), int(os.environ.get('POSTGRES_PORT', 5432))))
s.close()
" 2>/dev/null; do
    sleep 1
done
echo "PostgreSQL is up."

# mig.1b: the 2027.1 upgrade checks, before anything is migrated. A blocker
# (exit 2) means the container would come up misconfigured, so we stop and hand
# the operator the exact fix. An internal error in the checks (exit 1) is a bug
# in our code, not the operator's, and must never be the reason an install
# fails to boot — so only code 2 stops the boot here.
if [ "${VIGIL_SKIP_UPGRADE_CHECK:-0}" != "1" ]; then
    set +e
    python manage.py upgrade_check --strict
    upgrade_status=$?
    set -e
    if [ "$upgrade_status" -eq 2 ]; then
        echo "Refusing to boot: a 2027.1 upgrade blocker is unresolved." >&2
        echo "  python manage.py upgrade_check   # lists every blocker and how to fix it" >&2
        echo "  VIGIL_SKIP_UPGRADE_CHECK=1       # boot anyway, at your own risk" >&2
        exit 2
    fi
fi

echo "Running migrations..."
python manage.py migrate_once

# The web server is the only end of a remote session's socket, and none of the
# last run's sockets survived it: free every session slot they were holding.
case "$1" in
    gunicorn|uvicorn|daphne) python manage.py close_open_sessions || true ;;
esac

# Drop privileges for the actual work. Everything above needs root only
# because the mounted volumes arrive owned by root on an install that has
# been upgraded from a version that ran as root throughout.
#
# VIGIL_RUN_AS_ROOT=1 keeps the old behaviour for anyone whose setup depends
# on it. It should not be needed, and if it is, that is worth reporting.
if [ "${VIGIL_RUN_AS_ROOT:-0}" = "1" ] || [ "$(id -u)" != "0" ]; then
    exec "$@"
fi

if command -v gosu >/dev/null 2>&1; then
    # Only the paths the app actually writes. Chowning /app wholesale would
    # rewrite the entire image layer on every boot for no reason.
    for path in /app/media /var/lib/vigil/images /var/lib/vigil/backups /app/staticfiles; do
        [ -d "$path" ] && chown -R vigil:vigil "$path" 2>/dev/null || true
    done
    echo "Dropping privileges to 'vigil'."
    exec gosu vigil "$@"
fi

echo "WARNING: gosu is unavailable — continuing as root." >&2
exec "$@"
