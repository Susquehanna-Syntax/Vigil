#!/bin/sh
set -e

# This script runs as vigil (uid 1000) — the image's USER directive says so.
# There is no privilege drop left to do here, and nothing here may need root:
# the media, images and backup volumes are set up once by the `volume-init`
# service in docker-compose.yml before any app container starts (issue #69).
if [ "$(id -u)" = "0" ]; then
    echo "ERROR: refusing to run as root." >&2
    echo "  This image runs as uid 1000. Run the 'volume-init' service" >&2
    echo "  ('docker compose run --rm volume-init') first if the volumes were" >&2
    echo "  left owned by an older release, or remove the 'user:' override" >&2
    echo "  that put this container on root." >&2
    exit 1
fi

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

echo "Running migrations..."
python manage.py migrate_once

# The web server is the only end of a remote session's socket, and none of the
# last run's sockets survived it: free every session slot they were holding.
case "$1" in
    gunicorn|uvicorn|daphne) python manage.py close_open_sessions || true ;;
esac

exec "$@"
