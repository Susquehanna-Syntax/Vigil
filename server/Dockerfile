# Stage 1: Build agent binary with PyInstaller
# On Rocky Linux 9, not python:3.12-slim: the binary needs the glibc it was
# linked against or newer, and Rocky 9's 2.34 is the oldest of the hosts the
# agent supports (RHEL/Rocky 9, Debian 12, Ubuntu 22.04 on). See build-agent in
# .github/workflows/docker-publish.yml.
FROM rockylinux:10 AS agent-builder

RUN dnf install -y -q python3.12 python3.12-pip binutils && dnf clean all

WORKDIR /build
# The agent's own lock pins PyInstaller too: requirements.txt names it.
COPY agent/requirements.txt agent/requirements-lock.txt ./
RUN python3.12 -m pip install --no-cache-dir -r requirements.txt pyinstaller
COPY agent/vigil_agent/ vigil_agent/
COPY agent/vigil_agent_main.py vigil_agent_main.py
RUN python3.12 -m PyInstaller --onefile --name vigil-agent \
    --collect-all cffi \
    --collect-all nacl \
    vigil_agent_main.py

# Record which agent version this build produced. The server image has the
# binaries but not the agent source, and it needs the version to tell an
# outdated host from a current one — this is the only place both are present.
RUN python3.12 -c "exec(open('vigil_agent/__version__.py').read()); print(__version__)" \
    > /build/AGENT_VERSION

# Stage 2: Server image
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# git + openssh-client (+ util-linux for prlimit): stacks from Git (2026.14.1) are fetched by the server,
# never by a host, so a repository credential stays in Vigil.
# postgresql-client-16 (sprint M3 phase 4): the nightly backup runs pg_dump in
# the worker, and pg_dump refuses a server newer than itself, so it comes from
# the PostgreSQL project's own repository at the server's major version (the
# compose file pins timescaledb ...-pg16). postgresql-common's script adds that
# repository with its signing key; Debian's own client would be too old.
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpq-dev git openssh-client util-linux \
        postgresql-common ca-certificates && \
    /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y && \
    apt-get install -y --no-install-recommends postgresql-client-16 && \
    rm -rf /var/lib/apt/lists/*

# Gunicorn and every request it serves ran as UID 0, so a code-execution bug in
# the web app was an immediate root shell in a container that also mounts the
# shared images volume. The image runs as this user throughout; there is no
# root branch anywhere left in it.
#
# Mounted volumes are the one thing that cannot be fixed here: on an existing
# install they are owned by root because every previous version ran as root.
# The `volume-init` service in docker-compose.yml chowns them once, before any
# app container starts (issue #69 — a deliberate 2027 breaking change).
RUN groupadd --system --gid 1000 vigil && \
    useradd --system --uid 1000 --gid vigil --home-dir /app --shell /usr/sbin/nologin vigil

COPY server/requirements.txt server/requirements-lock.txt ./
# Ranges express intent; the lock decides the build. requirements.txt applies
# the lock as a constraints file (-c) rather than installing it, which keeps
# requirements.txt the single place dependencies are declared — the lock can
# never add a package, only pin the version of one already asked for.
RUN pip install --no-cache-dir -r requirements.txt

COPY server/ .
# A release image trusts only the license keys built into vigil/license_keys.py;
# VIGIL_LICENSE_PUBLIC_KEY is for source checkouts (see that file).
RUN touch /app/RELEASE_BUILD

# The Business apps (vigil-business, commercial license, a private repo). The
# official build drops its compiled wheels for both architectures into
# business-wheels/ first; pip takes the one for this platform, at the version
# business.lock names. A build from source has no wheels: the AGPL core.
COPY business.lock business-wheels/ /tmp/business-wheels/
RUN if ls /tmp/business-wheels/*.whl >/dev/null 2>&1; then \
        pip install --no-cache-dir --no-deps --no-index --find-links /tmp/business-wheels \
            "vigil-business==$(cat /tmp/business-wheels/business.lock)"; \
    fi && rm -rf /tmp/business-wheels

# Bundle the agent binaries — served via /agent/download/<platform>/.
# CI drops cross-platform binaries (linux-amd64/arm64, darwin, windows) into
# server/agent_dist/ before the image build, so they arrive via COPY server/ .
# above. The agent-builder stage output only fills the gap for the image's
# native arch on local builds, where no CI artifacts exist. TARGETARCH is
# amd64 or arm64 depending on which platform buildx is producing — naming
# the fallback correctly keeps an arm64 image from serving an arm64 binary
# under the linux-amd64 name.
ARG TARGETARCH
RUN mkdir -p /app/agent_dist
COPY --from=agent-builder /build/dist/vigil-agent /tmp/vigil-agent-native
RUN if [ ! -f "/app/agent_dist/vigil-agent-linux-${TARGETARCH}" ]; then \
        cp /tmp/vigil-agent-native "/app/agent_dist/vigil-agent-linux-${TARGETARCH}"; \
    fi && \
    rm -f /tmp/vigil-agent-native && \
    chmod +x /app/agent_dist/vigil-agent-linux-* 2>/dev/null || true

# Stamp the agent version beside the binaries. settings._detect_agent_version
# reads this, so the expected agent version travels with the image instead of
# living in an environment variable somebody has to remember to bump. Same
# gap-filling rule as the binaries above: if CI already dropped a VERSION next
# to its cross-platform artifacts, that one is authoritative.
COPY --from=agent-builder /build/AGENT_VERSION /tmp/agent-version
RUN if [ ! -f /app/agent_dist/VERSION ]; then \
        cp /tmp/agent-version /app/agent_dist/VERSION; \
    fi && \
    rm -f /tmp/agent-version

# VIGIL_SKIP_STARTUP_CHECKS=1 lets manage.py boot without VIGIL_SIGNING_KEY_SEED.
# Build-time collectstatic doesn't need a real signing key — the runtime env
# (compose/Portainer) supplies the seed. Required since DEBUG defaults to false.
# VIGIL_HASHED_STATIC: hashed static file names, so an upgrade can never be
# served last release's scripts from a cache (settings.py, STORAGES).
ENV VIGIL_HASHED_STATIC=1
RUN VIGIL_SKIP_STARTUP_CHECKS=1 python manage.py collectstatic --noinput

# The app writes these at runtime — uploads, extracted ISO trees, nightly
# backups, and whitenoise's compressed-static sidecar files beside the static
# trees (whitenoise.storage.CompressedManifestStaticFilesStorage writes a
# .br/.gz sibling for every file collectstatic produced). A brand-new named
# volume inherits this directory's ownership at mount time, so uid 1000 owns
# its own data on a fresh install. On an upgrade the volume is still root's;
# `volume-init` in docker-compose.yml fixes that before anything starts.
# /app/secrets is created empty because a mounted volume needs a mount point,
# but is not chowned here: that would make a fresh secrets volume owned by
# uid 1000, and the (root) secrets service could then no longer chown a
# generated secret to vigil — only root can change an owner. volume-init does
# that chown instead, so a new install has exactly the ownership an upgraded
# one gets.
#
# /app/agent_dist deliberately stays root-owned: the app never writes there,
# and read-only-to-vigil binaries mean a webshell cannot swap what every host
# downloads.
RUN mkdir -p /app/media /var/lib/vigil/images /var/lib/vigil/backups /app/staticfiles /app/secrets && \
    chown -R vigil:vigil /app/media /var/lib/vigil/images /var/lib/vigil/backups /app/staticfiles

# Every container from this image runs as uid 1000 (issue #69). The entrypoint
# refuses to run any other way.
USER vigil

EXPOSE 8000

ENTRYPOINT ["/app/entrypoint.sh"]
# --timeout 1800 (default is 30s): apps.reprovision.views.image_upload
# streams a multipart ISO upload synchronously inside the request/response
# cycle so the operator gets a real success/failure instead of a
# fire-and-forget job. A multi-gigabyte upload over a slow link can easily
# run past 30s, and the default kills the worker mid-upload — the arbiter
# has no idea a legitimate transfer is still in progress. Do not trim this
# back without an alternative (e.g. a background upload endpoint) in place.
# ASGI, not WSGI: live sessions (QA-56) need WebSocket upgrades, and the agent's
# wake long-poll holds a socket open for 25s — which would tie up a sync worker.
CMD ["gunicorn", "vigil.asgi:application", "-k", "uvicorn_worker.UvicornWorker", "--bind", "0.0.0.0:8000", "--workers", "3", "--timeout", "1800"]
