"""Configuration validation that runs once, at startup, and says everything.

The compose file's header calls four environment variables required, and then
supplies a default for every one of them. Skipping one therefore did not
produce an error — it produced a silent downgrade:

- no ``DJANGO_SECRET_KEY`` and the stack came up fully working, signing every
  session with a constant printed in the public repository;
- no ``VIGIL_SIGNING_KEY_SEED`` and the container crash-looped, with the only
  explanation a docstring in ``apps/hosts/apps.py``;
- no ``DJANGO_ALLOWED_HOSTS`` or ``VIGIL_PUBLIC_URL`` and the dashboard
  answered 400 on the machine's own name, with nothing to say which of five
  variables would fix it.

Each of those is a day-one failure for someone who has never seen this code.
This module turns all three into one message, printed before the server
starts, naming every problem at once rather than dying on whichever happens to
be checked first — a person fixing their compose file wants the whole list, not
the first item of it.
"""

from __future__ import annotations

import logging
import os
import sys

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from vigil import bootsecrets

logger = logging.getLogger(__name__)

#: The value ``settings.py`` falls back to, and the one the shipped compose
#: file substitutes. Either means nobody set a key.
INSECURE_SECRET_KEYS = frozenset({
    "insecure-dev-key-change-me-in-production",
    "insecure-change-me",
})

_GENERATE_SECRET = (
    'Generate one with: python3 -c "import secrets; print(secrets.token_hex(32))"')
_GENERATE_SEED = (
    'Generate one with: python3 -c "import os,base64; '
    'print(base64.b64encode(os.urandom(32)).decode())"')


#: Management commands that inspect or prepare the project rather than serve
#: it. A missing public URL is not their problem, and failing them would make
#: `manage.py check` — this project's build gate — a configuration test.
#:
#: Serving is what matters: gunicorn imports the WSGI application, which calls
#: django.setup(), which reaches this. So a misconfigured deployment still
#: fails loudly at the moment it would otherwise start answering requests, and
#: the operator still sees the whole list in `docker compose logs`.
NON_SERVING_COMMANDS = frozenset({
    "check", "test", "migrate", "migrate_once", "makemigrations", "showmigrations",
    "sqlmigrate", "collectstatic", "createsuperuser", "changepassword",
    "shell", "dbshell", "diffsettings", "loaddata", "dumpdata",
})


def _is_non_serving_command() -> bool:
    """True when this process will never answer an HTTP request."""
    if os.environ.get("VIGIL_TESTING") == "1":
        return True
    # sys.argv[0] is manage.py; argv[1] is the subcommand, when there is one.
    return len(sys.argv) > 1 and sys.argv[1] in NON_SERVING_COMMANDS


def _serves_http() -> bool:
    """False for a Celery worker or beat. Allowed hosts only matter to a
    process that answers requests, and the shipped compose file gives the
    Celery services no public URL, so checking it there crash-looped them
    on every install from an empty .env. The secret checks still apply: the
    worker signs the tasks it sends."""
    argv0 = os.path.basename(sys.argv[0]) if sys.argv else ""
    return not (argv0 == "celery" or (argv0 == "__main__.py" and "celery" in sys.argv[0]))


def _signing_seed() -> str:
    """The configured signing seed.

    Not ``settings.VIGIL_SIGNING_KEY_SEED``: that is the runtime read, frozen
    when settings load, so neither ``override_settings`` nor an environment
    the settings module has already consumed can show this gate an unset seed
    — and an unset seed is exactly what this gate exists to catch. Re-reading
    it here (env first, then the generated secret file) checks the deployment,
    not the settings module that was imported to check it.
    """
    return bootsecrets.value("signing_key_seed")


def pqsign_available() -> bool:
    """Whether this install can make ML-DSA-65 keys from its own signing seed.

    ``cryptography`` 46 is what introduced ML-DSA, and a mirrored wheelhouse or
    an old venv simply has no such module. A missing or malformed seed answers
    True here on purpose: that is already a problem in the list below, and one
    mistake should not print two messages."""
    from django.core.exceptions import ImproperlyConfigured

    from vigil import pqsign

    try:
        return pqsign.check_pq_or_warn()
    except ImproperlyConfigured:
        return True


def collect_problems() -> list[str]:
    """Every configuration problem that should stop this instance starting.

    Returns a list rather than raising so the caller can report all of them
    together. Empty list means the configuration is fit to serve.
    """
    problems: list[str] = []

    if settings.DEBUG:
        # Every check below is about a production posture. With DEBUG on the
        # operator has already said this is not one.
        return problems

    if settings.SECRET_KEY in INSECURE_SECRET_KEYS:
        problems.append(
            "DJANGO_SECRET_KEY is unset, so Vigil is using a value that is "
            "published in its own public repository. Every session cookie and "
            "password-reset token on this instance is forgeable by anyone who "
            "has read it. " + _GENERATE_SECRET)

    if not _signing_seed().strip():
        problems.append(
            "VIGIL_SIGNING_KEY_SEED is unset. It signs every task Vigil sends "
            "to an agent, and agents refuse unsigned tasks, so nothing will "
            "execute anywhere. " + _GENERATE_SEED)

    if _serves_http() and not (os.environ.get("VIGIL_PUBLIC_URL", "").strip()
                               or os.environ.get("DJANGO_ALLOWED_HOSTS", "").strip()):
        problems.append(
            "Neither VIGIL_PUBLIC_URL nor DJANGO_ALLOWED_HOSTS is set, so "
            "Vigil will answer only to 'localhost' and reject every other "
            "address with a bare 400 — including the name you will actually "
            "browse to. Set VIGIL_PUBLIC_URL to the URL you reach Vigil at, "
            "e.g. VIGIL_PUBLIC_URL=http://vigil.example.com:8000")

    return problems


#: Above this ``CONN_MAX_AGE`` (seconds) a pooled connection outlives a normal
#: Postgres failover window, so warn. Kept as a named constant so the message
#: and the threshold can never drift apart.
_WARN_CONN_MAX_AGE = 600


def _configured_conn_max_age() -> int | None:
    """The requested connection lifetime from the environment, or ``None``.

    Read from the environment rather than ``settings.DATABASES`` so a
    ``USE_SQLITE`` install (which has no ``CONN_MAX_AGE`` key) reports the same
    "nothing set" as a Postgres install that left it at the default. A
    non-integer is already fatal when ``settings`` imports, so here it simply
    means "no warning to offer" rather than a second error path.
    """
    raw = os.environ.get("VIGIL_DB_CONN_MAX_AGE", "").strip()
    try:
        return int(raw)
    except ValueError:
        return None


def collect_warnings() -> list[str]:
    """Configuration concerns worth the operator's attention, never a reason
    to stop.

    Deliberately a separate list from :func:`collect_problems`: those stop the
    instance, these only log. An over-long connection lifetime is a sizing
    judgement, not a broken deploy, so refusing to boot would be wrong — the
    instance is perfectly usable, it just hides a failover for longer than the
    default.
    """
    warnings: list[str] = []
    if settings.DEBUG:
        return warnings

    max_age = _configured_conn_max_age()
    if max_age is not None and max_age > _WARN_CONN_MAX_AGE:
        warnings.append(
            f"VIGIL_DB_CONN_MAX_AGE is {max_age}s. A pooled connection that "
            "old is only validated with a lightweight ping, so after a "
            "Postgres failover a connection to the previous primary can keep "
            "being reused for up to that long — the failover is effectively "
            f"hidden for {max_age}s. Keep it under {_WARN_CONN_MAX_AGE}s "
            "unless you have sized the failover window deliberately.")

    return warnings + settings.VIGIL_HTTPS.warnings()

_NO_PQ_NOTE = ("Vigil: no ML-DSA-65 support in this `cryptography`, so tasks are "
               "signed with Ed25519 alone. Agents that advertise `signed_pq` need "
               "`cryptography` 46 or newer, which is what the server image pins.")


def validate_or_die() -> None:
    """Raise once, listing everything wrong, or return quietly.

    ``VIGIL_SKIP_STARTUP_CHECKS=1`` bypasses this — it exists for build steps
    like ``collectstatic`` that run without the production environment.
    """
    if (os.environ.get("VIGIL_SKIP_STARTUP_CHECKS") == "1"
            or _is_non_serving_command()):
        return

    # Warnings first: they are logged, not raised, so an operator who *also*
    # has a fatal problem still sees the sizing advice in the same log stream.
    for warning in collect_warnings():
        logger.warning(warning)

    problems = collect_problems()

    # Not a problem, and never part of the list below: an old `cryptography`
    # costs the second (post-quantum) signature and nothing else, so a stack
    # without ML-DSA still starts — it just says so while it does.
    note = "" if pqsign_available() else _NO_PQ_NOTE

    if not problems:
        if note:
            print(note)
        return

    numbered = "\n".join(f"  {i}. {p}" for i, p in enumerate(problems, 1))
    raise ImproperlyConfigured(
        f"\n\nVigil cannot start: {len(problems)} configuration "
        f"problem(s).\n\n{numbered}\n\n"
        + (f"{note}\n\n" if note else "")
        + "Set these in your .env file, or in Portainer's Environment variables "
        "tab, and start the stack again.\n")
