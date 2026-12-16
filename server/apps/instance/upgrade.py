"""The 2027.1 upgrade checks: what an operator must fix before the containers break.

Each of the milestone's breaking changes lands on its own branch, so a check has
to answer three questions rather than one: does this install run a build that
contains my feature, does it have something to fix, and what exactly is the
operator to do about it. An honest ``n/a`` beats noise — a wizard full of green
rows for features that were never merged teaches people to skip it.

Checks are plain functions registered by :func:`check`. They return nothing on
the happy path (see :class:`Check`) and raise freely: the engine turns an
exception into an ``action`` row, so a check cannot stop the others and no one
has to wrap their own call site defensively. The boot preflight in
``entrypoint.sh`` runs this through ``manage.py upgrade_check --strict``, where
only a ``blocker`` stops the container.

The fix side is deliberately small: an automatic fix rewrites configuration the
operator already owns, so it is idempotent and records itself both in the audit
trail and as a marker in the instance key/value store.
"""

from __future__ import annotations

import ast
import dataclasses
import logging
import os
import re
import zoneinfo
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from django.conf import settings as django_settings

logger = logging.getLogger("vigil.upgrade")

OK = "ok"
ACTION = "action"
BLOCKER = "blocker"
NA = "n/a"

#: The wizard's sections. A new area means a new tab in mig.3.
AREAS = ("server", "containers", "agents")

#: What the wizard is migrating this install to.
TARGET_VERSION = "2027.1.0"

#: A check lists at most this many offenders. The count is never capped, so the
#: UI can say "318 hosts" and show a sample of them.
ITEM_CAP = 200

#: Volume entries examined before the walk gives up: a mis-uploaded tree should
#: cost milliseconds, not the boot.
WALK_CAP = 20_000

#: Marker row in apps.instance.models.InstanceSetting: which automatic fixes have
#: run, so a fix is reported as done and does not offer itself again.
FIXED_PREFIX = "upgrade.fixed."


@dataclass
class Check:
    """One check's answer. ``id`` is its registry key; ``area`` the wizard tab."""

    id: str
    area: str
    title: str
    status: str
    detail: str
    #: The exact command or .env line that clears it. Empty when there is nothing
    #: to run — an ``action`` someone cannot act on is only a warning.
    fix_text: str = ""
    #: An automatic fix's id, offered as a button by the wizard (mig.3).
    fix_id: str = ""
    #: How many things are wrong, even when items is capped.
    count: int = 0
    #: Small display dicts — host id and name, path, schedule name.
    items: list[dict] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


_REGISTRY: list[tuple[str, str, Callable[[str], Check]]] = []


def check(check_id: str, area: str) -> Callable:
    """Register a check. Registration order is display order."""

    def decorate(fn: Callable[[str], Check]):
        _REGISTRY.append((check_id, area, fn))
        return fn

    return decorate


def registered() -> list[tuple[str, str]]:
    return [(cid, area) for cid, area, _fn in _REGISTRY]


def run_checks() -> list[Check]:
    """Every registered check's answer, failures included."""
    out = []
    for check_id, area, fn in _REGISTRY:
        try:
            out.append(fn(check_id))
        # One broken check must not stop the rest.
        except Exception as exc:
            logger.exception("upgrade check %s failed", check_id)
            out.append(Check(
                id=check_id, area=area, title=_title(check_id), status=ACTION,
                detail=f"Check failed: {type(exc).__name__}"))
    return out


def _title(check_id: str) -> str:
    """Fallback heading for a check that died before it could name itself."""
    return check_id.replace("_", " ").capitalize()


def not_applicable(check_id: str, area: str, detail: str) -> Check:
    return Check(id=check_id, area=area, title=_title(check_id),
                 status=NA, detail=detail)


# ---------------------------------------------------------------------------
# Shared detection helpers
# ---------------------------------------------------------------------------

#: Search order for the compose file: the container has no source tree, so the
#: paths that work in a checkout are guesses there, and none of them is wrong
#: enough to be worth arguing about.
COMPOSE_NAMES = ("docker-compose.yml", "compose.yaml")


def _repo_root() -> Path | None:
    base = Path(getattr(django_settings, "BASE_DIR", ".")).resolve()
    for candidate in (base, *list(base.parents)[:3]):
        for name in COMPOSE_NAMES:
            if (candidate / name).is_file():
                return candidate
    return None


def compose_file() -> tuple[Path | None, str]:
    """The install's compose file as (path, text), or (None, "") when absent."""
    root = _repo_root()
    if root is None:
        return None, ""
    for name in COMPOSE_NAMES:
        path = root / name
        if path.is_file():
            try:
                return path, path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                logger.warning("cannot read %s: %s", path, exc)
                return None, ""
    return None, ""


def _top_level_keys(text: str) -> list[str]:
    """Indent-0 keys of a YAML block, without needing a YAML parser."""
    return [m.group(1) for m in re.finditer(r"^([A-Za-z0-9_.-]+):", text, re.MULTILINE)]


def web_service_name(text: str) -> str:
    """The service name running the web container.

    The entry point is matched rather than a bare key name: a fork that renamed
    its web service still needs a command it can paste, and one whose service
    happens to be called ``web`` but runs redis should not be told to chown
    through it."""
    services = ""
    in_services = False
    for line in text.splitlines():
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            in_services = line.strip() == "services:"
            continue
        if in_services:
            services += line + "\n"
    for name in _top_level_keys(services):
        block = re.search(rf"^  {re.escape(name)}:\n(?!  \S)(?: [^\n]*\n)*",
                          services, re.MULTILINE)
        if block and re.search(r"\bmanage\.py (runserver|start)|gunicorn|uvicorn|daphne|"
                               r"entrypoint\.sh", block.group(0)):
            return name
    for fallback in ("web", "server", "app"):
        if fallback in _top_level_keys(services):
            return fallback
    return ""


#: #69: the compose environment entries that raise a container's memory limit.
#: Unknown here until 69.2 merges; an empty list is what makes resource_limits
#: answer n/a on this base rather than invent a variable name.
LIMIT_VARS: tuple[str, ...] = ()


def _env_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    try:
        return int(raw) if raw else None
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# TLS mode (#70)
# ---------------------------------------------------------------------------

#: The six variables VIGIL_TLS_MODE replaces.
TLS_OLD_VARS = ("VIGIL_SECURE_COOKIES", "VIGIL_TRUST_PROXY", "VIGIL_SSL_REDIRECT",
                "VIGIL_HSTS_SECONDS", "VIGIL_HSTS_INCLUDE_SUBDOMAINS",
                "VIGIL_HSTS_PRELOAD")

#: Value dropped when #70 merged, and what to use instead.
TLS_REPLACEMENTS = {"direct": "host"}

_TRUE = ("true", "1", "yes", "on")


def _truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE


def tls_mode_equivalent(mode: str, secure: bool, ssl_redirect: bool,
                        trust_proxy: bool, hsts_seconds: int) -> str:
    """The mode the old settings add up to.

    ``host`` and ``proxy`` are the real answer whenever HTTPS is on at all; a
    deployment that terminates TLS elsewhere needs ``behind``, which no subset
    of these flags can prove, so it is left as a named judgement instead of a
    guess. Nothing secure set means Vigil was being served over plain HTTP.
    """
    if mode in TLS_REPLACEMENTS:
        return TLS_REPLACEMENTS[mode]
    if not (secure or ssl_redirect or hsts_seconds):
        return "off"
    if trust_proxy:
        return "proxy"
    return "host or behind — which one only you know"


def _tls_reasons(secure: bool, ssl_redirect: bool, hsts_seconds: int,
                 include_subdomains: bool, preload: bool) -> list[str]:
    reasons = []
    if secure:
        reasons.append("VIGIL_SECURE_COOKIES=true")
    if ssl_redirect:
        reasons.append("VIGIL_SSL_REDIRECT=true")
    if hsts_seconds:
        reasons.append(f"VIGIL_HSTS_SECONDS={hsts_seconds}")
    if include_subdomains:
        reasons.append("VIGIL_HSTS_INCLUDE_SUBDOMAINS=true")
    if preload:
        reasons.append("VIGIL_HSTS_PRELOAD=true")
    return reasons


@check("tls_mode", "server")
def tls_mode(check_id: str) -> Check:
    """The six HTTPS variables are one, ``VIGIL_TLS_MODE``, after #70."""
    if not hasattr(django_settings, "VIGIL_TLS_MODE"):
        return not_applicable(check_id, "server",
                              "This build still has the six separate HTTPS settings.")

    title = "HTTPS settings are now one TLS mode"
    mode = str(getattr(django_settings, "VIGIL_TLS_MODE", "") or "").strip().lower()
    secure = _truthy("VIGIL_SECURE_COOKIES")
    ssl_redirect = _truthy("VIGIL_SSL_REDIRECT")
    trust_proxy = _truthy("VIGIL_TRUST_PROXY")
    hsts_seconds = _env_int("VIGIL_HSTS_SECONDS") or 0
    include_subdomains = _truthy("VIGIL_HSTS_INCLUDE_SUBDOMAINS")
    preload = _truthy("VIGIL_HSTS_PRELOAD")
    reasons = _tls_reasons(secure, ssl_redirect, hsts_seconds,
                           include_subdomains, preload)

    if mode in TLS_REPLACEMENTS:
        return Check(
            id=check_id, area="server", title=title, status=BLOCKER,
            detail=f"VIGIL_TLS_MODE={mode} is not a mode any more. Use "
                   f"{TLS_REPLACEMENTS[mode]}.")

    if reasons:
        equivalent = tls_mode_equivalent(mode, secure, ssl_redirect, trust_proxy,
                                         hsts_seconds)
        lines = [f"VIGIL_TLS_MODE={equivalent}"] + [f"# remove {r}" for r in reasons]
        if mode and mode != equivalent.split()[0]:
            detail = (f"{', '.join(reasons)} are still set, and VIGIL_TLS_MODE "
                      f"is {mode}, which does not match them.")
        else:
            detail = f"{', '.join(reasons)} are still set."
        return Check(
            id=check_id, area="server", title=title, status=ACTION,
            detail=f"{detail} {len(TLS_OLD_VARS) - len(reasons)} of the "
                   f"{len(TLS_OLD_VARS)} old settings are already cleared. "
                   f"VIGIL_TLS_MODE={equivalent} is the same behaviour.",
            fix_text="\n".join(lines), count=len(reasons))

    if mode:
        return Check(id=check_id, area="server", title=title, status=OK,
                     detail=f"VIGIL_TLS_MODE={mode}; none of the six old "
                            f"settings is set.")
    return Check(id=check_id, area="server", title=title, status=OK,
                 detail="Serving plain HTTP: none of the six old HTTPS settings "
                        "is set, so nothing to carry over.")


# ---------------------------------------------------------------------------
# Volume ownership (#69)
# ---------------------------------------------------------------------------

#: Directories the container writes. MEDIA_ROOT and VIGIL_IMAGE_ROOT are added
#: at check time; these four are the image's fixed paths, which a named volume
#: created by an older image leaves owned by root.
VOLUME_PATHS = ("/app/media", "/var/lib/vigil/images",
                "/var/lib/vigil/backups", "/app/staticfiles")


def _writable_paths() -> list[str]:
    out = list(VOLUME_PATHS)
    for name in ("MEDIA_ROOT", "VIGIL_IMAGE_ROOT"):
        value = getattr(django_settings, name, "")
        if value:
            text = str(value)
            if text not in out:
                out.append(text)
    return out


def _unwritable_roots(paths: Iterable[str]) -> list[tuple[Path, int]]:
    """Unwritable files under *paths*, as (path, entries scanned).

    A directory whose top itself cannot be written is reported whole: its every
    descendant shares the same fix, and listing them would fill the cap with
    one volume's contents.
    """
    found: list[tuple[Path, int]] = []
    for raw in paths:
        root = Path(raw)
        if not os.path.isdir(root):
            continue
        if not os.access(root, os.W_OK):
            found.append((root, 1))
            continue
        scanned = 0
        stopped_at = 0
        try:
            for dirpath, _dirnames, filenames in os.walk(root):
                base = Path(dirpath)
                if not os.access(base, os.W_OK):
                    found.append((base, 1))
                    continue
                for name in filenames:
                    scanned += 1
                    if scanned >= WALK_CAP:
                        stopped_at = scanned
                        break
                    entry = base / name
                    if not os.access(entry, os.W_OK):
                        found.append((entry, 1))
                if stopped_at:
                    break
        except OSError as exc:
            logger.warning("volume walk of %s stopped: %s", root, exc)
    return found


@check("volume_ownership", "containers")
def volume_ownership(check_id: str) -> Check:
    """The non-root image (#69) cannot write a volume an older one left as root."""
    title = "Volumes the new non-root container cannot write"
    if os.getuid() == 0 and not _truthy("VIGIL_NONROOT_IMAGE"):
        return not_applicable(check_id, "containers",
                              "This process runs as root; the check is for the "
                              "non-root image.")

    paths = _writable_paths()
    found = _unwritable_roots(paths)
    if not found:
        return Check(
            id=check_id, area="containers", title=title, status=OK,
            detail=f"Every one of the {len(paths)} writable paths is writable by "
                   f"uid {os.getuid()}.")

    text = compose_file()[1] or ""
    names = sorted({str(path) for path, _n in found})
    # The 2027.1 entrypoint refuses root, so `run --user root web chown` would
    # stop before chown; volume-init (or chown as the entrypoint) does not.
    if re.search(r"(?m)^  volume-init:", text):
        fix = "docker compose run --rm volume-init"
    else:
        service = web_service_name(text) or "<web service>"
        fix = (f"docker compose run --rm --user root --entrypoint chown {service} "
               f"-R 1000:1000 {' '.join(names[:5])}")
    return Check(
        id=check_id, area="containers", title=title, status=BLOCKER,
        detail=f"{len(found)} file(s) under the writable paths are not writable "
               f"by uid {os.getuid()}. The 2027.1 image runs as 'vigil', and it "
               f"will fail on the first upload, import or backup.",
        fix_text=fix,
        count=len(found), items=[{"path": name} for name in names[:ITEM_CAP]])


# ---------------------------------------------------------------------------
# Resource limits (#69)
# ---------------------------------------------------------------------------

CGROUP_DIR = "/sys/fs/cgroup"
USAGE_THRESHOLD = 0.8


def _cgroup_bytes(name: str, base: Path | None = None) -> int | None:
    path = (base or Path(CGROUP_DIR)) / name
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw or raw == "max":
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _limit_env_hint(text: str) -> str:
    if LIMIT_VARS:
        names = ", ".join(LIMIT_VARS)
        return (f"Raise it with {names} in .env, then `docker compose up -d`.")
    present = sorted({m.group(1) for m in
                      re.finditer(r"\b(VIGIL_[A-Z0-9_]*MEM[A-Z0-9_]*)\b", text)})
    if present:
        return (f"Raise it with {', '.join(present)} in .env, then "
                f"`docker compose up -d`.")
    return ""


@check("resource_limits", "containers")
def resource_limits(check_id: str) -> Check:
    """The new image's memory limit (#69): a container already at its ceiling OOMs."""
    title = "Container memory headroom"
    if not LIMIT_VARS and not compose_file()[1]:
        return not_applicable(check_id, "containers",
                              "No compose file here to read the limits from.")

    limit = _cgroup_bytes("memory.max")
    current = _cgroup_bytes("memory.current")
    hint = _limit_env_hint(compose_file()[1] or "")
    if not LIMIT_VARS and not hint:
        return not_applicable(
            check_id, "containers",
            "This build does not set container memory limits yet; they arrive "
            "with the 2027.1 image.")
    if limit is None or current is None:
        return not_applicable(check_id, "containers",
                              "No cgroup v2 memory limit here (host runs cgroup v1 "
                              "or the container is unlimited).")

    used = current / limit
    detail = (f"{used:.0%} of the container's {limit // (1024 * 1024)} MiB limit "
              f"in use.")
    if used <= USAGE_THRESHOLD:
        return Check(id=check_id, area="containers", title=title, status=OK, detail=detail)
    return Check(id=check_id, area="containers", title=title, status=ACTION,
                 detail=f"{detail} 2027.1 caps these containers, so a workload "
                        f"already at its ceiling starts being killed instead of "
                        f"swapping. {hint}")


# ---------------------------------------------------------------------------
# Schedule time zone (#118)
# ---------------------------------------------------------------------------

#: Written by keep_utc_times so it never shifts a schedule twice.
KEEP_UTC_MARKER = FIXED_PREFIX + "keep_utc_times"

_CRON_STEPS = {"minute": 60, "hour": 24}


def _shift_cron_field(raw: str, offset: int, modulus: int) -> str | None:
    """Move every number in a cron field by *offset*, wrapped inside the field."""
    text = (raw or "").strip()
    if not text or text == "*":
        return text

    def shift(part: str) -> str | None:
        head, sep, tail = part.partition("/")
        bits = head.split("-")
        moved = []
        for bit in bits:
            if not bit.isdigit():
                return None
            moved.append(str((int(bit) + offset) % modulus))
        out = ("-").join(moved)
        return out + (sep + tail if sep else "")

    parts = []
    for piece in text.split(","):
        shifted = shift(piece.strip())
        if shifted is None:
            return None
        parts.append(shifted)
    return ",".join(parts)


def _cron_rows(model_label: str, hour_field: str, minute_field: str,
               limit: int | None = ITEM_CAP) -> list[dict]:
    """Name/hour/minute of every schedule row #118 will evaluate locally."""
    app_label, _, model_name = model_label.partition(".")
    try:
        from django.apps import apps

        model = apps.get_model(app_label, model_name)
    except LookupError:
        return []
    try:
        qs = model.objects.order_by("pk")
        rows = list(qs[:limit] if limit is not None else qs)
    except Exception as exc:  # noqa: BLE001
        # Table missing on a partial install.
        logger.warning("schedule rows for %s unavailable: %s", model_label, exc)
        return []
    return [{"kind": model._meta.verbose_name_plural, "name": str(row),
             "model": model_label, "pk": str(row.pk),
             "hour": str(getattr(row, hour_field, "*") or "*"),
             "minute": str(getattr(row, minute_field, "0") or "0")}
            for row in rows]


def _has_local_schedules() -> bool:
    """Whether #118 landed: either by config helper or by zoned crontab rows."""
    from . import config

    if hasattr(config, "server_zone"):
        return True
    try:
        from django_celery_beat.models import CrontabSchedule

        zone = str(CrontabSchedule.objects.first().timezone) \
            if CrontabSchedule.objects.exists() else "UTC"
    except Exception:  # noqa: BLE001
        # Beat absent, or the table is not migrated yet.
        return False
    return zone != "UTC"


@check("schedule_timezone", "server")
def schedule_timezone(check_id: str) -> Check:
    """#118 evaluates schedules in the instance time zone; each one moves."""
    title = "Schedules move with the instance time zone"
    zone = str(getattr(django_settings, "VIGIL_TIMEZONE", "") or "").strip()
    if not zone or zone.upper() == "UTC":
        return not_applicable(check_id, "server",
                              "The instance runs on UTC, so schedules do not move.")
    if not _has_local_schedules():
        return not_applicable(
            check_id, "server",
            "This build evaluates every schedule in UTC; the 2027.1 image uses "
            "the instance time zone.")

    offset = _utc_offset_hours(zone)
    rows = (_cron_rows("policies.UpdatePolicy", "cron_hour", "cron_minute")
            + _cron_rows("automations.Automation", "cron_hour", "cron_minute"))
    try:
        from .config import setting

        backup_hour = setting("VIGIL_BACKUP_HOUR")
    except Exception as exc:  # noqa: BLE001
        # Settings table not there yet.
        logger.warning("backup hour unreadable: %s", exc)
        backup_hour = None
    if isinstance(backup_hour, int) and 0 <= backup_hour <= 23:
        rows.append({"kind": "nightly backup", "name": "Nightly backup",
                     "model": "instance", "pk": "",
                     "hour": str(backup_hour), "minute": "0"})

    if not rows:
        return Check(id=check_id, area="server", title=title, status=OK,
                     detail=f"Nothing is scheduled; {zone} moves no clock.")

    items = []
    for row in rows:
        moved = _shift_cron_field(row["hour"], offset, _CRON_STEPS["hour"]) \
            if offset is not None else None
        items.append({
            "schedule": row["name"],
            "old": f"{row['minute']} {row['hour']} (UTC)",
            "now": f"{row['minute']} {row['hour']} ({zone})",
            "keep_utc": moved if moved is not None else "",
        })
    return Check(
        id=check_id, area="server", title=title, status=ACTION,
        detail=f"2027.1 reads these schedules in {zone} instead of UTC, so each "
               f"one fires at a different instant. Keep UTC apply_fix rewrites "
               f"them to hold their current times.",
        fix_id="keep_utc_times", count=len(rows), items=items[:ITEM_CAP])


def _utc_offset_hours(zone: str) -> int | None:
    """The zone's offset from UTC in whole hours; None when it is not a clean one."""
    try:
        tz = zoneinfo.ZoneInfo(zone)
    except Exception as exc:  # noqa: BLE001
        # ZoneInfoNotFoundError, ValueError.
        logger.warning("unknown instance time zone %r: %s", zone, exc)
        return None
    from datetime import datetime

    offset = datetime.now(tz).utcoffset()
    if offset is None:
        return None
    minutes = int(offset.total_seconds() // 60)
    if minutes % 60:
        return None
    return minutes // 60


# ---------------------------------------------------------------------------
# Automatic fixes
# ---------------------------------------------------------------------------

#: fix_id -> (label, callable). The wizard lists only these.
FIXES: dict[str, tuple[str, Callable[[], str]]] = {}


def _fix(fn: Callable[[], str]):
    FIXES[getattr(fn, "_vigil_fix_id", fn.__name__)] = (fn.__doc__.strip(), fn)
    return fn


def already_applied(fix_id: str) -> bool:
    from .models import InstanceSetting

    try:
        return InstanceSetting.objects.filter(
            key=FIXED_PREFIX + fix_id).exists()
    except Exception as exc:  # noqa: BLE001
        # No table yet on a first boot.
        logger.warning("fix marker unreadable: %s", exc)
        return False


def _mark_applied(fix_id: str, note: str) -> None:
    from .models import InstanceSetting

    InstanceSetting.objects.update_or_create(
        key=FIXED_PREFIX + fix_id, defaults={"value": note[:2000]})


def apply_fix(fix_id: str, user) -> str:
    """Run automatic fix *fix_id* and audit it. Raises ``KeyError`` on an unknown id."""
    from django.utils.timezone import now

    label, fn = FIXES[fix_id]
    # Every fix runs once: keep_utc_times shifts hours, so a second run would
    # move each schedule again.
    if already_applied(fix_id):
        return "Already applied; nothing changed."
    detail = fn()
    _mark_applied(fix_id, detail)
    _audit(user, "instance.upgrade_fix_applied", fix_id,
           {"label": label, "detail": detail, "at": now().isoformat()})
    return detail


def _audit(user, action: str, target: str, detail: dict | None = None) -> None:
    """Audit a mutation. Core must not hard-depend on apps_business."""
    try:
        from apps_business.audits.models import record
    except ImportError:
        return
    record(action, user=user, target=target, detail=detail or {})


@_fix
def keep_utc_times() -> str:
    """Keep every schedule firing at the same UTC instant it does today."""
    zone = str(getattr(django_settings, "VIGIL_TIMEZONE", "") or "").strip()
    offset = _utc_offset_hours(zone) if zone else None

    shifted: list[str] = []
    for model_label, hour_field, minute_field in (
            ("policies.UpdatePolicy", "cron_hour", "cron_minute"),
            ("automations.Automation", "cron_hour", "cron_minute")):
        for row in _cron_rows(model_label, hour_field, minute_field, limit=None):
            if offset is None:
                break
            model = _model_for(model_label)
            instance = model.objects.filter(pk=row["pk"]).first()
            if instance is None:
                continue
            # Read as local time, hour H fires at UTC H - offset, so holding
            # UTC hour H means local hour H + offset (New York: 03 UTC -> 22).
            new_hour = _shift_cron_field(getattr(instance, hour_field), offset,
                                         _CRON_STEPS["hour"])
            if not new_hour or new_hour == getattr(instance, hour_field):
                continue
            setattr(instance, hour_field, new_hour)
            instance.save(update_fields=[hour_field])
            # Beat fires from its own PeriodicTask, not this row.
            _resync(model_label, instance)
            shifted.append(f"{row['name']} → {new_hour}")

    if offset is not None and _backup_shifted(offset):
        shifted.append("nightly backup")

    if not shifted:
        return f"Nothing to change; schedules already hold their UTC times in {zone}."
    return f"Rewrote the hour on {len(shifted)} schedule(s) to hold their UTC times: " \
           f"{'; '.join(shifted[:10])}"


def _resync(model_label: str, instance) -> None:
    import importlib

    app = model_label.partition(".")[0]
    importlib.import_module(f"apps.{app}.tasks").sync_periodic_task(instance)


def _model_for(model_label: str):
    from django.apps import apps

    app_label, _, model_name = model_label.partition(".")
    return apps.get_model(app_label, model_name)


def _backup_shifted(offset: int) -> bool:
    """Shift the backup hour, unless it is pinned in the environment."""
    from . import config

    if config.env_locked("VIGIL_BACKUP_HOUR"):
        logger.info("VIGIL_BACKUP_HOUR is set in the environment; not rewritten")
        return False
    hour = config.setting("VIGIL_BACKUP_HOUR")
    if not isinstance(hour, int) or not 0 <= hour <= 23:
        return False
    moved = (hour + offset) % 24
    if moved == hour:
        return False
    config.write("VIGIL_BACKUP_HOUR", moved)
    return True


# ---------------------------------------------------------------------------
# Migration squash (#71)
# ---------------------------------------------------------------------------

#: Rows recorded in django_migrations but never in a Python file are not ours.
_NON_VIGIL_APPS = frozenset({"django", "contenttypes"})


def _squash_nodes() -> list[tuple[str, str, list[list[str]]]]:
    """(app_label, name, replaces) for every migration file that squashes."""
    from django.apps import apps

    nodes = []
    for app_config in apps.get_app_configs():
        module = getattr(app_config, "module", None)
        migrations = getattr(module, "migrations", None)
        directory = getattr(migrations, "__path__", None)
        if not directory:
            continue
        for path in sorted(Path(directory[0]).glob("*.py")):
            replaces = _replaces_literal(path)
            if replaces is not None:
                nodes.append((app_config.label, path.stem, replaces))
    return nodes


def _replaces_literal(path: Path) -> list[list[str]] | None:
    """The ``replaces`` list literal of a migration file, or None when absent."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError) as exc:
        logger.warning("cannot parse %s for replaces: %s", path, exc)
        return None
    found: list[list[str]] | None = None

    class Visit(ast.NodeVisitor):
        def visit_Assign(self, node):
            nonlocal found
            for target in node.targets:
                if not isinstance(target, ast.Name) or target.id != "replaces":
                    continue
                try:
                    value = ast.literal_eval(node.value)
                except ValueError:
                    continue
                rows = [list(pair) for pair in (value or [])]
                if rows and found is None:
                    found = rows

    Visit().visit(tree)
    return found


@check("migrations_squash", "server")
def migrations_squash(check_id: str) -> Check:
    """#71 squashes the migration history; 2027.2 deletes what it replaced."""
    title = "Squashed migration history"
    nodes = _squash_nodes()
    if not nodes:
        return not_applicable(check_id, "server",
                              "No squashed migrations on this build yet.")

    applied = _applied_migrations()
    missing = []
    for app_label, name, replaces in nodes:
        absent = [f"{pair[0]}.{pair[1]}" for pair in replaces
                  if pair[0] not in _NON_VIGIL_APPS and f"{pair[0]}.{pair[1]}" not in applied]
        if absent and all(f"{app_label}.{r}" in applied for r in _prior_names(app_label, name)):
            missing.append((f"{app_label}.{name}", absent))

    if missing:
        detail = "; ".join(
            f"{squash} still needs {', '.join(absent[:5])}" for squash, absent in missing[:3])
        return Check(
            id=check_id, area="server", title=title, status=BLOCKER,
            detail=f"Some migrations 2027.1 squashes away are not applied on this "
                   f"database: {detail}. Finish migrating on your current version "
                   f"first.",
            count=len(missing),
            items=[{"migration": squash} for squash, _ in missing[:ITEM_CAP]])

    return Check(
        id=check_id, area="server", title=title, status=OK,
        detail="2027.2 deletes the replaced migrations: upgrade to 2027.1 and "
               "start it once before going to 2027.2.",
        count=len(nodes),
        items=[{"migration": f"{app}.{name}"} for app, name, _r in nodes[:ITEM_CAP]])


def _applied_migrations() -> set[str]:
    from django.db import connection

    try:
        recorder = connection.ops.migration_executor_class(connection).recorder
    except AttributeError:
        from django.db.migrations.executor import MigrationExecutor

        recorder = MigrationExecutor(connection).loader.recorder
    if not recorder.has_table():
        return set()
    return {f"{app}.{name}" for app, name in recorder.applied_migrations()}


def _prior_names(app_label: str, name: str) -> list[str]:
    """Migration names in the same app that sort before *name*."""
    from django.apps import apps

    module = getattr(apps.get_app_config(app_label).module, "migrations", None)
    directory = getattr(module, "__path__", None)
    if not directory:
        return []
    return [path.stem for path in Path(directory[0]).glob("*.py")
            if path.stem != name and not path.stem.startswith("__")]


# ---------------------------------------------------------------------------
# Fleet: agents (mig.2 — #66 keys, #67 window, container state, #90 approvals)
# ---------------------------------------------------------------------------

#: A host quiet longer than this belongs to agents_offline, not to the other
#: checks — they would only shout at ghosts.
AGENT_RECENT_DAYS = 30
#: The window in which going quiet means offline rather than gone for good.
AGENT_OFFLINE_DAYS = 7
AGENT_GONE_DAYS = 90
#: How far back #90 counts a script as "used".
SCRIPT_WINDOW_DAYS = 90


def _agent_keys_present() -> bool:
    """Whether #66 landed: a Host with an agent key, not only a bearer token."""
    from apps.hosts.models import Host

    return hasattr(Host, "agent_key_id")


def _supported_agent_minimum() -> str | None:
    """The oldest agent #67 still supports, or None when no window exists here.

    Exact attribute lookup, never a substring match: the reboot gate's
    _REBOOT_MIN_AGENT_VERSION says nothing about a support window.
    """
    import importlib

    for mod_name in ("apps.hosts.versions", "apps.hosts.models",
                     "apps.hosts.views._common"):
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        window = getattr(mod, "supported_agent_window", None)
        if callable(window):
            value = window()
            if isinstance(value, (tuple, list)) and value:
                value = value[0]
            if value:
                return str(value)
        minimum = getattr(mod, "MIN_AGENT_VERSION", None)
        if isinstance(minimum, str) and minimum.strip():
            return minimum.strip()
    return None


def _shell_bound_approvals() -> bool:
    """Whether #90 landed: a script hash approved for one named interpreter."""
    try:
        from apps.tasks import scripthash

        text = Path(scripthash.__file__).read_text(encoding="utf-8",
                                                   errors="replace")
    except OSError:
        return False
    return "shell" in text


def _recent_hosts() -> list:
    """Hosts that spoke to the server inside the wizard's window."""
    from datetime import timedelta

    from django.utils import timezone

    from apps.hosts.models import Host

    return list(Host.objects.exclude(status=Host.Status.REJECTED).filter(
        last_checkin__gte=timezone.now() - timedelta(days=AGENT_RECENT_DAYS)))


def _site_names(hosts) -> dict:
    """host id -> site display name; an unassigned host is Global."""
    from vigil.scoping import _sites_models

    sites = _sites_models()
    names: dict = {}
    if sites is not None:
        for a in sites.HostSiteAssignment.objects.filter(
                host_id__in=[h.pk for h in hosts]).select_related("site"):
            names[a.host_id] = "Global" if a.site.is_global else a.site.name
    return names


def _host_items(hosts) -> list[dict]:
    """The wizard's host row: enough to find the machine, nothing to leak."""
    names = _site_names(hosts)
    return [{"host_id": str(h.pk), "name": h.hostname,
             "site": names.get(h.pk, "Global"),
             "agent_version": h.agent_version,
             "last_seen": h.last_checkin.isoformat() if h.last_checkin else None}
            for h in hosts[:ITEM_CAP]]


@check("agent_keys", "agents")
def agent_keys(check_id: str) -> Check:
    """#66: 2027.1 tolerates bearer-only agents; 2027.2 refuses them."""
    if not _agent_keys_present():
        return not_applicable(check_id, "agents",
                              "This build has no agent keys (#66); every "
                              "agent still authenticates with its bearer token.")

    title = "Agents without a registered key"
    hosts = [h for h in _recent_hosts()
             if getattr(h, "agent_key_id", None) is None]
    if not hosts:
        return Check(id=check_id, area="agents", title=title, status=OK,
                     detail=f"Every agent seen in the last "
                            f"{AGENT_RECENT_DAYS} days has a registered key.")
    return Check(
        id=check_id, area="agents", title=title, status=ACTION,
        detail="These agents can only check in and take the agent upgrade in "
               "2027.1, and no metrics are stored. 2027.2 refuses them.",
        fix_id="upgrade_agents", count=len(hosts), items=_host_items(hosts))


@check("agent_window", "agents")
def agent_window(check_id: str) -> Check:
    """#67: agents outside the supported window will not take the new build."""
    minimum = _supported_agent_minimum()
    if minimum is None:
        return not_applicable(check_id, "agents",
                              "This build has no supported-agent-window "
                              "helper (#67).")

    from apps.hosts.versions import version_at_least

    title = "Agents outside the supported version window"
    hosts = [h for h in _recent_hosts()
             if not version_at_least(h.agent_version, minimum)]
    if not hosts:
        return Check(id=check_id, area="agents", title=title, status=OK,
                     detail=f"Every agent seen in the last "
                            f"{AGENT_RECENT_DAYS} days runs at least {minimum}.")
    return Check(
        id=check_id, area="agents", title=title, status=ACTION,
        detail=f"{len(hosts)} agent(s) run below {minimum}, the oldest version "
               f"2027.1 supports. Upgrade them first.",
        fix_id="upgrade_agents", count=len(hosts), items=_host_items(hosts))


def _agent_data_dir() -> str:
    """The agent's default data dir, read from agent/vigil_agent/config.py.

    The wizard ships inside the server image, so a path it hard-codes is a
    path the agent could move out from under it. "" when the source is not
    there to read (an install that only copied the server tree).
    """
    root = _repo_root()
    if root is None:
        return ""
    try:
        text = (root / "agent" / "vigil_agent" / "config.py").read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for pattern in ((r'data_dir[^\n=]*=\s*field\(default_factory=lambda:\s*'
                     r'Path\("([^"]+)"\)\)'),
                    r'raw\.get\("data_dir",\s*"([^"]+)"\)'):
        match = re.search(pattern, text)
        if match:
            return match.group(1)
    return ""


@check("agent_containers_state", "agents")
def agent_containers_state(check_id: str) -> Check:
    """A container re-created from its image starts blank: the agent's state
    must live on a mount that outlives it."""
    from apps.hosts.models import Host, HostInventory

    title = "Container agents without persistent state"
    rows = (HostInventory.objects.exclude(custom_columns={})
            .exclude(host__status=Host.Status.REJECTED)
            .select_related("host"))
    offenders = []
    for row in rows:
        runtime = row.custom_columns.get("runtime")
        if (isinstance(runtime, dict) and runtime.get("container") is True
                and runtime.get("data_dir_persistent") is False):
            offenders.append(row.host)
    if not offenders:
        return Check(id=check_id, area="agents", title=title, status=OK,
                     detail="No agent reports its data dir riding the "
                            "container's own filesystem.")

    detail = (f"{len(offenders)} agent(s) run in a container with their data "
              f"dir on the container's root overlay filesystem: re-creating "
              f"the container loses the agent's state.")
    status = ACTION
    if _agent_keys_present():
        # #66 turns "loses its state" into "loses its host": the new
        # container enrols a fresh key and the old host drops to pending.
        detail += (" With agent keys (#66) a re-create means a new key, and "
                   "the host drops back to pending.")
        status = BLOCKER
    data_dir = _agent_data_dir() or "<agent data dir>"
    return Check(
        id=check_id, area="agents", title=title, status=status,
        detail=detail,
        fix_text="# give the agent's state a named volume\n"
                 "services:\n"
                 "  vigil-agent:\n"
                 "    volumes:\n"
                 f"      - vigil-agent-state:{data_dir}",
        count=len(offenders), items=_host_items(offenders))


@check("script_approvals", "agents")
def script_approvals(check_id: str) -> Check:
    """#90: an approval names the interpreter. A run that recorded none was
    approved by body alone, which is what the next release refuses."""
    if not _shell_bound_approvals():
        return not_applicable(check_id, "agents",
                              "This build approves scripts by body alone; "
                              "shell-bound approvals (#90) have not merged.")

    from datetime import timedelta

    from django.utils import timezone

    from apps.tasks.models import Task

    title = "Body-only script approvals"
    cutoff = timezone.now() - timedelta(days=SCRIPT_WINDOW_DAYS)
    offenders: dict = {}
    runs = (Task.objects.filter(created_at__gte=cutoff)
            .exclude(state=Task.State.REJECTED)
            .select_related("host"))
    for task in runs:
        params = task.params if isinstance(task.params, dict) else {}
        sha = str(params.get("script_sha256") or "")
        # A #90 run records the shell it dispatched under; an older or
        # body-only one does not, and its hash approves any interpreter.
        if not sha or params.get("shell"):
            continue
        offenders[task.host_id] = (task.host, "bash", sha)
    if not offenders:
        return Check(id=check_id, area="agents", title=title, status=OK,
                     detail=f"No script run in the last {SCRIPT_WINDOW_DAYS} "
                            f"days relies on a body-only approval.")

    hosts = [host for host, _shell, _sha in offenders.values()]
    commands = [f"# {host.hostname}\nvigil-agent allow-script "
                f"--shell {shell} {sha}"
                for host, shell, sha in offenders.values()]
    return Check(
        id=check_id, area="agents", title=title, status=ACTION,
        detail="2027.1 agents still accept these, with a warning; the next "
               "release refuses them. Run the command on each host.",
        fix_text="\n".join(commands[:ITEM_CAP]), count=len(offenders),
        items=_host_items(hosts))


@check("agents_offline", "agents")
def agents_offline(check_id: str) -> Check:
    """Agents quiet for a week or more. Information: it never blocks,
    because a host that is not there cannot be fixed from here."""
    from datetime import timedelta

    from django.utils import timezone

    from apps.hosts.models import Host

    title = "Agents offline for a week or more"
    now = timezone.now()
    hosts = list(Host.objects.exclude(status=Host.Status.REJECTED).filter(
        last_checkin__lt=now - timedelta(days=AGENT_OFFLINE_DAYS),
        last_checkin__gte=now - timedelta(days=AGENT_GONE_DAYS)))
    if not hosts:
        return Check(id=check_id, area="agents", title=title, status=OK,
                     detail=f"Every enrolled agent checked in within "
                            f"{AGENT_OFFLINE_DAYS} days.")
    return Check(
        id=check_id, area="agents", title=title, status=ACTION,
        detail=f"{len(hosts)} agent(s) have not checked in for "
               f"{AGENT_OFFLINE_DAYS} to {AGENT_GONE_DAYS} days. They'll get "
               f"the checks above when they come back online.",
        count=len(hosts), items=_host_items(hosts))
