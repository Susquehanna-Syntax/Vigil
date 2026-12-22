"""Validated, whole-host replacement for the local account inventory."""
from __future__ import annotations

import logging
from datetime import timezone as dt_timezone

from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .models import HostAccount

logger = logging.getLogger(__name__)

MAX_ACCOUNTS = 500
MAX_KEYS = 50


def _text(value, field: str, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    if "\x00" in value:
        raise ValueError(f"{field} contains a NUL")       # PostgreSQL cannot store it
    if len(value) > maximum or (not allow_empty and not value.strip()):
        raise ValueError(f"{field} is empty or too long")
    return value


def _uid(value) -> str:
    if isinstance(value, bool):
        raise ValueError("uid must be an integer or SID string")
    if isinstance(value, int):
        if value < 0:
            raise ValueError("uid cannot be negative")
        return str(value)
    return _text(value, "uid", 128)


def _last_login(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("last_login must be an ISO timestamp or null")
    parsed = parse_datetime(value)
    if parsed is None:
        raise ValueError("last_login is not a valid timestamp")
    if timezone.is_naive(parsed):
        parsed = parsed.replace(tzinfo=dt_timezone.utc)
    return parsed


def _keys(value) -> list[dict]:
    if not isinstance(value, list) or len(value) > MAX_KEYS:
        raise ValueError(f"keys must be a list of at most {MAX_KEYS}")
    cleaned = []
    for raw in value:
        if not isinstance(raw, dict) or set(raw) - {"fingerprint", "comment"}:
            raise ValueError("each key must contain only fingerprint and comment")
        fingerprint = _text(raw.get("fingerprint"), "key fingerprint", 128)
        comment = _text(raw.get("comment", ""), "key comment", 200, allow_empty=True)
        cleaned.append({"fingerprint": fingerprint, "comment": comment})
    return cleaned


def _clean_account(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("each account must be an object")
    allowed = {"name", "uid", "admin", "disabled", "shell", "last_login", "keys",
               "keys_unreadable"}
    if set(raw) - allowed:
        raise ValueError("account contains an unknown field")
    name = _text(raw.get("name"), "name", 255)
    uid = _uid(raw.get("uid"))
    admin = raw.get("admin")
    if not isinstance(admin, bool):
        raise ValueError("admin must be a boolean")
    disabled = raw.get("disabled")
    if disabled is not None and not isinstance(disabled, bool):
        raise ValueError("disabled must be a boolean or null")
    shell = _text(raw.get("shell", ""), "shell", 255, allow_empty=True)
    last_login = _last_login(raw.get("last_login"))
    keys = _keys(raw.get("keys", []))
    unreadable = raw.get("keys_unreadable", False)
    if not isinstance(unreadable, bool):
        raise ValueError("keys_unreadable must be a boolean")
    return {
        "name": name,
        "uid": uid,
        "admin": admin,
        "disabled": disabled,
        "shell": shell,
        "last_login": last_login,
        "keys": {"items": keys, "unreadable": True} if unreadable else keys,
    }


def _clean_report(raw) -> list[dict]:
    if not isinstance(raw, list) or len(raw) > MAX_ACCOUNTS:
        raise ValueError(f"accounts_inventory must be a list of at most {MAX_ACCOUNTS}")
    cleaned = [_clean_account(item) for item in raw]
    names = [item["name"] for item in cleaned]
    if len(set(names)) != len(names):
        raise ValueError("an account name occurs more than once")
    return cleaned


def ingest_accounts(host, raw) -> bool:
    """Replace *host*'s accounts, or leave them untouched for a bad report.

    The check-in is authenticated, but its JSON is still untrusted. Invalid
    reports are refused without turning a malformed agent payload into a 500.
    """
    try:
        cleaned = _clean_report(raw)
    except (TypeError, ValueError) as exc:
        logger.warning("account inventory rejected for host %s: %s", host.pk, exc)
        return False
    with transaction.atomic():
        HostAccount.objects.filter(host=host).delete()
        HostAccount.objects.bulk_create([
            HostAccount(host=host, **fields) for fields in cleaned
        ])
    return True
