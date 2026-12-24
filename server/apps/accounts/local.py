"""Fleet local-account inventory and the page's guarded account actions."""
from __future__ import annotations

import base64
import hashlib
import secrets
from collections import defaultdict
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from apps.accounts.api_schema import (
    AccountsErrorSerializer,
    AccountsLocalChangedSerializer,
    AccountsLocalChangeSerializer,
    AccountsLocalListSerializer,
)
from apps.hosts.models import Host, HostAccount
from apps.localadmin.models import (
    DEFAULT_LINUX_ACCOUNT,
    DEFAULT_WINDOWS_ACCOUNT,
    LocalAdminPolicy,
    LocalAdminSecret,
)
from apps.localadmin.rotation import policies_for
from apps.remote.models import os_family
from apps.sshkeys.models import SshKeyPlacement, SshKeySet
from apps.tasks.models import Task
from apps.tasks.refusals import refused_actions
from vigil import hooks, scoping


def _scoped_accounts(user):
    return scoping.filter_by_site(
        HostAccount.objects.select_related("host").exclude(host__status="rejected"),
        user, path="host__", app="inventory")


def _key_fingerprint(raw) -> str | None:
    """Fingerprint a plain public key without retaining the key itself."""
    if not isinstance(raw, str):
        return None
    parts = raw.split()
    for index in range(len(parts) - 1):
        kind = parts[index]
        if not (kind.startswith(("ssh-", "ecdsa-", "sk-"))):
            continue
        try:
            blob = base64.b64decode(parts[index + 1] + "=" * (-len(parts[index + 1]) % 4),
                                    validate=True)
        except (ValueError, TypeError):
            continue
        if blob:
            digest = hashlib.sha256(blob).digest()
            return "SHA256:" + base64.b64encode(digest).rstrip(b"=").decode("ascii")
    return None


def _managed_keys(host_ids):
    """Map (host, user, fingerprint) to the Vigil key-set names placed there."""
    placements = list(SshKeyPlacement.objects.filter(host_id__in=host_ids))
    sets = {str(item.pk): item for item in SshKeySet.objects.filter(
        pk__in={placement.set_id for placement in placements})}
    found = defaultdict(set)
    for placement in placements:
        key_set = sets.get(str(placement.set_id))
        if key_set is None:
            continue
        for raw in key_set.keys:
            fingerprint = _key_fingerprint(raw)
            if fingerprint:
                found[(placement.host_id, placement.user, fingerprint)].add(key_set.name)
    return found


def _managed_accounts(hosts):
    """Accounts with a local-admin policy or a non-previous sealed secret."""
    host_ids = [host.pk for host in hosts]
    managed = defaultdict(set)
    secrets_rows = LocalAdminSecret.objects.filter(host_id__in=host_ids).exclude(state="previous")
    for row in secrets_rows.values_list("host_id", "account"):
        managed[row[0]].add(row[1])
    policies = list(LocalAdminPolicy.objects.filter(enabled=True))
    for host in hosts:
        managed[host.pk].update(policies_for(host, policies))
    return managed


def _protected_accounts(host, managed) -> set[str]:
    # The defaults are protected even before the first password is written;
    # custom policy/secret accounts are protected as well.
    return {DEFAULT_LINUX_ACCOUNT, DEFAULT_WINDOWS_ACCOUNT, *managed.get(host.pk, set())}


def managed_admin_names(host) -> list[str]:
    """The accounts on *host* no task may disable or delete, for the agent to check."""
    return sorted(_protected_accounts(host, _managed_accounts([host])))


def _is_protected(row, protected) -> bool:
    names = {name.casefold() for name in protected.get(row.host_id, set())}
    return row.uid == "0" or row.name.casefold() == "root" or row.name.casefold() in names


def _key_rows(row, managed_keys, show_sets):
    raw = row.keys
    if isinstance(raw, dict):
        items = raw.get("items") if isinstance(raw.get("items"), list) else []
        unreadable = raw.get("unreadable") is True
    else:
        items = raw if isinstance(raw, list) else []
        unreadable = False
    result = []
    # Key sets are for admins of the host's site, as on the Credentials page.
    for key in items:
        if not isinstance(key, dict):
            continue
        fingerprint = key.get("fingerprint")
        names = managed_keys.get((row.host_id, row.name, fingerprint), set())
        result.append({
            "fingerprint": fingerprint,
            "comment": key.get("comment", ""),
            "managed": bool(names),
            "set_names": sorted(names) if show_sets else [],
        })
    return result, unreadable


def _can_delete(host) -> bool:
    return os_family(host.os) in ("linux", "windows")


def _host_row(row, user, managed, protected, managed_keys):
    host = row.host
    can_manage = is_admin_of(user, host)
    keys, unreadable = _key_rows(row, managed_keys, can_manage)
    return {
        "host": str(host.pk),
        "hostname": host.hostname,
        "system": os_family(host.os),
        "name": row.name,
        "uid": row.uid,
        "admin": row.admin,
        "disabled": row.disabled,
        "shell": row.shell,
        "last_login": row.last_login.isoformat() if row.last_login else None,
        "keys": keys,
        "keys_unreadable": unreadable,
        "managed": row.name in managed.get(host.pk, set()),
        "protected": _is_protected(row, protected),
        "can_manage": can_manage,
        "can_delete": can_manage and _can_delete(host),
    }


@extend_schema(parameters=[
    OpenApiParameter("q", str, description="Account name or host hostname substring."),
    OpenApiParameter("admin", str, enum=["1"], description="Only administrator rows."),
], responses={200: AccountsLocalListSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("inventory")
def local_accounts(request):
    """Group visible account rows by name, with only visible hosts attached."""
    rows = list(_scoped_accounts(request.user).order_by("name", "host__hostname"))
    hosts = [row.host for row in rows]
    scoping.prime_site_ids(hosts)
    managed = _managed_accounts(hosts)
    protected = {host.pk: _protected_accounts(host, managed) for host in hosts}
    managed_keys = _managed_keys({row.host_id for row in rows})
    query = request.query_params.get("q", "").strip().lower()
    admins_only = request.query_params.get("admin") == "1"
    groups = {}
    for row in rows:
        if admins_only and not row.admin:
            continue
        if query and query not in row.name.lower() and query not in row.host.hostname.lower():
            continue
        group = groups.setdefault(row.name, {"name": row.name, "admin": False, "hosts": []})
        group["admin"] = group["admin"] or row.admin
        group["hosts"].append(_host_row(row, request.user, managed, protected, managed_keys))
    results = sorted(groups.values(), key=lambda group: group["name"].lower())
    return Response({"count": len(results), "results": results})


LIVE_TASKS = (Task.State.BLOCKED, Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING)


#: A report is put together a little before it arrives, so a change that finished
#: this shortly before one may not be in it.
REPORT_MARGIN = timedelta(minutes=10)


def _leaving(rows) -> dict:
    """The accounts that are being turned off or deleted, or were and the machine has
    not reported since, by host. *rows* are the accounts of the hosts in question."""
    reported = {row.host_id: row.reported_at for row in rows}
    tasks = Task.objects.filter(host_id__in=reported, action__in=("set_user_disabled", "delete_user"))
    found = defaultdict(set)
    for task in tasks.filter(state=Task.State.COMPLETED).order_by("completed_at"):
        if task.completed_at is None or task.completed_at < reported[task.host_id] - REPORT_MARGIN:
            continue
        name = task.params.get("username")
        if task.action == "delete_user":
            found[task.host_id].add((name, "deleted"))
        elif task.params.get("disabled"):
            found[task.host_id].add((name, "off"))
        else:
            found[task.host_id].discard((name, "off"))
    # Turning one on counts once it is done, turning one off from the start.
    for task in tasks.filter(state__in=LIVE_TASKS):
        if task.action == "delete_user" or task.params.get("disabled"):
            found[task.host_id].add((task.params.get("username"), "off"))
    return defaultdict(set, {host: {name for name, _why in names} for host, names in found.items()})


def _can_be_used(row) -> bool:
    """Can an admin sign in with this account? Most systems lock root's password, which
    the report does not show, so root counts only where an SSH key opens it. The admin
    account Vigil looks after counts like any other: Vigil knows its password."""
    if row.uid == "0" or row.name.casefold() == "root":
        keys = row.keys.get("items") if isinstance(row.keys, dict) else row.keys
        return row.disabled is False and bool(keys)
    return row.disabled is not True


def _why_not(row, action, protected) -> str:
    """Why this account may not be changed so, or an empty string."""
    if _is_protected(row, protected):
        return "Vigil keeps root and the admin account it looks after"
    if action == "delete" and not _can_delete(row.host):
        return "accounts can't be deleted on this system; turn it off instead"
    needed = "delete_user" if action == "delete" else "set_user_disabled"
    if refused_actions(row.host, {needed}):
        return f"this machine's agent does not allow {needed}"
    return ""


def _split(user, action, wanted):
    """The (host, name) pairs in *wanted* as the rows to change and the ones to skip.

    A machine never loses its last admin that can still sign in: then all of its
    admins in *wanted* are skipped."""
    host_ids = {host_id for host_id, _name in wanted}
    rows = [row for row in _scoped_accounts(user).filter(host_id__in=host_ids)
            if is_admin_of(user, row.host)]
    hosts = list({row.host_id: row.host for row in rows}.values())
    managed = _managed_accounts(hosts)
    protected = {host.pk: _protected_accounts(host, managed) for host in hosts}

    change, skipped = [], []
    for row in rows:
        if (row.host_id, row.name) in wanted:
            why = _why_not(row, action, protected)
            skipped.append((row, why)) if why else change.append(row)
    if action != "enable":
        going = _leaving(rows)
        for row in change:
            going[row.host_id].add(row.name)
        keep = {row.host_id for row in rows
                if row.admin and _can_be_used(row) and row.name not in going[row.host_id]}
        last = [row for row in change if row.admin and row.host_id not in keep]
        skipped += [(row, "it would leave this machine without an admin") for row in last]
        change = [row for row in change if row not in last]
    return change, skipped, protected


@extend_schema(request=AccountsLocalChangeSerializer, responses={
    202: AccountsLocalChangedSerializer, 401: AccountsErrorSerializer,
    403: AccountsErrorSerializer, 409: AccountsLocalChangedSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def change_local_accounts(request):
    """Turn accounts off or on, or delete them, on any number of hosts with one code.

    What cannot be done is left out and named in ``skipped``; an account the caller
    may not see or change is left out without a word about it."""
    body = AccountsLocalChangeSerializer(data=request.data)
    body.is_valid(raise_exception=True)
    action = body.validated_data["action"]
    wanted = {(one["host"], one["name"]) for one in body.validated_data["accounts"]}
    change, skipped, protected = _split(request.user, action, wanted)
    if not change:
        return Response({"queued": 0, "skipped": _left_out(skipped),
                         "error": "None of these accounts can be changed."},
                        status=status.HTTP_409_CONFLICT)

    from apps.accounts.totp import require_totp_confirmation
    if error := require_totp_confirmation(request.user, request.data):
        return Response({"error": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)

    queued, skipped = change_accounts(request.user, action, wanted)
    return Response({"queued": queued, "skipped": skipped}, status=status.HTTP_202_ACCEPTED)


def change_accounts(user, action, wanted) -> tuple[int, list[dict]]:
    """Change the (host id, name) pairs in *wanted*, as far as *user* may. Returns how
    many are on their way, and the ones left out with the reason."""
    # Decided with the machines locked, so two requests at once cannot each leave
    # the other's account as the last admin.
    with transaction.atomic():
        list(Host.objects.select_for_update().filter(
            pk__in={host_id for host_id, _name in wanted}).order_by("pk").values_list("pk", flat=True))
        change, skipped, protected = _split(user, action, wanted)
        queued = [(row, _queue(row, action, user, protected[row.host_id])) for row in change]
    for row, task in queued:
        hooks.emit("local_account_changed", host=row.host, user=user, task=task,
                   account=row.name, action=action)
    return len(queued), _left_out(skipped)


def _left_out(skipped) -> list[dict]:
    return [{"host": str(row.host_id), "hostname": row.host.hostname, "name": row.name, "reason": why}
            for row, why in skipped]


def _queue(row, action, user, protected) -> Task:
    params = {"username": row.name}
    if action != "delete":
        params["disabled"] = action == "disable"
    # The agent checks this list as well as its own defaults.
    params["managed_admins"] = sorted(protected)
    return Task.objects.create(
        host=row.host, requested_by=user,
        action="delete_user" if action == "delete" else "set_user_disabled",
        step_label=f"account: {action} {row.name}"[:120], params=params,
        risk_level=Task.RiskLevel.HIGH, state=Task.State.PENDING,
        nonce=secrets.token_hex(32))
