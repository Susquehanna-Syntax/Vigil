"""Fleet local-account inventory and the page's guarded account actions."""
from __future__ import annotations

import base64
import hashlib
import secrets
from collections import defaultdict

from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from apps.accounts.api_schema import (
    AccountsErrorSerializer,
    AccountsLocalActionSerializer,
    AccountsLocalListSerializer,
)
from apps.hosts.models import HostAccount
from apps.localadmin.models import (
    DEFAULT_LINUX_ACCOUNT,
    DEFAULT_WINDOWS_ACCOUNT,
    LocalAdminPolicy,
    LocalAdminSecret,
)
from apps.localadmin.rotation import policy_for
from apps.remote.models import os_family
from apps.sshkeys.models import SshKeyPlacement, SshKeySet
from apps.tasks.models import Task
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
        policy = policy_for(host, policies)
        if policy is not None:
            managed[host.pk].add(policy.account_for(host))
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


def _account_action(request, host_id, username, action):
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    if not is_admin_of(request.user, host):
        return Response({"error": "Administrator access required."}, status=status.HTTP_403_FORBIDDEN)
    managed = _managed_accounts([host])
    protected = _protected_accounts(host, managed)
    protected_names = {name.casefold() for name in protected}
    if username.casefold() == "root" or username.casefold() in protected_names:
        return Response({"error": "root, uid 0, and Vigil-managed admins cannot be changed"},
                        status=status.HTTP_409_CONFLICT)
    row = HostAccount.objects.filter(host=host, name=username).first()
    if row is None:
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    if row.uid == "0":
        return Response({"error": "root, uid 0, and Vigil-managed admins cannot be changed"},
                        status=status.HTTP_409_CONFLICT)

    if action == "delete" and not _can_delete(host):
        return Response({"error": "Accounts can't be deleted on this host's system. Disable it instead."},
                        status=status.HTTP_409_CONFLICT)

    from apps.accounts.totp import require_totp_confirmation
    if error := require_totp_confirmation(request.user, request.data):
        return Response({"error": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)

    if action == "delete":
        task_action = "delete_user"
        params = {"username": username}
    else:
        task_action = "set_user_disabled"
        params = {"username": username, "disabled": action == "disable"}
    # The agent checks this list as well as its own defaults. It is account
    # metadata, not a credential, and keeps a custom policy account protected
    # even if a task is forged by somebody other than the dashboard.
    params["managed_admins"] = sorted(protected)
    task = Task.objects.create(
        host=host, requested_by=request.user, action=task_action,
        step_label=f"account: {action} {username}"[:120], params=params,
        risk_level=Task.RiskLevel.HIGH, state=Task.State.PENDING,
        nonce=secrets.token_hex(32))
    hooks.emit("local_account_changed", host=host, user=request.user, task=task,
               account=username, action=action)
    return Response({"task": str(task.pk)}, status=status.HTTP_202_ACCEPTED)


@extend_schema(request=None, responses={
    202: AccountsLocalActionSerializer, 400: AccountsErrorSerializer,
    401: AccountsErrorSerializer, 403: AccountsErrorSerializer,
    404: AccountsErrorSerializer, 409: AccountsErrorSerializer,
})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def local_account_disable(request, host_id, username):
    return _account_action(request, host_id, username, "disable")


@extend_schema(request=None, responses={
    202: AccountsLocalActionSerializer, 400: AccountsErrorSerializer,
    401: AccountsErrorSerializer, 403: AccountsErrorSerializer,
    404: AccountsErrorSerializer, 409: AccountsErrorSerializer,
})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def local_account_enable(request, host_id, username):
    return _account_action(request, host_id, username, "enable")


@extend_schema(request=None, responses={
    202: AccountsLocalActionSerializer, 400: AccountsErrorSerializer,
    401: AccountsErrorSerializer, 403: AccountsErrorSerializer,
    404: AccountsErrorSerializer, 409: AccountsErrorSerializer,
})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def local_account_delete(request, host_id, username):
    return _account_action(request, host_id, username, "delete")
