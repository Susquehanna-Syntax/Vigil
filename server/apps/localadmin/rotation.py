"""Choosing, sending and settling local admin passwords.

The password is never in a task's stored params, only the id of its sealed row is.
``wire_params`` opens it into the signed copy sent to the host, at that moment.
"""

from __future__ import annotations

import secrets
import string
from collections import Counter
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from apps.tasks.models import Task

from .models import LocalAdminPolicy, LocalAdminSecret

ACTION = "local_admin_rotate"
FEATURE = "local_admin"

#: A password somebody has seen is replaced this soon.
AFTER_REVEAL = timedelta(hours=8)
#: How long a host that could not be changed is left before the next try.
RETRY_AFTER = timedelta(hours=24)
#: Tries without a success before the schedule leaves the host to a person.
MAX_TRIES = 5
#: Replaced passwords kept per account of a host.
KEEP_PREVIOUS = 3

#: No quotes, spaces or colons, and nothing easily misread (0/O, 1/l/I): people
#: type these at a login screen. The agent checks for the same characters.
_LETTERS = "".join(c for c in string.ascii_letters + string.digits if c not in "0O1lI")
_SYMBOLS = "!#%+=@_-"

State = LocalAdminSecret.State


class RotationRefused(ValueError):
    """Why this host's password cannot be changed now, in words for the user."""


def new_password(length: int) -> str:
    """A random password with a lower- and an upper-case letter, a digit and a
    symbol, as Windows' password policy asks."""
    alphabet = _LETTERS + _SYMBOLS
    while True:
        word = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in word) and any(c.isupper() for c in word)
                and any(c.isdigit() for c in word) and any(c in _SYMBOLS for c in word)):
            return word


def policies_for(host, policies=None) -> dict[str, LocalAdminPolicy]:
    """The accounts of *host* that are looked after, each with its policy."""
    if policies is None:
        policies = LocalAdminPolicy.objects.filter(enabled=True)
    found = {}
    taken = set()       # lower case: Windows does not tell Admin from admin
    for policy in policies:
        account = policy.account_for(host)
        if account and account.lower() not in taken and policy.covers(host):
            taken.add(account.lower())
            found[account] = policy
    return found


def refusal(host) -> str:
    """Why the agent on *host* would not do it, or an empty string."""
    if host.status in (Host.Status.PENDING, Host.Status.REJECTED):
        return "this host is not approved"
    if FEATURE not in (host.agent_features or []):
        return "needs agent 2027.1 on Windows or Linux"
    if not host.agent_allow_local_admin:
        return "this host's agent has not opted in: set allow_local_admin: true in its agent.yml"
    if host.mode == Host.Mode.MONITOR:
        return "this host's agent only monitors"
    return ""


def settle(host) -> None:
    """Bring this host's passwords in line with how their tasks ended.

    Read from the task instead of being told, so an expiry, a cancelled task or a
    result that arrives a day late all come out right.
    """
    with transaction.atomic():
        Host.objects.select_for_update().filter(pk=host.pk).first()
        waiting = (host.local_admin_secrets.filter(state__in=(State.PENDING, State.UNCONFIRMED))
                   .select_related("task").order_by("created_at", "pk"))
        for secret in waiting:
            _settle_one(host, secret)
        kept = Counter()
        for old in host.local_admin_secrets.filter(state=State.PREVIOUS):
            kept[old.account.lower()] += 1
            if kept[old.account.lower()] > KEEP_PREVIOUS:
                old.delete()


def _settle_one(host, secret) -> None:
    task = secret.task
    if task is not None and task.state in (Task.State.BLOCKED, Task.State.PENDING,
                                           Task.State.DISPATCHED, Task.State.EXECUTING):
        return
    if task is not None and task.state == Task.State.COMPLETED:
        _make_current(host, secret)
    elif task is not None and task.dispatched_at is None:
        secret.delete()     # the host never saw it
    elif secret.state != State.UNCONFIRMED:
        secret.state = State.UNCONFIRMED
        secret.save(update_fields=["state"])


def _make_current(host, secret) -> None:
    # The host said this one works, so nothing sent before it is in use. (That also
    # settles an earlier one for good: a late answer about it changes nothing.)
    (host.local_admin_secrets.filter(state__in=(State.CURRENT, State.UNCONFIRMED),
                                     account__iexact=secret.account)
     .exclude(pk=secret.pk).filter(created_at__lte=secret.created_at)
     .update(state=State.PREVIOUS, rotation_due=None))
    set_at = secret.task.completed_at or now()
    policy = secret.policy
    secret.state = State.CURRENT
    secret.set_at = set_at
    secret.rotation_due = set_at + timedelta(days=policy.rotate_days if policy else 30)
    if policy and policy.same_everywhere and policy.shared_until:
        secret.rotation_due = policy.shared_until
    if secret.revealed_at and (policy is None or policy.change_after_reveal):
        secret.rotation_due = min(secret.rotation_due, secret.revealed_at + AFTER_REVEAL)
    if policy and policy.proven_at is None:
        LocalAdminPolicy.objects.filter(pk=policy.pk).update(proven_at=now())
    secret.save(update_fields=["state", "set_at", "rotation_due"])


def rotate(host, policy, requested_by=None) -> Task:
    """Queue a new password for the account of *host* that *policy* looks after.
    Raises RotationRefused."""
    settle(host)
    with transaction.atomic():
        host = Host.objects.select_for_update().get(pk=host.pk)
        if why := refusal(host):
            raise RotationRefused(why)
        policy = LocalAdminPolicy.objects.select_for_update().filter(pk=policy.pk, enabled=True).first()
        account = policy.account_for(host) if policy else ""
        if policies_for(host).get(account) != policy or policy is None:
            raise RotationRefused("no local admin policy covers this account")
        if host.local_admin_secrets.filter(state=State.PENDING, account__iexact=account).exists():
            raise RotationRefused("a new password is already on its way to this host")
        secret = LocalAdminSecret(host=host, account=account, policy=policy, shared=policy.same_everywhere)
        secret.set_password(_shared(policy) if policy.same_everywhere else new_password(policy.length))
        secret.save()
        secret.task = Task.objects.create(
            host=host, requested_by=requested_by, action=ACTION,
            step_label="local admin: new password",
            params={"account": account, "create_if_missing": policy.create_if_missing,
                    "secret_id": secret.pk},
            risk_level=Task.RiskLevel.STANDARD, state=Task.State.PENDING,
            nonce=secrets.token_hex(32))
        secret.save(update_fields=["task"])
    return secret.task


def _shared(policy) -> str:
    """The password all machines of *policy* have, a new one once its time is up.
    The caller holds the policy's row."""
    if policy.shared_password is None or policy.shared_until is None or policy.shared_until <= now():
        policy.shared_password = encrypt_secret(new_password(policy.length))
        policy.shared_since = now()
        policy.shared_until = policy.shared_since + timedelta(days=policy.rotate_days)
        policy.save(update_fields=["shared_password", "shared_since", "shared_until"])
    return decrypt_secret(bytes(policy.shared_password))


def seen(secret, user) -> None:
    """Note that *user* was shown this password, and put it up for replacement."""
    secret.revealed_at, secret.revealed_by = now(), user
    soon = secret.revealed_at + AFTER_REVEAL
    policy = secret.policy
    replace = policy is None or policy.change_after_reveal
    if replace and secret.state == State.CURRENT:
        secret.rotation_due = min(secret.rotation_due or soon, soon)
    secret.save(update_fields=["revealed_at", "revealed_by", "rotation_due"])
    if replace and policy and policy.same_everywhere and secret.state != State.PREVIOUS:
        # Seen on one machine is seen on all of them.
        end_shared(policy, soon)


def end_shared(policy, when) -> None:
    """Have the password that the machines of *policy* share replaced by *when*."""
    LocalAdminPolicy.objects.filter(pk=policy.pk, shared_until__gt=when).update(shared_until=when)
    policy.secrets.filter(state=State.CURRENT, rotation_due__gt=when).update(rotation_due=when)


def rotate_all(policy, hosts, requested_by=None) -> int:
    """Queue a new password now on every machine of *policy* that takes one, or on
    a single one while no machine has confirmed any. Returns how many were queued."""
    if policy.same_everywhere:
        end_shared(policy, now())
    ready = [h for h in hosts if not refusal(h) and policy in policies_for(h).values()]
    # The one to try first: somewhere that answers, and that has not just failed.
    failed = set(policy.secrets.filter(state=State.UNCONFIRMED).values_list("host_id", flat=True))
    ready.sort(key=lambda h: (h.status != Host.Status.ONLINE, h.pk in failed))
    queued = 0
    for host in ready:
        try:
            rotate(host, policy, requested_by)
        except RotationRefused:
            continue
        queued += 1
        if policy.proven_at is None:
            break
    return queued


def held(policy) -> bool:
    """Whether the schedule waits: no machine has confirmed a password yet, and the
    one that was tried has not answered or has failed."""
    return policy.proven_at is None and policy.secrets.filter(
        state__in=(State.PENDING, State.UNCONFIRMED)).exists()


def wire_params(task, host) -> dict:
    """The params *task* is signed and sent with. The password goes only with the
    task it was made for, to a host whose agent still allows it."""
    params = {k: v for k, v in (task.params or {}).items() if k != "secret_id"}
    secret = LocalAdminSecret.objects.filter(task=task, host=host, state=State.PENDING).first()
    if secret is not None and host.agent_allow_local_admin:
        params["password"] = secret.get_password()
    return params


def scrub(task, output, steps):
    """A result without the password, should a system tool have repeated it."""
    secret = LocalAdminSecret.objects.filter(task=task).first()
    if secret is None:
        return output, steps
    from apps.escrow.ingest import redact_deep

    word = [secret.get_password()]
    return redact_deep(output or "", word), redact_deep(steps, word)


def due(host, account, policy) -> bool:
    """Whether the schedule should change the password of *account* on *host* now."""
    passwords = [s for s in host.local_admin_secrets.all() if s.account.lower() == account.lower()]
    if any(s.state == State.PENDING for s in passwords):
        return False
    failed = [s for s in passwords if s.state == State.UNCONFIRMED]
    if failed:
        # Newest first. Each try leaves a password that may be the one in use, so
        # they are kept, and the schedule stops after a few until someone looks.
        if failed[0].shared and not policy.same_everywhere:
            return True
        return len(failed) < MAX_TRIES and failed[0].created_at <= now() - RETRY_AFTER
    current = next((s for s in passwords if s.state == State.CURRENT), None)
    if current is None or current.rotation_due is None or current.rotation_due <= now():
        return True
    if current.shared and not policy.same_everywhere:
        return True     # it still opens other machines
    if policy.same_everywhere:
        # The shared one is due, or this machine still has its own or an earlier one.
        return (policy.shared_until is None or policy.shared_until <= now()
                or current.policy_id != policy.pk or current.created_at < policy.shared_since)
    return False
