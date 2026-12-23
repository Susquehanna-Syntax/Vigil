"""The names somebody can pick for a field that means a thing in Vigil, such as a
backup or a baseline, so that nobody has to remember how it was spelled.

Only things of machines and sites this person is an admin of: the steps that take
these names ask for the same.
"""

from __future__ import annotations

from apps.accounts.permissions import is_admin_of
from vigil import scoping


def _backups(hosts, _user):
    from apps.stacks.models import VolumeBackupPolicy

    plans = VolumeBackupPolicy.objects.filter(host__in=hosts).select_related("host", "stack")
    return [plan.label for plan in plans]


def _accounts(hosts, _user):
    from apps.localadmin.models import LocalAdminPolicy
    from apps.localadmin.rotation import policies_for

    policies = list(LocalAdminPolicy.objects.filter(enabled=True))
    return [name for host in hosts if host.agent_allow_local_admin
            for name, policy in policies_for(host, policies).items() if not policy.same_everywhere]


def _baselines(_hosts, user):
    from apps.baselines.models import Baseline

    seen = scoping.filter_by_site_field(Baseline.objects.filter(enabled=True), user)
    return [baseline.name for baseline in seen if not scoping.write_denied(user, baseline)]


#: By (action, field).
_NAMES = {
    ("run_backup", "backup"): _backups,
    ("restore_backup", "backup"): _backups,
    ("rotate_password", "account"): _accounts,
    ("check_baseline", "baseline"): _baselines,
    ("fix_baseline", "baseline"): _baselines,
    ("wake_host", "host"): lambda hosts, _user: [host.hostname for host in hosts],
}


def with_names(cards: list[dict], user) -> list[dict]:
    """*cards*, where a field gets the names it can have. One without any stays a
    field to type in."""
    from apps.hosts.models import Host

    hosts = scoping.prime_site_ids(scoping.filter_by_site(Host.objects.all(), user))
    hosts = [host for host in hosts if is_admin_of(user, host)]
    found = {find: sorted(set(find(hosts, user)), key=str.casefold) for find in set(_NAMES.values())}

    def filled(action, field):
        names = found.get(_NAMES.get((action, field["name"])))
        return {**field, "kind": "name", "choices": names} if names else field

    return [{**card, "form": [filled(card["action"], field) for field in card["form"]]} for card in cards]
