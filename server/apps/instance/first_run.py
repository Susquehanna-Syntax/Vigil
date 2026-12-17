"""The four first-run checklist steps, each one a small state probe.

The checklist is deliberately thin: every step reads state the install already
has (or the two SetupChecklist columns), and the API tells the dashboard what is
open so an admin can finish setup without leaving the page.
"""

from __future__ import annotations

from django.conf import settings as django_settings
from django.utils.timezone import now
from django.utils.translation import gettext as _

from apps.alerts.models import NotificationChannel
from apps.hosts.models import Host

from .models import SetupChecklist


def _origin(request) -> str:
    scheme = "https" if request.is_secure() else "http"
    return f"{scheme}://{request.get_host()}"


def public_url(request, checklist: SetupChecklist) -> bool:
    return bool(getattr(django_settings, "VIGIL_PUBLIC_URL", ""))


def first_host(request, checklist: SetupChecklist) -> bool:
    # Approved, not "online right now": a host that goes offline later has
    # still been enrolled.
    return Host.objects.exclude(
        status__in=[Host.Status.PENDING, Host.Status.REJECTED]).exists()


def alert_channel(request, checklist: SetupChecklist) -> bool:
    return NotificationChannel.objects.exists()


def review_rules(request, checklist: SetupChecklist) -> bool:
    return checklist.reviewed_default_rules_at is not None


def status(request) -> list[dict]:
    checklist = SetupChecklist.load()
    configured_public_url = public_url(request, checklist)
    public_url_detail = (
        _("VIGIL_PUBLIC_URL is set. Restart the server after changing the environment.")
        if configured_public_url
        else _("Set VIGIL_PUBLIC_URL in .env, then restart Vigil for the change to apply.")
    )
    return [
        {
            "id": "public_url",
            "label": _("Set the public URL"),
            "done": configured_public_url,
            "href": f"VIGIL_PUBLIC_URL={_origin(request)}",
            "detail": public_url_detail,
        },
        {
            "id": "first_host",
            "label": _("Enroll the first host"),
            "done": first_host(request, checklist),
            "href": "/#settings/agents",
            "detail": _("Install an agent, then approve the host when it asks to join.")
            if not first_host(request, checklist)
            else _("A host is enrolled."),
        },
        {
            "id": "alert_channel",
            "label": _("Add an alert channel"),
            "done": alert_channel(request, checklist),
            "href": "/#settings/notifications",
            "detail": _("Add a webhook or email channel so alerts have somewhere to go.")
            if not alert_channel(request, checklist)
            else _("An alert notification channel is configured."),
        },
        {
            "id": "review_rules",
            "label": _("Review default alert rules"),
            "done": review_rules(request, checklist),
            "href": "/#alerts",
            "detail": _("Check the default alert rules against your fleet, then mark them reviewed.")
            if not review_rules(request, checklist)
            else _("Default alert rules have been reviewed."),
        },
    ]


def payload(request) -> dict:
    checklist = SetupChecklist.load()
    return {
        "dismissed": checklist.dismissed_at is not None,
        "steps": status(request),
    }


def dismiss(request) -> dict:
    checklist = SetupChecklist.load()
    checklist.dismissed_at = now()
    checklist.save(update_fields=["dismissed_at"])
    return payload(request)


def reviewed(request) -> dict:
    checklist = SetupChecklist.load()
    checklist.reviewed_default_rules_at = now()
    checklist.save(update_fields=["reviewed_default_rules_at"])
    return payload(request)


def card_context(request) -> dict | None:
    """The dashboard card, or None for someone who does not own install-wide
    state: the checklist is one row for the whole install."""
    from vigil.scoping import is_instance_admin

    if not is_instance_admin(request.user):
        return None
    checklist = SetupChecklist.load()
    if checklist.dismissed_at is not None:
        return None
    steps = status(request)
    done = sum(1 for step in steps if step["done"])
    if done == len(steps):
        # Finished is finished: deleting a channel next year is not a first run.
        dismiss(request)
        return None
    return {"steps": steps, "done_count": done, "total_count": len(steps)}
