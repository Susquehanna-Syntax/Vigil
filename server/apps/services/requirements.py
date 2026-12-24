"""Which requirements a host covers, and which hosts a requirement covers.

The tag-and-site shape is copied from ``apps.policies.drift.policy_hosts``: an
empty ``target_tags`` is every host in the scope, and a ``site_id`` narrows to
that site. The API stores the global site as null, which is every host. Issue #96's
generic scope helper is not merged yet, so the matching lives here — in one
place — until it is.
"""

from .models import ServiceRequirement


def _target_tags(req) -> set[str]:
    return {str(t).lower() for t in (req.target_tags or []) if str(t).strip()}


def _site_matches(req, host) -> bool:
    """Does the requirement's site include *host*? One pinned to a site that
    no longer exists matches nothing."""
    from vigil.scoping import site_id_of

    return req.site_id is None or req.site_id == site_id_of(host)


def requirements_for_host(host) -> list[ServiceRequirement]:
    """Enabled requirements this host matches, for its check-in response.

    Order-stable enough for the caller to sort the names; the DB scope
    (system view during check-in, system job in the evaluator) returns every
    site's requirements, and this narrows by tag and site in Python.
    """
    host_tags = {str(t).lower() for t in (host.tags or []) if str(t).strip()}
    out = []
    for req in ServiceRequirement.objects.filter(enabled=True):
        tags = _target_tags(req)
        if tags and not (tags & host_tags):
            continue
        if not _site_matches(req, host):
            continue
        out.append(req)
    return out


def requirement_hosts(req):
    """Hosts a requirement's tag-and-site scope covers.

    Every approved host, narrowed by tag and site the way ``policy_hosts``
    does. Monitor-mode hosts count, unlike in a policy: watching a service
    changes nothing on the host. The evaluator layers
    ONLINE, non-maintenance and feature-advertising on top; the admin API uses it
    to list in-scope hosts and whether each supports the feature.
    """
    from apps.hosts.models import Host

    qs = (Host.objects.exclude(status=Host.Status.PENDING)
          .exclude(status=Host.Status.REJECTED))
    tags = _target_tags(req)
    if tags:
        qs = qs.filter(tag_rows__key__in=list(tags))
    if req.site_id:
        from vigil.scoping import _sites_models

        sites = _sites_models()
        site = sites.Site.objects.filter(pk=req.site_id).first() if sites else None
        if site is None:
            return qs.none()
        qs = qs.filter(site_assignment__site_id=site.pk)
    return qs.distinct().order_by("hostname")
