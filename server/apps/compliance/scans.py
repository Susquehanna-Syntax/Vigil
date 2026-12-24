"""The reads the Compliance page, its CSV export and its sheet all share.

``latest_scans`` answers "what is each host's current compliance position",
which the fleet endpoint, the CSV and the printable summary all need; keeping
one newest-finished-scan-per-host rule here is what stops an export disagreeing
with the page it exported from.

Exception counting deliberately stays out of this module: what a *report* means
by "currently excepted" differs from what a finished scan recorded. A scan's
``excepted_count`` is a fact about the past — what was excused when the agent
reported — while an export lists the exceptions in force now, because one
granted yesterday already changes what the host has to fix even though nobody
re-scanned it.
"""

from __future__ import annotations

from django.db.models import Q
from django.utils.timezone import now

#: Failed rules a report reads per host: the point is what to fix first, and a
#: STIG profile fails more than anyone works through at once. The sheet prints
#: the first three of these; the page lists all of them.
TOP_RULES = 10

#: Hosts one report covers. Beyond that the page's own note about the rest is
#: the answer; a printable sheet with two thousand rows is not a summary.
MAX_REPORT_HOSTS = 500

#: What the report calls the group of hosts when the install has no sites. The
#: Business sites app is optional, and a source checkout still has to print
#: something honest over its one group.
SITELESS_NAME = "This install"


def latest_scans(hosts=None):
    """``{host_id: ComplianceScan}`` — each host's newest finished scan.

    *hosts* narrows the hosts considered and need not be a queryset. A host with
    no finished scan is simply absent, because an unbenchmarked machine has no
    compliance position to report rather than a perfect one. An in-flight scan
    never appears here either: it has no score yet, and showing a host as
    "scanning…" belongs to the page, not to a fact table.
    """
    from .models import ComplianceScan

    qs = ComplianceScan.objects.select_related("host", "profile")
    if hosts is not None:
        qs = qs.filter(host__in=hosts)
    latest: dict = {}
    for scan in qs.order_by("-finished_at", "-started_at").iterator():
        key = str(scan.host_id)
        if key not in latest:
            latest[key] = scan
    return latest


def top_failed_rules(scan, limit: int = TOP_RULES):
    """This scan's failing rules, worst severity first, as plain dicts.

    Ranked in SQL rather than alphabetically — ``high`` must not sort below
    ``low``, the same trap :func:`apps.compliance.views._failed_rules` annotates
    around. Dicts and not model rows because everything downstream of a report is
    JSON or CSV: the export envelope, one line of the printed sheet per rule, the
    first failing rule id on a CSV line. None of those should have to learn what
    an ORM row is in order to be written out.
    """
    from django.db.models import Case, IntegerField, Value, When

    from .models import ComplianceResult

    ranked = (ComplianceResult.objects.filter(scan=scan, result="fail")
              .annotate(_rank=Case(
                  When(severity="high", then=Value(0)),
                  When(severity="medium", then=Value(1)),
                  When(severity="low", then=Value(2)),
                  When(severity="info", then=Value(3)),
                  default=Value(4), output_field=IntegerField()))
              .order_by("_rank", "rule_id")[:limit])
    return [{"rule_id": row.rule_id, "title": row.title, "severity": row.severity}
            for row in ranked]


def site_names(hosts):
    """``{host_id: site name}`` for *hosts*, one name per host at most.

    Sites are what the printed sheet groups hosts under — a fleet's
    **administrative boundaries**, as docs/EDITIONS.md defines them. The name of
    a site cannot tell a reader anything they were not already shown:
    :func:`apps.compliance.reports.report_data` calls this only with hosts its own
    scoped query let through, and hands back nothing but the word that goes over
    each group on the page.

    A source install without that app has no table to ask, and every host falls
    back to :data:`SITELESS_NAME` at the call site. Hosts assigned to the Global
    site keep that site's own name: an operator reads the same word in the header
    switcher, and a second name for one thing is how reports get argued about.
    """
    from vigil import scoping

    ids = [host.pk for host in hosts]
    if not ids:
        return {}
    sites = scoping.sites_for_hosts(ids)
    return {str(hid): getattr(site, "name", "") or SITELESS_NAME
            for hid, site in sites.items()}


def exception_rows(host_ids=None):
    """Active exceptions as serialisable rows, latest expiry first.

    A host-scoped row is kept when its host is one of *host_ids*; pass nothing to
    take every active row. Tag-scoped rows survive both readings, because on a
    report they sit under no site heading — an exception excusing "every build
    box" belongs to no single site, and filing it under the one host that happens
    to be listed first would claim reach it does not have.

    Expired grants are absent from both readings: they cover nothing now, and a
    report that listed them would read as an accepted risk that has since come
    back. The Compliance page does show them, marked expired — there, a rule that
    quietly stopped being excused otherwise reads as a fresh regression.
    """
    from .models import ComplianceException

    qs = (ComplianceException.objects.active(now())
          .select_related("host", "created_by").order_by("-expires_at"))
    from apps.compliance.views import _exception_row

    if host_ids is None:
        return [_exception_row(exc) for exc in qs[:500]]
    ids = [str(h) for h in host_ids]
    if not ids:
        return []
    # A tag-scoped row is kept when one of these hosts carries one of its tags:
    # it then excuses something on this report, and a reader who cannot see
    # any host it reaches has no business reading its reason.
    from apps.hosts.models import Host

    visible_tags = set()
    for tags in Host.objects.filter(pk__in=ids).values_list("tags", flat=True):
        visible_tags.update(tags or [])
    rows = []
    for exc in qs.filter(Q(host_id__in=ids) | Q(host__isnull=True))[:500]:
        if exc.host_id is None and not visible_tags.intersection(exc.tags or []):
            continue
        rows.append(_exception_row(exc))
    return rows


def score_rows(hosts):
    """One row per *scanned* host: the fleet page, the CSV and the sheet alike.

    Worst score first — the order a report is read in — and unscanned hosts
    absent, so ``host_count - len(rows)`` is the honest "and N nobody has
    benchmarked".
    """
    from .models import host_os

    hosts = list(hosts)
    scans = latest_scans(hosts)
    names = site_names([row.host for row in scans.values()])
    rows = []
    for scan in scans.values():
        counts = scan.counts or {}
        host = scan.host
        rows.append({
            "host_id": str(host.pk),
            "hostname": host.hostname,
            "os": host_os(host),
            "site": names.get(str(host.pk), ""),
            "profile": scan.profile.name if scan.profile_id else "",
            "profile_ref": scan.profile_ref,
            "score": scan.score,
            "failed": int(counts.get("fail", 0)),
            "passed": int(counts.get("pass", 0)),
            "counts": counts,
            "excepted_count": scan.excepted_count,
            "omitted_rules": scan.omitted_rules,
            "scanned_at": (scan.finished_at.isoformat() if scan.finished_at else None),
            "top_rules": top_failed_rules(scan),
        })
    # The worst score first; hosts without a score at the end.
    rows.sort(key=lambda r: (r["score"] is None, r["score"] or 0.0, r["hostname"]))
    return rows
