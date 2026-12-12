"""The Compliance page's "Export": CSV rows, the printable summary's data.

Every rendering of this report answers one question — where does this fleet
stand against its benchmarks, and what has someone excused — so they all read
:func:`report_data`, which reads exactly what the page reads
(:mod:`apps.compliance.scans`), through the same per-host scope. The printable
HTML summary (``templates/cis_report.html``) is filled from it too. One fact,
computed once, in three shapes.

Nothing here recomputes a score: the percentage written to the file is the one
the scan stored, so the export cannot drift from the page because two places
divided differently.

The CSV endpoints are plain Django views rather than DRF ones on purpose. A
download link must work for a browser session as well as for an API key's
bearer header (``apps/reports/views.py`` ships ``…/data/<i>.csv`` the same way);
a DRF view would have to pick one of the two auth paths and refuse the other.
Reads still go through the scope helpers, including the widening a
``@scoping.module_view("compliance")`` gives a company-wide grant, which is
applied by hand in :func:`_scoped_hosts`.

A Viewer may take all three: an export moves nothing, it only re-presents
findings the operator can already see on screen.
"""

from __future__ import annotations

from django.utils.timezone import now

from .export import exceptions_csv, hosts_csv
from .scans import (
    MAX_REPORT_HOSTS,
    SITELESS_NAME,
    exception_rows,
    score_rows,
)


def _scoped_hosts(user):
    """The fleet one export covers: this caller's hosts, in name order.

    A company-wide ``compliance:view`` grant widens the read (the same widening
    ``@scoping.module_view("compliance")`` gives the API), because an install
    that made someone its compliance lead means them to report on every site —
    and a reporting view is exactly what the grant was written for. A *write*
    never widens anything: this is only reached from reads.

    Pending hosts are excluded because no agent has answered for one yet; a
    rejected host is excluded because its own history is not anyone's evidence.
    """
    from django.db.models import Q

    from apps.hosts.models import Host
    from vigil import scoping

    hosts = scoping.filter_by_site(Host.objects.all(), user, app="compliance")
    return hosts.exclude(Q(status=Host.Status.REJECTED)
                         | Q(status=Host.Status.PENDING)).order_by("hostname")


def report_data(user):
    """The report's payload: rows, sites, exceptions, and the headline.

    Hosts are capped at :data:`~apps.compliance.scans.MAX_REPORT_HOSTS` because
    a printed sheet with two thousand rows is not a summary; the page says so
    when it truncates. ``sites`` is what the printable sheet prints: hosts
    grouped under the site that owns them, and on a source install without the
    Business sites app exactly one group named for the install itself.
    """
    hosts = list(_scoped_hosts(user)[:MAX_REPORT_HOSTS])
    rows = score_rows(hosts)
    scored = [r["score"] for r in rows if r["score"] is not None]
    return {
        "generated_at": now(),
        "hosts": rows,
        "sites": _site_groups(rows),
        "exceptions": _exception_payload(rows),
        "average_score": round(sum(scored) / len(scored), 4) if scored else None,
        # Text, formatted like the CSV's score_percent, so every export agrees.
        "percent": f"{round(100 * sum(scored) / len(scored), 1):g}" if scored else "",
        "scanned_hosts": len(rows),
        "host_count": len(hosts),
        "unscanned_count": len(hosts) - len(rows),
    }


def _site_groups(rows):
    """The per-host rows bucketed by site name, worst score first inside each.

    :func:`apps.compliance.scans.score_rows` already sorts the fleet worst
    first, so a group's first line is that site's most urgent host. Three failed
    rules per host make the cut on paper — the sheet names what to fix first, and
    the page lists all of them.
    """
    groups: dict[str, list[dict]] = {}
    for row in rows:
        groups.setdefault(row["site"] or SITELESS_NAME, []).append({
            **row,
            "percent": "" if row["score"] is None else f"{round(row['score'] * 100):g}",
            "top_rules": row["top_rules"][:3],
        })
    return [{"name": name, "hosts": bucket} for name, bucket in groups.items()]

def _exception_payload(rows):
    """Active exceptions with the two strings the sheet and the page need.

    ``expires`` is a date: nobody reads a printed expiry down to the second.
    ``site`` files a host-scoped grant under the site of the host it names, so
    one site's sheet shows what that site excused; a tag-scoped exception reaches
    hosts in every site and so carries no site of its own, rather than claiming
    one it cannot know.
    """
    site_of = {row["host_id"]: row["site"] for row in rows}
    out = []
    for exc in exception_rows([row["host_id"] for row in rows]):
        out.append({**exc,
                    "expires": (exc["expires_at"] or "")[:10],
                    "site": ((site_of.get(exc["host"] or "") or SITELESS_NAME)
                             if exc["hostname"] else "")})
    return out

def csv_response(user):
    """Per-host CSV: one row per scanned host, worst score first."""
    from django.http import HttpResponse

    stamp = now().strftime("%Y%m%d-%H%M")
    response = HttpResponse(hosts_csv(report_data(user)["hosts"]),
                            content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="compliance-{stamp}.csv"'
    return response


def exceptions_csv_response(user):
    """The exceptions in force, with reason and expiry, as CSV."""
    from django.http import HttpResponse

    stamp = now().strftime("%Y%m%d-%H%M")
    response = HttpResponse(exceptions_csv(report_data(user)["exceptions"]),
                            content_type="text/csv")
    response["Content-Disposition"] = (
        f'attachment; filename="compliance-exceptions-{stamp}.csv"')
    return response
