"""The Compliance page's exports: a CSV, a JSON envelope, and the printed sheet.

Sign-in is the gate for all three — the same one ``/compliance/`` itself uses —
and nothing below narrows by hand beyond what :mod:`apps.compliance.reports`
asks of the scope helpers: an export shows this caller's fleet, a Viewer's or an
admin's alike, because it moves nothing and only re-presents findings already on
screen.

They are plain Django views rather than DRF endpoints for one practical reason:
a printable page renders a template and a CSV returns bytes, and routing either
through DRF's dispatch would put content negotiation and the exception handler in
front of code that has no use for them (a 404 raised inside ``render()`` stops
being an error page and becomes JSON). The OpenAPI half of the story — how these
four still end up typed in /api/docs/ — is in :mod:`apps.compliance.report_views`.
"""

from __future__ import annotations

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils.timezone import now


class _ReportEncoder(__import__("json").JSONEncoder):
    """Datetime-aware JSON for :func:`apps.compliance.reports.report_data`.

    ``JsonResponse``'s default encoder refuses the payload's ``generated_at``, and
    the ISO string is what a machine reading the export wants to keep rather than
    re-derive from a display date.
    """

    def default(self, o):
        import datetime

        if isinstance(o, (datetime.datetime, datetime.date)):
            return o.isoformat()
        return super().default(o)


def _stamp() -> str:
    """A filename fragment a downloaded export keeps its date in.

    Local to the server rather than UTC: an operator comparing two files they
    pulled the same afternoon should see the afternoon they pulled them.
    """
    return now().strftime("%Y%m%d-%H%M")


def _attachment(body: str, filename: str):
    from django.http import HttpResponse

    response = HttpResponse(body, content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@login_required(login_url="/login/")
def compliance_page(request):
    """``GET /compliance/`` — an old address, kept for bookmarks. The page is part of the app."""
    return redirect("/#open/page/compliance")


@login_required(login_url="/login/")
def hosts_csv_view(request):
    """``GET /api/v1/compliance/export.csv`` — one row per benchmarked host."""
    from .export import hosts_csv
    from .reports import report_data

    return _attachment(hosts_csv(report_data(request.user)["hosts"]),
                       f"compliance-{_stamp()}.csv")


@login_required(login_url="/login/")
def exceptions_csv_view(request):
    """``GET /api/v1/compliance/exceptions.csv`` — in-force grants and expiry."""
    from .export import exceptions_csv
    from .reports import report_data

    return _attachment(exceptions_csv(report_data(request.user)["exceptions"]),
                       f"compliance-exceptions-{_stamp()}.csv")


@login_required(login_url="/login/")
def summary_json_view(request):
    """``GET /api/v1/compliance/export.json`` — the printable sheet's own data.

    One payload for three renderings: whatever an operator feeds into their own
    spreadsheet or their own PDF reads the same numbers the page showed them.
    """
    from .reports import report_data

    return JsonResponse(report_data(request.user), encoder=_ReportEncoder)


@login_required(login_url="/login/")
def report_html_view(request):
    """``GET /api/v1/compliance/benchmarks.html`` — printable per-site summary."""
    from .reports import report_data

    return render(request, "cis_report.html", {"data": report_data(request.user)})
