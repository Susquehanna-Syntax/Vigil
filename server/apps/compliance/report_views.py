"""The compliance report endpoints: sign-in required, and documented (cis.2d).

Four URLs — ``export.csv``, ``exceptions.csv``, ``export.json``,
``report.html`` — are :mod:`apps.compliance.page_views`'s plain Django views given
a name in the OpenAPI schema. They stay plain views rather than becoming DRF
endpoints because their bodies are already right: a printable page renders a
template and a CSV returns bytes, and neither wants content negotiation, a
renderer, or the exception handler that would otherwise wrap a 404 from
``render()`` in a JSON error page.

The documentation is not decoration: ``compliance`` sits on
``vigil/test_api_schema.py``'s TYPED list, so a view under /api/v1/ that
spectacular cannot type fails the suite. Two things about that generator are
worth the paragraph they cost, because both read as bugs until you hit them:

* ``tags=`` on :func:`~drf_spectacular.utils.extend_schema` reaches the schema
  through the inspector the decorator builds, and ``methods=["GET"]`` scopes that
  annotation to a plain view's one method — which is what keeps the tag from
  being attached to a HEAD or OPTIONS variant the generator never asked about.
* A response of ``None`` means "no body" to spectacular, which is wrong for a
  download: the ``(200, "text/csv")`` key gives the media type and
  :data:`~drf_spectacular.types.OpenApiTypes.BINARY` says the body is bytes —
  the same pair ``apps/reports/views.py`` uses for its CSV.
"""

from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema

from .page_views import (
    exceptions_csv_view,
    hosts_csv_view,
    report_html_view,
    summary_json_view,
)
from .report_schema import ComplianceReportSerializer


def _documented(fn, **schema):
    """Annotate one plain view for the generator and hand back the same view."""
    return extend_schema(methods=["GET"], tags=["Compliance"], **schema)(fn)


export_json = _documented(summary_json_view,
                          responses={200: ComplianceReportSerializer})
export_report_html = _documented(report_html_view,
                                 responses={(200, "text/html"): OpenApiTypes.BINARY})
export_csv = _documented(hosts_csv_view,
                         responses={(200, "text/csv"): OpenApiTypes.BINARY})
export_exceptions_csv = _documented(exceptions_csv_view,
                                    responses={(200, "text/csv"): OpenApiTypes.BINARY})
