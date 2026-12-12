from django.urls import path

from . import report_views, views

urlpatterns = [
    path("", views.scan_list, name="compliance-scans"),
    path("fleet/", views.fleet_compliance, name="compliance-fleet"),
    path("profiles/", views.profile_list, name="compliance-profiles"),
    path("hosts/<uuid:host_id>/", views.host_compliance, name="compliance-host"),
    path("hosts/<uuid:host_id>/scan/", views.scan_create, name="compliance-scan-now"),
    path("exceptions/", views.exception_collection, name="compliance-exceptions"),
    path("exceptions/<uuid:exception_id>/", views.exception_delete,
         name="compliance-exception-delete"),
    # The Compliance page's "Export" (cis.2d item 4). File-shaped paths rather
    # than nested routes: these are downloads a link or a curl points at, and the
    # printable summary is named the way the patch-compliance report already
    # names its own (`report.html`).
    path("export.csv", report_views.export_csv, name="compliance-export-csv"),
    path("export.json", report_views.export_json, name="compliance-export-json"),
    path("exceptions.csv", report_views.export_exceptions_csv,
         name="compliance-export-exceptions"),
    path("report.html", report_views.export_report_html,
         name="compliance-report-html"),
]
