from django.urls import path

from . import report_views, views

urlpatterns = [
    path("", views.scan_list, name="compliance-scans"),
    path("fleet/", views.fleet_compliance, name="compliance-fleet"),
    path("rules/", views.failed_rules, name="compliance-rules"),
    path("rules/hosts/", views.failed_rule_hosts, name="compliance-rule-hosts"),
    path("scan/", views.scan_many, name="compliance-scan-many"),
    path("profiles/", views.profile_list, name="compliance-profiles"),
    path("hosts/<uuid:host_id>/", views.host_compliance, name="compliance-host"),
    path("hosts/<uuid:host_id>/scan/", views.scan_create, name="compliance-scan-now"),
    path("exceptions/", views.exception_collection, name="compliance-exceptions"),
    path("exceptions/<uuid:exception_id>/", views.exception_delete,
         name="compliance-exception-delete"),
    # The Compliance page's "Export" (cis.2d item 4). File-shaped paths rather
    # than nested routes: these are downloads a link or a curl points at. Not
    # `report.html`: that is the Business patch-compliance report.
    path("export.csv", report_views.export_csv, name="compliance-export-csv"),
    path("export.json", report_views.export_json, name="compliance-export-json"),
    path("exceptions.csv", report_views.export_exceptions_csv,
         name="compliance-export-exceptions"),
    path("benchmarks.html", report_views.export_report_html,
         name="compliance-benchmarks-html"),
]
