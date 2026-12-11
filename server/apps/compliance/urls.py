from django.urls import path

from . import views

urlpatterns = [
    path("", views.scan_list, name="compliance-scans"),
    path("fleet/", views.fleet_compliance, name="compliance-fleet"),
    path("profiles/", views.profile_list, name="compliance-profiles"),
    path("hosts/<uuid:host_id>/", views.host_compliance, name="compliance-host"),
    path("hosts/<uuid:host_id>/scan/", views.scan_create, name="compliance-scan-now"),
    path("exceptions/", views.exception_collection, name="compliance-exceptions"),
    path("exceptions/<uuid:exception_id>/", views.exception_delete,
         name="compliance-exception-delete"),
]
