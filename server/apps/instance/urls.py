from django.urls import path

from . import views

urlpatterns = [
    path("", views.instance_settings, name="instance-settings"),
    path("test/", views.test_integration, name="instance-settings-test"),
    path("backups/", views.backup_runs, name="instance-backup-runs"),
]

first_run_urlpatterns = [
    path("", views.first_run_status, name="instance-first-run"),
    path("dismiss/", views.first_run_dismiss, name="instance-first-run-dismiss"),
    path("reviewed/", views.first_run_reviewed, name="instance-first-run-reviewed"),
]
