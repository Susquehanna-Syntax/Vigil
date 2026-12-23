from django.urls import path

from apps.stacks import backup_views as made

from . import views

urlpatterns = [
    # Backups Vigil makes itself: folders and Docker volumes.
    path("plans/", made.backup_plans, name="backup-plans"),
    path("plans/<uuid:policy_id>/", made.backup_plan, name="backup-plan"),
    path("plans/<uuid:policy_id>/files/", made.backup_plan_files, name="backup-plan-files"),
    path("plans/<uuid:policy_id>/run/", made.backup_plan_run, name="backup-plan-run"),
    path("files/<uuid:backup_id>/restore/", made.backup_restore, name="backup-restore"),
    path("files/<uuid:backup_id>/download/", made.backup_download, name="backup-download"),
    path("stores/", made.backup_stores, name="backup-stores"),
    path("stores/<uuid:store_id>/", made.backup_store, name="backup-store"),
    # Backups another tool makes, which reports in.
    path("jobs/", views.jobs, name="backup-jobs"),
    path("jobs/<uuid:job_id>/", views.job_detail, name="backup-job"),
    path("jobs/<uuid:job_id>/rotate/", views.job_rotate, name="backup-job-rotate"),
    path("<uuid:job_id>/report", views.report, name="backup-job-report"),
]
