from django.urls import path

from . import views

urlpatterns = [
    path("jobs/", views.jobs, name="backup-jobs"),
    path("jobs/<uuid:job_id>/", views.job_detail, name="backup-job"),
    path("jobs/<uuid:job_id>/rotate/", views.job_rotate, name="backup-job-rotate"),
    path("<uuid:job_id>/report", views.report, name="backup-job-report"),
]
