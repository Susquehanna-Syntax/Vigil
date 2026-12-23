from django.urls import path

from . import views

urlpatterns = [
    path("", views.baseline_index, name="baseline-index"),
    path("rules/", views.rule_index, name="baseline-rules"),
    path("<uuid:baseline_id>/", views.baseline_detail, name="baseline-detail"),
    path("<uuid:baseline_id>/run/", views.baseline_run, name="baseline-run"),
    path("<uuid:baseline_id>/fix/", views.baseline_fix, name="baseline-fix"),
    path("<uuid:baseline_id>/results/", views.baseline_results, name="baseline-results"),
    path("<uuid:baseline_id>/changes/", views.baseline_changes, name="baseline-changes"),
]
