from django.urls import path

from . import views

app_name = "logs"

urlpatterns = [
    path("", views.search, name="search"),
    path("export/", views.export, name="export"),
    path("analyse/", views.analyse, name="analyse"),
    path("analyses/", views.analyses, name="analyses"),
    path("<uuid:entry_id>/context/", views.context, name="context"),
    path("rules/", views.rules_collection, name="rules-collection"),
    path("rules/<uuid:rule_id>/", views.rules_detail, name="rules-detail"),
    path("retention/", views.retention, name="retention"),
    path("reviews/", views.reviews_collection, name="reviews-collection"),
    path("reviews/<uuid:review_id>/", views.reviews_detail, name="reviews-detail"),
    path("reviews/<uuid:review_id>/run/", views.reviews_run, name="reviews-run"),
]
