from django.urls import path

from . import views

app_name = "logs"

urlpatterns = [
    path("", views.search, name="search"),
    path("rules/", views.rules_collection, name="rules-collection"),
    path("rules/<uuid:rule_id>/", views.rules_detail, name="rules-detail"),
    path("retention/", views.retention, name="retention"),
]
