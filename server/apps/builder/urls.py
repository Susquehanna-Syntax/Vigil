from django.urls import path

from . import views

urlpatterns = [
    path("actions/", views.action_cards, name="builder-actions"),
    path("check/", views.check, name="builder-check"),
    path("make/", views.switch_on, name="builder-make"),
    path("start/", views.start, name="builder-start"),
    path("describe/", views.describe_it, name="builder-describe"),
    path("drafts/", views.drafts, name="builder-drafts"),
    path("drafts/<uuid:draft_id>/", views.draft_detail, name="builder-draft"),
]
