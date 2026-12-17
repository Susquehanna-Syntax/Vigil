from django.urls import path

from . import views

urlpatterns = [
    path("", views.requirement_index, name="service-requirement-index"),
    path("<uuid:requirement_id>/", views.requirement_detail, name="service-requirement-detail"),
]
