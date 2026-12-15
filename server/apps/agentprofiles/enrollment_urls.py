from django.urls import path

from . import views

urlpatterns = [
    path("", views.enrollment_keys, name="enrollment-keys"),
    path("<uuid:key_id>/revoke/", views.enrollment_key_revoke,
         name="enrollment-key-revoke"),
]
