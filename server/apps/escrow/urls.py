from django.urls import path

from . import views

urlpatterns = [
    path("hosts/<uuid:host_id>/", views.host_escrow, name="escrow-host"),
    path("hosts/<uuid:host_id>/collect/", views.collect_now, name="escrow-collect"),
    path("hosts/<uuid:host_id>/reveal/", views.reveal_key, name="escrow-reveal"),
    path("hosts/<uuid:host_id>/rotate/", views.rotate_keys, name="escrow-rotate"),
]
