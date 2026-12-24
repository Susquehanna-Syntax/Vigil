from django.urls import path

from . import views

urlpatterns = [
    path("policies/", views.policies, name="local-admin-policies"),
    path("policies/<int:policy_id>/", views.policy_detail, name="local-admin-policy"),
    path("hosts/", views.hosts, name="local-admin-hosts"),
    path("hosts/<uuid:host_id>/", views.host_passwords, name="local-admin-host"),
    path("hosts/<uuid:host_id>/reveal/", views.reveal, name="local-admin-reveal"),
    path("hosts/<uuid:host_id>/rotate/", views.rotate_now, name="local-admin-rotate"),
]
