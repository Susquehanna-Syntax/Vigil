from django.urls import path

from . import views

urlpatterns = [
    path("", views.key_sets, name="ssh-key-sets"),
    path("<uuid:set_id>/", views.key_set_detail, name="ssh-key-set"),
]
