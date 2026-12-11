from django.urls import path

from . import views

urlpatterns = [
    path("upgrade/", views.upgrade_report, name="instance-upgrade-report"),
    path("upgrade/fix/", views.upgrade_fix, name="instance-upgrade-fix"),
]
