import re

from django.urls import path, re_path

from . import views

urlpatterns = [
    path("upgrade/", views.upgrade_report, name="instance-upgrade-report"),
    path("upgrade/fix/", views.upgrade_fix, name="instance-upgrade-fix"),
    # The literal "active/" must be matched before the id-capturing routes.
    path("upgrade/runs/", views.upgrade_wave_start,
         name="instance-upgrade-wave-start"),
    path("upgrade/runs/active/", views.upgrade_wave_active,
         name="instance-upgrade-wave-active"),
    path("upgrade/runs/<str:run_id>/", views.upgrade_wave_detail,
         name="instance-upgrade-wave-detail"),
    re_path(r"^upgrade/runs/(?P<run_id>[^/]+)/(?P<action>pause|resume|stop)/$",
            views.upgrade_wave_action, name="instance-upgrade-wave-action"),
    path("upgrade/banner/dismiss/", views.upgrade_banner_dismiss,
         name="instance-upgrade-banner-dismiss"),
]
