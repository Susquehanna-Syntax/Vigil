from django.urls import path

from . import views

app_name = "wizards"

urlpatterns = [
    path("", views.wizard_index, name="index"),
    path("import/", views.wizard_import, name="import"),
    path("from-plan/", views.wizard_from_plan, name="from-plan"),
    path("try/", views.wizard_try, name="try"),
    path("<int:pk>/", views.wizard_detail, name="detail"),
    path("<int:pk>/preview/", views.wizard_preview, name="preview"),
    path("<int:pk>/create/", views.wizard_create, name="create"),
    path("<int:pk>/export/", views.wizard_export, name="export"),
]
