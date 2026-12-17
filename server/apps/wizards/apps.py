from django.apps import AppConfig


class WizardsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.wizards"
    label = "wizards"
    verbose_name = "Wizards"

    def ready(self):
        from django.db.models.signals import post_migrate

        from .builtins import sync_after_migrate
        post_migrate.connect(sync_after_migrate, sender=self, dispatch_uid="wizards.builtins")
