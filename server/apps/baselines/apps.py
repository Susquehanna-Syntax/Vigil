from django.apps import AppConfig


class BaselinesConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.baselines"
    # ``baselines`` is the historical app label of Playbook.  Keep that label
    # stable for its migrations and give the new configuration-baseline models
    # their own label; the Python package remains apps.baselines.
    label = "baselineconfig"
    verbose_name = "Configuration baselines"
