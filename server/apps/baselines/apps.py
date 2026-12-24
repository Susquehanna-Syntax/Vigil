from django.apps import AppConfig


class BaselinesConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.baselines"
    # ``baselines`` is the historical app label of Playbook.  Keep that label
    # stable for its migrations and give the new configuration-baseline models
    # their own label; the Python package remains apps.baselines.
    label = "baselineconfig"
    verbose_name = "Configuration baselines"

    def ready(self):
        wire()


def wire():
    """Idempotent hook subscriptions (named handlers, so re-wiring after a
    test's hooks.clear() adds nothing twice)."""
    from vigil import hooks

    from .apply import on_task_finished

    hooks.subscribe("host_approved", _on_host_approved)
    hooks.subscribe("task_finished", on_task_finished)


def _on_host_approved(host=None, **_):
    from .apply import enrol

    if host is not None and host.mode != "monitor":
        enrol(host)
