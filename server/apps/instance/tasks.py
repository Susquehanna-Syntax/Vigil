from celery import shared_task

from vigil import scoping


@shared_task(name="instance.backup_tick")
@scoping.system_job(reason="background job: a backup covers the whole install")
def backup_tick():
    """Beat runs this hourly; it backs up only when backups are on and this
    is the configured hour (apps.instance.backup.due)."""
    from .backup import due, run_backup

    if not due():
        return "not due"
    return run_backup().state


@shared_task(name="instance.upgrade_waves_tick")
@scoping.system_job(reason="background job: an upgrade wave covers the whole install")
def upgrade_waves_tick():
    """Beat runs this every minute: it reads the outcomes the agents left
    (check-ins, task results, silence) and sends the next batch of each live
    agent upgrade wave. The runner is a no-op when no wave is running."""
    from . import wizard

    return wizard.advance_runs()
