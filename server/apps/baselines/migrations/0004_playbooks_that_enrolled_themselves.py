"""Playbooks that enrolled hosts by themselves become baselines, and baselines say
"every machine" instead of naming no tag.

Nothing starts running because of this: a playbook with a completion tag goes on
exactly where it was, and one without a tag, which only ever ran on hosts being
approved, arrives switched off.
"""

from django.db import migrations


def _sites(schema_editor) -> dict:
    """Playbook id → site id. Sites belong to the Business app, which may not be installed."""
    connection = schema_editor.connection
    tables = ("business_sites_playbooksiteassignment", "business_sites_site")
    if not set(tables) <= set(connection.introspection.table_names()):
        return {}
    assignment, site = map(connection.ops.quote_name, tables)
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT a.playbook_id, a.site_id FROM {assignment} a "  # noqa: S608
                       f"JOIN {site} s ON s.id = a.site_id WHERE NOT s.is_global")
        return {str(playbook).replace("-", ""): site_id for playbook, site_id in cursor.fetchall()}


def forwards(apps, schema_editor):
    Baseline = apps.get_model("baselineconfig", "Baseline")
    Playbook = apps.get_model("baselines", "Playbook")
    for baseline in Baseline.objects.all():
        if not baseline.target_tags:
            baseline.target = "all"
            baseline.save(update_fields=["target"])

    enrolling = list(Playbook.objects.filter(auto_enroll=True, archived_at__isnull=True))
    sites = _sites(schema_editor) if enrolling else {}
    for playbook in enrolling:
        tags = [tag for tag in playbook.target_tags or [] if str(tag).strip()]
        Baseline.objects.create(
            name=playbook.name, playbook=playbook, created_by_id=playbook.created_by_id,
            description="Made from the playbook's own auto-enroll switch.",
            enabled=bool(playbook.completion_tag.strip()),
            target="tags" if tags else "all", target_tags=tags,
            site_id=sites.get(playbook.pk.hex))


def backwards(apps, schema_editor):
    Playbook = apps.get_model("baselines", "Playbook")
    Baseline = apps.get_model("baselineconfig", "Baseline")
    running = Baseline.objects.filter(enabled=True, playbook__isnull=False).values_list("playbook_id", flat=True)
    Playbook.objects.filter(pk__in=list(running)).exclude(completion_tag="").update(auto_enroll=True)


class Migration(migrations.Migration):

    dependencies = [
        ("baselineconfig", "0003_playbook_and_targets"),
        ("baselines", "0018_pinned_task_versions"),
    ]

    operations = [migrations.RunPython(forwards, backwards)]
