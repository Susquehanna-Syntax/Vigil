"""Seed the helpdesk library's built-in templates (106.1).

Same upsert-by-name seeding as 0039, limited to the names in ``NEW``: the
templates already installed keep their rows exactly as they are.

Duplicates (installs that can carry both a locally-submitted copy and a
seeded copy of the same name) are collapsed onto the oldest row exactly the
way 0039 does; ``TaskRun.definition`` and ``forked_from`` are both SET_NULL,
so dropping the extras can't cascade into task history or user forks.
"""

from pathlib import Path

from django.db import migrations

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "builtin_templates"

NEW = ("Clear temp files (Windows and macOS)",)


def _iter_specs():
    from apps.tasks.spec import parse_and_validate

    for yaml_path in sorted(BUILTIN_DIR.glob("*.yaml")):
        src = yaml_path.read_text()
        yield src, parse_and_validate(src)


def seed(apps, schema_editor):
    TaskDefinition = apps.get_model("tasks", "TaskDefinition")
    for src, spec in _iter_specs():
        if spec["name"] not in NEW:
            continue
        rows = list(
            TaskDefinition.objects.filter(
                name=spec["name"], owner=None, visibility="community"
            ).order_by("created_at")  # pk is a UUID — created_at is creation order
        )
        for extra in rows[1:]:
            extra.delete()
        target = (
            rows[0]
            if rows
            else TaskDefinition(name=spec["name"], owner=None, visibility="community")
        )
        target.description = spec["description"]
        target.relevance = spec["relevance"]
        target.risk_level = spec["risk"]
        target.yaml_source = src
        target.parsed_spec = spec
        target.save()



def unseed(apps, schema_editor):
    TaskDefinition = apps.get_model("tasks", "TaskDefinition")
    TaskDefinition.objects.filter(name__in=NEW, owner=None, visibility="community").delete()


class Migration(migrations.Migration):
    dependencies = [
        ("tasks", "0044_patchwave_site"),
    ]

    operations = [
        migrations.RunPython(seed, unseed),
    ]
