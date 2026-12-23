"""Rules choose their machines like everything else does (apps/hosts/targets.py)."""

from django.db import migrations, models


def fill(apps, schema_editor):
    Rule = apps.get_model("logs", "LogShipRule")
    for rule in Rule.objects.all():
        rule.target = "hosts" if rule.scope == "host" else rule.scope
        rule.target_site = rule.site_id if rule.scope == "site" else None
        rule.target_hosts = [str(rule.target_host_id)] if rule.scope == "host" and rule.target_host_id else []
        rule.save(update_fields=["target", "target_site", "target_hosts"])
    if schema_editor.connection.vendor == "postgresql":
        # Checks that wait for the end would keep the table from being altered below.
        schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


class Migration(migrations.Migration):

    dependencies = [("logs", "0003_log_reviews")]

    operations = [
        migrations.AddField("logshiprule", "target", models.CharField(choices=[("all", "Every machine"), ("site", "One site"), ("tags", "Machines with a tag"), ("hosts", "Machines picked by hand")], default="all", max_length=8)),
        migrations.AddField("logshiprule", "target_site", models.UUIDField(blank=True, null=True)),
        migrations.AddField("logshiprule", "target_hosts", models.JSONField(blank=True, default=list)),
        migrations.RunPython(fill, migrations.RunPython.noop),
        migrations.RemoveField("logshiprule", "scope"),
        migrations.RemoveField("logshiprule", "target_host"),
    ]
