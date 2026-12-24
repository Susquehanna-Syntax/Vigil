"""Any choice of machines, several accounts on one machine, and one password for all
machines of a policy where that is wanted."""

import django.db.models.deletion
from django.db import migrations, models
from django.utils.timezone import now


def fill(apps, schema_editor):
    Policy = apps.get_model("localadmin", "LocalAdminPolicy")
    for policy in Policy.objects.all():
        policy.target_tags = [policy.tag]
        policy.save(update_fields=["target_tags"])
    # They have been at work already, so they need no first machine to try.
    Policy.objects.update(proven_at=now())

    if schema_editor.connection.vendor == "postgresql":
        # Checks that wait for the end would keep the tables from being altered below.
        schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")

    # Until now a machine had one policy, the first by name with one of its tags.
    Secret = apps.get_model("localadmin", "LocalAdminSecret")
    policies = list(Policy.objects.filter(enabled=True).order_by("name"))
    for secret in Secret.objects.exclude(state="previous").select_related("host"):
        tags = secret.host.tags or []
        policy = next((p for p in policies if p.tag in tags), None)
        if policy and secret.account in (policy.windows_account, policy.linux_account):
            Secret.objects.filter(pk=secret.pk).update(policy=policy)


class Migration(migrations.Migration):

    dependencies = [("localadmin", "0001_initial")]

    operations = [
        migrations.AddField("localadminpolicy", "target", models.CharField(choices=[("all", "Every machine"), ("site", "One site"), ("tags", "Machines with a tag"), ("hosts", "Machines picked by hand")], default="tags", max_length=8)),
        migrations.AddField("localadminpolicy", "target_site", models.UUIDField(blank=True, null=True)),
        migrations.AddField("localadminpolicy", "target_tags", models.JSONField(blank=True, default=list)),
        migrations.AddField("localadminpolicy", "target_hosts", models.JSONField(blank=True, default=list)),
        migrations.AddField("localadminpolicy", "change_after_reveal", models.BooleanField(default=True)),
        migrations.AddField("localadminpolicy", "same_everywhere", models.BooleanField(default=False)),
        migrations.AddField("localadminpolicy", "shared_password", models.BinaryField(blank=True, null=True)),
        migrations.AddField("localadminpolicy", "shared_since", models.DateTimeField(blank=True, null=True)),
        migrations.AddField("localadminpolicy", "shared_until", models.DateTimeField(blank=True, null=True)),
        migrations.AddField("localadminpolicy", "proven_at", models.DateTimeField(blank=True, null=True)),
        migrations.AddField("localadminsecret", "policy", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="secrets", to="localadmin.localadminpolicy")),
        migrations.RunPython(fill, migrations.RunPython.noop),
        migrations.RemoveField("localadminpolicy", "tag"),
        migrations.AlterField("localadminpolicy", "windows_account", models.CharField(blank=True, default="Administrator", max_length=20)),
        migrations.AlterField("localadminpolicy", "linux_account", models.CharField(blank=True, default="vigiladmin", max_length=32)),
        migrations.RemoveConstraint("localadminsecret", "localadmin_one_current"),
        migrations.RemoveConstraint("localadminsecret", "localadmin_one_pending"),
        migrations.AddConstraint("localadminsecret", models.UniqueConstraint(condition=models.Q(("state", "current")), fields=("host", "account"), name="localadmin_one_current")),
        migrations.AddConstraint("localadminsecret", models.UniqueConstraint(condition=models.Q(("state", "pending")), fields=("host", "account"), name="localadmin_one_pending")),
    ]
