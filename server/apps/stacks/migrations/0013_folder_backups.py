"""Backups of folders, and named storage places. A plan now belongs to a machine, and
storage that was typed into a plan becomes a place of its own."""

import uuid

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


def fill(apps, schema_editor):
    Policy = apps.get_model("stacks", "VolumeBackupPolicy")
    Store = apps.get_model("stacks", "BackupStore")
    places = {}
    for policy in Policy.objects.select_related("stack"):
        policy.host_id = policy.stack.host_id
        if not policy.use_instance_target:
            login = (policy.s3_url, policy.s3_bucket, policy.s3_region, policy.s3_access_key)
            # Sealed secrets differ even when the secret is one, so each plan keeps its own.
            key = (*login, bytes(policy.s3_secret_encrypted))
            if key not in places:
                places[key] = Store.objects.create(
                    name=f"{policy.s3_bucket[:60]} {str(policy.id)[:8]}", s3_url=login[0],
                    s3_bucket=login[1], s3_region=login[2], s3_access_key=login[3],
                    s3_secret_encrypted=policy.s3_secret_encrypted, created_by=policy.created_by)
            policy.store = places[key]
        policy.save()
    if schema_editor.connection.vendor == "postgresql":
        # Its checks wait for the end of the transaction, and a table with checks
        # waiting cannot be altered, which is what comes next.
        schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


class Migration(migrations.Migration):

    dependencies = [
        ("hosts", "0052_hostdockerusage_build_cache_count"),
        ("stacks", "0012_volume_backups"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="BackupStore",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("name", models.CharField(max_length=80, unique=True)),
                ("s3_url", models.CharField(max_length=300)),
                ("s3_bucket", models.CharField(max_length=120)),
                ("s3_region", models.CharField(blank=True, max_length=60)),
                ("s3_access_key", models.CharField(blank=True, max_length=200)),
                ("s3_secret_encrypted", models.BinaryField(blank=True, default=b"")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("created_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="+", to=settings.AUTH_USER_MODEL)),
            ],
            options={"ordering": ["name"]},
        ),
        migrations.AddField("volumebackuppolicy", "name", models.CharField(blank=True, max_length=120)),
        migrations.AddField("volumebackuppolicy", "folders", models.JSONField(blank=True, default=list)),
        migrations.AddField("volumebackuppolicy", "host", models.ForeignKey(null=True, on_delete=django.db.models.deletion.CASCADE, related_name="backup_policies", to="hosts.host")),
        migrations.AddField("volumebackuppolicy", "store", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name="policies", to="stacks.backupstore")),
        migrations.RunPython(fill, migrations.RunPython.noop),
        migrations.AlterField("volumebackuppolicy", "host", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="backup_policies", to="hosts.host")),
        migrations.AlterField("volumebackuppolicy", "stack", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name="backup_policies", to="stacks.managedstack")),
        *[migrations.RemoveField("volumebackuppolicy", name) for name in (
            "use_instance_target", "s3_url", "s3_bucket", "s3_region", "s3_access_key", "s3_secret_encrypted")],
    ]
