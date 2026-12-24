from django.db import migrations, models


def mark(apps, schema_editor):
    Secret = apps.get_model("localadmin", "LocalAdminSecret")
    Secret.objects.filter(policy__same_everywhere=True).update(shared=True)


class Migration(migrations.Migration):

    dependencies = [("localadmin", "0002_several_accounts")]

    operations = [
        migrations.AddField("localadminsecret", "shared", models.BooleanField(default=False)),
        migrations.RunPython(mark, migrations.RunPython.noop),
    ]
