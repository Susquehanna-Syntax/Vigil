from django.db import migrations, models


class Migration(migrations.Migration):
    """Whether every site may choose a storage place. The ones that exist here were
    moved over from a plan by 0013, and belonged to that plan alone."""

    dependencies = [("stacks", "0013_folder_backups")]

    operations = [
        migrations.AddField("backupstore", "shared", models.BooleanField(default=False)),
        migrations.AlterField("backupstore", "shared", models.BooleanField(default=True)),
    ]
