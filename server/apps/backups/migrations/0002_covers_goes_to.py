from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [("backups", "0001_initial")]

    operations = [
        migrations.AddField("backupjob", "covers", models.CharField(blank=True, max_length=200)),
        migrations.AddField("backupjob", "goes_to", models.CharField(blank=True, max_length=200)),
    ]
