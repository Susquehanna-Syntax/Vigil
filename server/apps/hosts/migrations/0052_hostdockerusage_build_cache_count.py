from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('hosts', '0051_host_agent_allow_baseline_enforce'),
    ]

    operations = [
        migrations.AddField(
            model_name='hostdockerusage',
            name='build_cache_count',
            field=models.PositiveIntegerField(default=0),
        ),
    ]
