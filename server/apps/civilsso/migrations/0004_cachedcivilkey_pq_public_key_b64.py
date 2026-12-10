from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('civilsso', '0003_usedciviltoken'),
    ]

    operations = [
        migrations.AddField(
            model_name='cachedcivilkey',
            name='pq_public_key_b64',
            field=models.TextField(blank=True, default=''),
        ),
    ]
