"""Per-agent Ed25519 key storage (issue #66, phase 66.1).

Additive only: an agent too old to have a key leaves every field at its
default, and nothing reads them yet — enforcement arrives in 66.4.
"""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('hosts', '0041_merge_0035_host_depends_on_0040_device_check_ssh'),
    ]

    operations = [
        migrations.AddField(
            model_name='host',
            name='agent_pubkey',
            field=models.CharField(blank=True, default='', max_length=100),
        ),
        migrations.AddField(
            model_name='host',
            name='agent_key_id',
            field=models.CharField(blank=True, db_index=True, default='', max_length=16),
        ),
        migrations.AddField(
            model_name='host',
            name='agent_key_registered_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='host',
            name='agent_key_enrol_open',
            field=models.BooleanField(default=True),
        ),
    ]
