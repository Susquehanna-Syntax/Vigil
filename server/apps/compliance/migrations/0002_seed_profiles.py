"""The CIS benchmark profiles this release can scan against.

Seeded rather than editable: choosing a benchmark is a release decision (the
agent's shipped content and the distro's SCAP package decide what can actually
be evaluated), so an install should not be one stray UI entry away from scoring
a Windows host against Linux rules. Reversing is a no-op for the same reason
deleting them would be wrong — a rolled-back deploy must not quietly take the
benchmarks away from hosts already scored against them.

``profile_id`` is what goes to the agent: an XCCDF idref on Linux, where the
distro's datastream chooses the rules; blank on Windows and macOS, where the
agent evaluates the checks it ships and takes nothing from the task.
"""

from typing import ClassVar

from django.db import migrations

#: The profile id the agent scans by default when a task names none — copied from
#: ``DEFAULT_PROFILE`` in ``agent/vigil_agent/actions/cis.py``, which the server
#: never imports. test_the_linux_profile_id_matches_the_agent re-checks it against
#: the file, because an XCCDF idref that drifts fails at scan time, not here.
LINUX_PROFILE_ID = "xccdf_org.ssgproject.content_profile_cis_level1_server"

#: The three Level 1 server profiles of this release. Names follow the CIS
#: benchmark documents they stand for; the agent decides what to run for each OS.
PROFILES = [
    {
        "name": "CIS Level 1 (Linux)",
        "os": "linux",
        "profile_id": LINUX_PROFILE_ID,
        "feature": "cis_linux",
        # SSG datastreams name their platform (`ssg-rhel9-ds.xml`, and the
        # benchmark id it reports: RHEL-9). Nothing here matches a bare OS word:
        # this string only distinguishes a Linux scan from another one when the
        # host's own OS field is empty.
        "match": "xccdf_org.ssgproject",
    },
    {
        "name": "CIS Microsoft Windows Level 1",
        "os": "windows",
        "profile_id": "",
        "feature": "cis_windows",
        "match": "windows_l1",
    },
    {
        "name": "CIS Apple macOS Level 1",
        "os": "macos",
        "profile_id": "",
        "feature": "cis_macos",
        "match": "macos_l1",
    },
]


def seed(apps, schema_editor):
    BenchmarkProfile = apps.get_model("compliance", "BenchmarkProfile")
    for spec in PROFILES:
        BenchmarkProfile.objects.update_or_create(
            name=spec["name"],
            defaults={k: v for k, v in spec.items() if k != "name"})


class Migration(migrations.Migration):
    dependencies: ClassVar = [("compliance", "0001_initial")]

    operations = (migrations.RunPython(seed, migrations.RunPython.noop),)
