"""``macos_update_install`` never restarts a Mac.

A restart is the high-risk ``reboot`` step, which needs its own approval. An
install step that could restart the machine would be a way around that, so
the action takes no ``restart`` param and a task that sets one is refused.
"""
from django.test import SimpleTestCase

from apps.tasks.spec import SpecError, parse_and_validate


def _yaml(extra: str = "") -> str:
    return (
        "name: Install Apple updates\n"
        "risk: standard\n"
        "actions:\n"
        "  - type: macos_update_install\n"
        "    params:\n"
        '      labels: "macOS 14.5"\n'
        f"{extra}"
    )


class MacosInstallParamTests(SimpleTestCase):
    def test_labels_alone_are_accepted(self):
        parse_and_validate(_yaml())

    def test_a_restart_param_is_refused(self):
        for value in ("true", "false", '"${{ inputs.x }}"'):
            with self.subTest(value=value), self.assertRaises(SpecError) as ctx:
                parse_and_validate(_yaml(f"      restart: {value}\n"))
            self.assertIn("restart", str(ctx.exception))
