"""``macos_update_install`` params are checked when the task is saved.

``restart`` decides whether macOS reboots itself after the install, so a value
that is neither yes nor no has to be caught at save, the way ``build`` and
``all`` are for the actions that grew the same check: shipping it would leave
the agent to guess on every host.
"""
from django.test import SimpleTestCase

from apps.tasks.spec import SpecError, parse_and_validate


def _yaml(restart: str, *, declared: bool = False) -> str:
    inputs = ("inputs:\n"
              "  - id: restart\n"
              "    type: text\n"
              "    label: Restart after install?\n") if declared else ""
    return (
        "name: Install Apple updates\n"
        "risk: standard\n"
        f"{inputs}"
        "actions:\n"
        "  - type: macos_update_install\n"
        "    params:\n"
        '      labels: "macOS 14.5"\n'
        f"      restart: {restart}\n"
    )


class MacosInstallParamTests(SimpleTestCase):
    def test_a_bool_restart_is_accepted(self):
        parse_and_validate(_yaml("true"))
        parse_and_validate(_yaml("false"))

    def test_a_restart_word_is_accepted(self):
        parse_and_validate(_yaml('"true"'))
        parse_and_validate(_yaml('"false"'))

    def test_a_restart_input_reference_is_accepted(self):
        parse_and_validate(_yaml('"${{ inputs.restart }}"', declared=True))

    def test_anything_else_is_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            parse_and_validate(_yaml('"maybe"'))
        self.assertIn("restart", str(ctx.exception))
