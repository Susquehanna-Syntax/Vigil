"""The server validates inline script bodies and records their hash.

An inline ``script`` body is arbitrary code, so the server must never
rewrite it (its hash is identical on every deploy) and must refuse
``${{ inputs.x }}`` markers inside it: inputs reach the body as
``$VIGIL_INPUT_<ID>`` environment variables.
"""

from importlib import util
from pathlib import Path

from django.test import SimpleTestCase

from apps.tasks import scripthash
from apps.tasks.spec import SpecError, parse_and_validate, resolve_inputs
from apps.tasks.spec._common import _SCRIPT_SHELLS

BODY = r'''find /opt/app -name "*.tmp" -exec rm {} \;
echo "Removed temp files for $VIGIL_INPUT_APP"
'''

#: Pinned digest of (VECTOR_BODY, "sh"). The agent's own copy of scripthash.py
#: asserts the same pair in agent/tests/test_inline_scripts.py.
VECTOR_BODY = "echo harmless; exit 0\n"
SHELL_BOUND_VECTOR = (
    "sha256:"
    "1fc3d4b135f4ed72b8823d793f4a798125f573aa9650ca52e36b37f264196853"
)

#: sha256 of "echo hi\n" on its own — what `allow-script` wrote before --shell.
_LEGACY_ECHO_HI = (
    "sha256:"
    "ab08508fdf5ca4da5c4995987bc41c56c048aaa5eeb046417ae4049b7d40286e"
)


def _agent_scripthash():
    """The agent's copy of scripthash.py as a module, or None if absent."""
    agent_copy = (
        Path(__file__).resolve().parents[3]
        / "agent" / "vigil_agent" / "scripthash.py"
    )
    if not agent_copy.exists():
        return None
    spec = util.spec_from_file_location("agent_scripthash", agent_copy)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _spec(body: str, extra_params: str = "", script_name: str | None = None,
          shell: str | None = "bash") -> str:
    lines = []
    if shell is not None and script_name is None:
        lines.append(f"      shell: {shell}")
    if script_name is not None:
        lines.append(f"      script_name: {script_name}")
    else:
        lines.append("      script: |")
        lines.extend(f"        {l}" for l in body.rstrip("\n").split("\n"))
    lines.extend(extra_params.split("\n") if extra_params else [])
    params = "\n".join(lines)
    return f"""name: cleanup
description: Remove temp files.
risk: high
inputs:
  - id: app
    label: App
    type: text
actions:
  - id: cleanup
    type: execute_script
    params:
{params}
"""


class InlineScriptSpecTests(SimpleTestCase):
    def test_inline_body_parses_and_records_its_hash(self):
        parsed = parse_and_validate(_spec(BODY))
        action = parsed["actions"][0]
        self.assertEqual(
            action["script_sha256"], scripthash.script_hash(BODY, "bash"))
        self.assertTrue(action["script_sha256"].startswith("sha256:"))

    def test_body_is_never_substituted(self):
        body = "echo '{{ inputs.app }} and {{.Names}}'\n"
        parsed = parse_and_validate(_spec(body))
        resolved = resolve_inputs(parsed, {"app": "x"})
        self.assertEqual(resolved["actions"][0]["params"]["script"], body)

    def test_hash_is_stable_across_deploys(self):
        parsed = parse_and_validate(_spec(BODY))
        first = resolve_inputs(parsed, {"app": "a"})
        second = resolve_inputs(parsed, {"app": "b"})
        self.assertEqual(first["actions"][0]["params"]["script"],
                         second["actions"][0]["params"]["script"])
        self.assertEqual(
            scripthash.script_hash(first["actions"][0]["params"]["script"], "bash"),
            parsed["actions"][0]["script_sha256"],
        )

    def test_markers_in_body_are_refused(self):
        with self.assertRaises(SpecError) as ctx:
            parse_and_validate(_spec("echo '${{ inputs.app }}'\n"))
        self.assertIn("VIGIL_INPUT_", str(ctx.exception))

    def test_name_and_body_together_are_refused(self):
        spec = """name: cleanup
description: Both name and body.
risk: high
inputs:
  - id: app
    label: App
    type: text
actions:
  - id: cleanup
    type: execute_script
    params:
      script_name: cleanup.sh
      shell: bash
      script: |
        echo hi
"""
        with self.assertRaises(SpecError) as ctx:
            parse_and_validate(spec)
        self.assertIn("not both", str(ctx.exception))

    def test_body_without_shell_is_refused(self):
        spec = """name: cleanup
description: No shell.
risk: high
actions:
  - id: cleanup
    type: execute_script
    params:
      script: |
        echo hi
"""
        with self.assertRaises(SpecError):
            parse_and_validate(spec)

    def test_script_name_still_works(self):
        parsed = parse_and_validate(_spec("", script_name="cleanup.sh"))
        action = parsed["actions"][0]
        self.assertEqual(action["params"]["script_name"], "cleanup.sh")
        self.assertNotIn("script_sha256", action)

    def test_server_and_agent_hash_agree(self):
        module = _agent_scripthash()
        if module is None:
            self.skipTest("agent copy not present in this checkout")
        for body in ("echo hi\n", "echo hi\r\n", "echo hi"):
            for shell in ("", *_SCRIPT_SHELLS):
                self.assertEqual(module.script_hash(body, shell),
                                 scripthash.script_hash(body, shell),
                                 f"hash mismatch for {body!r} under {shell!r}")

    def test_legacy_hash_is_the_body_only_form(self):
        """The digest `allow-script` wrote before --shell existed. Pinned so a
        change to the helper can't silently retire approvals already written."""
        self.assertEqual(scripthash.legacy_hash("echo hi"), _LEGACY_ECHO_HI)
        self.assertEqual(scripthash.script_hash("echo hi", ""),
                         scripthash.legacy_hash("echo hi"))

    def test_shared_test_vector(self):
        """The digest both sides pin. Also asserted in agent/tests.

        A fixed vector is the check that survives a re-sync of the two copies:
        identical files that quietly changed what an existing approval means
        would still pass the byte-comparison test.
        """
        module = _agent_scripthash()
        if module is None:
            self.skipTest("agent copy not present in this checkout")
        self.assertEqual(module.script_hash(VECTOR_BODY, "sh"),
                         SHELL_BOUND_VECTOR)
        self.assertEqual(scripthash.script_hash(VECTOR_BODY, "sh"),
                         SHELL_BOUND_VECTOR)

    def test_editor_hash_names_the_shell(self):
        """The hash the editor shows is the one the agent will look up.

        Two shells, same body: the hashes must differ, and each must be what
        `vigil-agent allow-script --shell <shell>` writes for that body.
        """
        hashes = {}
        for shell in ("bash", "sh"):
            parsed = parse_and_validate(_spec(BODY, shell=shell))
            self.assertEqual(
                parsed["actions"][0]["script_sha256"],
                scripthash.script_hash(BODY, shell))
            hashes[shell] = parsed["actions"][0]["script_sha256"]
        self.assertNotEqual(hashes["bash"], hashes["sh"])

    def test_the_editor_also_shows_the_hash_older_agents_check(self):
        """2026.x agents only check the body-only hash, so the editor shows it
        beside the shell-bound one while mixed fleets are in service."""
        action = parse_and_validate(_spec("echo hi\n"))["actions"][0]
        self.assertEqual(action["script_sha256_legacy"],
                         scripthash.legacy_hash("echo hi\n"))
        self.assertNotEqual(action["script_sha256_legacy"], action["script_sha256"])

