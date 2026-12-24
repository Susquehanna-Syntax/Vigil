"""Pin the community playbook parser's values, errors and validation order."""
import yaml
from django.test import SimpleTestCase

from apps.playbooks.community_yaml import parse
from vigil.contentyaml import ContentYamlError


def _source(**changes):
    document = {"name": "Example", "steps": [{"task": "install-nginx"}]}
    document.update(changes)
    return yaml.safe_dump(document, sort_keys=False)


class CommunityPlaybookParsePinnedTests(SimpleTestCase):
    def assert_parse_error(self, source, message):
        with self.assertRaises(ContentYamlError) as caught:
            parse(source)
        self.assertEqual(str(caught.exception), message)

    def test_header_and_step_collection_errors_are_stable(self):
        cases = [
            ("", "The playbook YAML is empty."),
            ("- one\n", "A playbook must be a YAML mapping of fields, not a list."),
            ("steps: []\n", "playbook: 'name' is required."),
            (_source(allow_high_risk="yes"), "playbook: 'allow_high_risk' must be true or false."),
            (_source(steps=None), "playbook: 'steps' is required and must list at least one task."),
            (_source(steps=[{"task": str(i)} for i in range(33)]),
             "playbook: at most 32 steps (33 given)."),
            (_source(steps=["not-a-mapping"]),
             "playbook: steps entries must be a mapping with a 'task' key, or an if/then/else."),
            (_source(inputs={}), "playbook: 'inputs' must be a list of input declarations."),
        ]
        for source, message in cases:
            with self.subTest(message=message):
                self.assert_parse_error(source, message)

    def test_step_errors_are_stable(self):
        cases = [
            (_source(steps=[{}]), "playbook: step 1 is missing 'task'."),
            (_source(steps=[{"task": "a", "order": 0}]),
             "playbook: step 1 has a non-positive-integer 'order'."),
            (_source(steps=[{"task": "a", "order": 1}, {"task": "b", "order": 1}]),
             "playbook: two steps share order 1; orders must be unique."),
            (_source(steps=[{"task": "a", "inputs": []}]),
             "playbook: step 1 has a non-mapping 'inputs'."),
            (_source(steps=[{"task": "a", "params_override": [1]}]),
             "playbook: step 1 has a non-mapping 'params_override'."),
            (_source(steps=[{"task": "a", "on_not_applicable": "retry"}]),
             "playbook: step 1 has an invalid 'on_not_applicable' (must be 'skip' or 'stop')."),
            (_source(steps=[{"task": "a", "on_failure": "retry"}]),
             "playbook: step 1 has an invalid 'on_failure' (must be 'stop' or 'continue')."),
            (_source(steps=[{"task": "a", "color": "orange"}]),
             ("playbook: step 1 has an unknown 'color' 'orange' "
              "(rose, lavender, mint, peach, sky or lemon).")),
            (_source(steps=[{"task": "a", "outcome": "x" * 41}]),
             "playbook: step 1 has an invalid 'outcome' (text, at most 40 characters)."),
            (_source(steps=[{"task": "a", "id": True}]),
             "playbook: step 1 has a non-text 'id' (True) — quote it, e.g. id: \"yes\"."),
        ]
        for source, message in cases:
            with self.subTest(message=message):
                self.assert_parse_error(source, message)

    def test_branch_errors_and_error_precedence_are_stable(self):
        cases = [
            (_source(steps=[{"if": "x", "then": []}]),
             "playbook: a branch's 'then' must list at least one step."),
            (_source(steps=[{"if": "x", "then": [{"task": "a"}], "elif": {"if": "x"}}]),
             "playbook: a branch's 'elif' must be a list of if/then."),
            (_source(steps=[{"if": "x", "then": [{"task": "a"}], "elif": [{}]}]),
             "playbook: each 'elif' needs an 'if' and a 'then' that lists at least one step."),
            (_source(steps=[{"if": "x", "then": [{"task": "a"}], "else": {"task": "b"}}]),
             "playbook: a branch's 'else' must be a list."),
            # The first faulty field in a step wins.
            (_source(steps=[{"order": 0}]), "playbook: step 1 is missing 'task'."),
            # Duplicate order is checked before params_override.
            (_source(steps=[{"task": "a", "order": 1},
                            {"task": "b", "order": 1, "params_override": [1]}]),
             "playbook: two steps share order 1; orders must be unique."),
        ]
        for source, message in cases:
            with self.subTest(message=message):
                self.assert_parse_error(source, message)

    def test_canonical_step_and_branch_results_are_stable(self):
        parsed = parse(_source(
            description="  Description  ",
            author="  Real Name  ",
            target_tags="linux",
            allow_high_risk=True,
            inputs=[{"id": "package", "type": "text"}],
            steps=[{
                "task": "  install-nginx  ",
                "order": 2,
                "id": "install",
                "params_override": {"package": "nginx"},
                "inputs": {"package": "${{ inputs.package }}"},
                "on_not_applicable": "skip",
                "on_failure": "continue",
                "color": "mint",
                "outcome": "  Installed  ",
            }],
        ))
        self.assertEqual(parsed["name"], "Example")
        self.assertEqual(parsed["description"], "Description")
        self.assertEqual(parsed["author"], "Real Name")
        self.assertEqual(parsed["target_tags"], ["linux"])
        self.assertTrue(parsed["allow_high_risk"])
        self.assertEqual(parsed["inputs"], [{"id": "package", "type": "text"}])
        self.assertIsNone(parsed["tree"])
        self.assertEqual(parsed["steps"], [{
            "task": "install-nginx",
            "order": 2,
            "id": "install",
            "uid": "",
            "params_override": {"package": "nginx"},
            "inputs": {"package": "${{ inputs.package }}"},
            "on_not_applicable": "skip",
            "on_failure": "continue",
            "color": "mint",
            "outcome": "Installed",
        }])

        branched = parse(_source(steps=[{
            "if": "inputs.package == 'nginx'",
            "then": [{"task": "install-nginx"}],
            "else": [{"task": "clear-temp-files"}],
        }]))
        self.assertEqual(branched["tree"], [{
            "if": "inputs.package == 'nginx'",
            "then": [{"step": 0}],
            "else": [{"step": 1}],
        }])
