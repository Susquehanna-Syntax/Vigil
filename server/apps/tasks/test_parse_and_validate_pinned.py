"""Pin the public task-spec parser's stable results and error precedence."""
import yaml
from django.test import SimpleTestCase

from apps.tasks.spec import SpecError, parse_and_validate


def _source(**changes):
    document = {"name": "Example", "actions": [{"type": "app_inventory"}]}
    document.update(changes)
    return yaml.safe_dump(document, sort_keys=False)


class ParseAndValidatePinnedTests(SimpleTestCase):
    def assert_spec_error(self, source, message):
        with self.assertRaises(SpecError) as caught:
            parse_and_validate(source)
        self.assertEqual(str(caught.exception), message)

    def test_header_and_structure_errors_are_stable(self):
        cases = [
            ("", "YAML is empty"),
            ("  \n", "YAML is empty"),
            ("- one\n", "Top-level YAML must be a mapping"),
            ("actions: []\n", "'name' is required"),
            (_source(name=3), "'name' must be a string"),
            (_source(created="not-a-date"), "'created' must be an ISO-8601 date (YYYY-MM-DD)"),
            (_source(risk="urgent"), "'risk' must be one of: high, low, standard"),
            (_source(actions=None), "'actions' must be a non-empty list"),
            (_source(actions=["not-a-mapping"]), "actions must be a mapping"),
            (_source(actions=[{}]), "action #1 missing 'type'"),
        ]
        for source, message in cases:
            with self.subTest(message=message):
                self.assert_spec_error(source, message)

    def test_action_errors_and_their_precedence_are_stable(self):
        cases = [
            (
                _source(actions=[{"id": "same", "type": "app_inventory"},
                                 {"id": "same", "type": "app_inventory"}]),
                "duplicate action id 'same'",
            ),
            (
                _source(actions=[{"type": "app_inventory", "params": [1]}]),
                "action #1: 'params' must be a mapping",
            ),
            (
                _source(actions=[{"type": "restart_service", "params": {}}]),
                "action #1 (restart_service) missing required param 'service_name'",
            ),
            (
                _source(actions=[{"type": "app_inventory", "params": {"bogus": 1}}]),
                "action #1 (app_inventory) has unknown params: ['bogus']",
            ),
            (
                _source(actions=[{"type": "check_service",
                                  "params": {"service_name": "nginx", "expect": []}}]),
                "action #1: param 'expect' must be a primitive value",
            ),
            (
                _source(actions=[{"type": "app_inventory", "timeout": "soon"}]),
                "action #1: timeout must be a whole number of seconds",
            ),
            (
                _source(actions=[{"type": "app_inventory", "timeout": 0}]),
                "action #1: timeout must be between 1 and 3600 seconds",
            ),
            # The identity error wins before params are inspected.
            (
                _source(actions=[{"id": "same", "type": "app_inventory"},
                                 {"id": "same", "type": "app_inventory", "params": [1]}]),
                "duplicate action id 'same'",
            ),
        ]
        for source, message in cases:
            with self.subTest(message=message):
                self.assert_spec_error(source, message)

    def test_tail_section_errors_are_stable(self):
        cases = [
            (_source(severity="urgent"), "'severity' must be one of: critical, high, medium, low"),
            (_source(boost={}), "'boost' must be a non-empty list of hunt probes"),
            (_source(collect=[]), "'collect' must be a mapping"),
            (_source(collect={}), "collect.column is required"),
            (
                _source(collect={"column": "value", "parse": "other"}),
                "collect.parse must be one of: output_line_1, output_full, output_trim",
            ),
        ]
        for source, message in cases:
            with self.subTest(message=message):
                self.assert_spec_error(source, message)

    def test_canonical_header_relevance_and_derived_risk_are_stable(self):
        parsed = parse_and_validate(_source(
            name="  Example  ",
            description="Description",
            relevance="web servers",
            risk="low",
        ))
        self.assertEqual(parsed["name"], "Example")
        self.assertEqual(parsed["description"], "Description\n\nRelevant to: web servers")
        self.assertEqual(parsed["relevance"], "")
        self.assertEqual(parsed["risk"], "low")
        self.assertEqual(parsed["declared_risk"], "low")
        self.assertEqual(parsed["actions"][0]["id"], "step1")
        self.assertEqual(parsed["actions"][0]["type"], "app_inventory")
        self.assertEqual(
            parsed["warnings"],
            [("relevance: is free text and is now part of the description — "
              "use relevant: to decide where a task applies")],
        )

        high_risk = parse_and_validate(_source(
            risk="low",
            actions=[{"type": "remove_container", "params": {"container_name": "nginx"}}],
        ))
        self.assertEqual(high_risk["declared_risk"], "low")
        self.assertEqual(high_risk["risk"], "high")
