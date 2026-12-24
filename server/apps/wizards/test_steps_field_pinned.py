"""Pin definition-field validation results and first-error ordering."""
from django.test import SimpleTestCase

from apps.wizards.steps import TYPE_CONFIG, StepsError, _validate_field

PATH = "steps[0].fields[0]"


class StepsFieldPinnedTests(SimpleTestCase):
    def check(self, field, known=None):
        return _validate_field(field, known or set(), PATH)

    def assert_field_error(self, field, message, known=None):
        with self.assertRaises(StepsError) as caught:
            self.check(field, known)
        self.assertEqual(str(caught.exception), message)

    def test_every_field_type_has_a_stable_success_result(self):
        fields = [
            {"id": "value", "type": "text"},
            {"id": "value", "type": "number"},
            {"id": "value", "type": "duration"},
            {"id": "value", "type": "choice", "options": ["a"]},
            {"id": "value", "type": "multi_choice", "options": ["a"]},
            {"id": "value", "type": "bool"},
            {"id": "value", "type": "host"},
            {"id": "value", "type": "hosts"},
            {"id": "value", "type": "machines"},
            {"id": "value", "type": "site"},
            {"id": "value", "type": "tag"},
            {"id": "value", "type": "credential"},
            {"id": "value", "type": "task"},
            {"id": "value", "type": "policy"},
            {"id": "value", "type": "schedule"},
        ]
        self.assertEqual(set(TYPE_CONFIG), {field["type"] for field in fields})
        for field in fields:
            with self.subTest(field_type=field["type"]):
                self.assertEqual(self.check(field), "value")

    def test_common_and_type_specific_errors_are_exact(self):
        cases = [
            (None, f"{PATH}: a field must be an object"),
            ({"id": "Bad", "type": "unknown"},
             f"{PATH}.id: must match ^[a-z][a-z0-9_]{{0,39}}$"),
            ({"id": "name", "type": "text"},
             f"{PATH}: duplicate field id 'name'"),
            ({"id": "name", "type": "unknown"},
             f"{PATH}.type: must be one of {', '.join(sorted(TYPE_CONFIG))}"),
            ({"id": "name", "type": "text", "min": 1},
             f"{PATH}: text field takes no min"),
            ({"id": "name", "type": "text", "required": "yes"},
             f"{PATH}.required: must be true or false"),
            ({"id": "name", "type": "text", "min_length": 10, "max_length": 5},
             f"{PATH}.max_length: must be at least min_length"),
            ({"id": "name", "type": "text", "regex": "[unclosed"},
             f"{PATH}.regex: must compile as a regular expression"),
            ({"id": "name", "type": "number", "min": "lots"},
             f"{PATH}: min must be a number"),
            ({"id": "name", "type": "duration", "min": -1},
             f"{PATH}: min must be zero or more"),
            ({"id": "name", "type": "choice"},
             f"{PATH}.options: is required"),
            ({"id": "name", "type": "choice", "options": ["a", "a"]},
             f"{PATH}.options: duplicate option 'a'"),
            ({"id": "name", "type": "choice", "options": ["a"], "labels": []},
             f"{PATH}.labels: must map an option to the words shown for it"),
            ({"id": "name", "type": "text", "min_length": 2, "default": "x"},
             f"{PATH}.default: too short (minimum 2)"),
            ({"id": "name", "type": "text",
              "show_if": {"field": "later", "equals": "x"}},
             f"{PATH}.show_if: \"field\" names 'later', which is not an answer yet"),
        ]
        for field, message in cases:
            with self.subTest(message=message):
                known = {"name"} if message == f"{PATH}: duplicate field id 'name'" else None
                self.assert_field_error(field, message, known)

    def test_first_fault_wins_when_a_field_has_two(self):
        cases = [
            # Identity is checked before the type and its config.
            ({"id": "Bad", "type": "unknown", "min": 1},
             f"{PATH}.id: must match ^[a-z][a-z0-9_]{{0,39}}$"),
            # Type is checked before unknown keys.
            ({"id": "name", "type": "unknown", "min": 1},
             f"{PATH}.type: must be one of {', '.join(sorted(TYPE_CONFIG))}"),
            # Type-specific config is checked before a default answer.
            ({"id": "name", "type": "text", "min_length": 10, "max_length": 5,
              "default": "x"},
             f"{PATH}.max_length: must be at least min_length"),
            ({"id": "name", "type": "choice", "default": "not-an-option"},
             f"{PATH}.options: is required"),
        ]
        for field, message in cases:
            with self.subTest(message=message):
                self.assert_field_error(field, message)
