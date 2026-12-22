"""Pin answer-field validation tuples and first-error ordering."""
import math
from unittest.mock import patch

from django.test import SimpleTestCase

from apps.wizards import render


class RenderFieldPinnedTests(SimpleTestCase):
    def check(self, field, value, user=None):
        return render._validate_field(field, value, user)

    def assert_answer_error(self, field, value, message):
        self.assertEqual(self.check(field, value), (None, message))

    def test_scalar_answer_results_and_errors_are_exact(self):
        cases = [
            ({"type": "text"}, "hello", ("hello", None)),
            ({"type": "text"}, 1, (None, "must be text")),
            ({"type": "text"}, "a\x00b", (None, "must not contain a NUL character")),
            ({"type": "text"}, "x" * (render.MAX_TEXT + 1),
             (None, f"too long (maximum {render.MAX_TEXT})")),
            ({"type": "text", "min_length": 2}, "x",
             (None, "too short (minimum 2)")),
            ({"type": "text", "max_length": 2}, "abc",
             (None, "too long (maximum 2)")),
            ({"type": "text", "regex": "^"}, "x" * (render.MAX_PATTERN_TEXT + 1),
             (None, f"too long (maximum {render.MAX_PATTERN_TEXT})")),
            ({"type": "text", "regex": "^[a-z]+$"}, "123",
             (None, "does not match the required pattern")),
            ({"type": "number"}, 2.5, (2.5, None)),
            ({"type": "number"}, True, (None, "must be a number")),
            ({"type": "number"}, math.nan, (None, "must be a number")),
            ({"type": "number"}, math.inf, (None, "must be a number")),
            ({"type": "number", "min": 2}, 1, (None, "below minimum (2)")),
            ({"type": "number", "max": 2}, 3, (None, "above maximum (2)")),
            ({"type": "bool"}, False, (False, None)),
            ({"type": "bool"}, 0, (None, "must be true or false")),
            ({"type": "choice", "options": ["a"]}, "a", ("a", None)),
            ({"type": "choice", "options": ["a"]}, "b",
             (None, "must be one of the options")),
            ({"type": "multi_choice", "options": ["a", "b"]}, ["a", "b"],
             (["a", "b"], None)),
            ({"type": "multi_choice", "options": ["a"]}, "a",
             (None, "must be a list of options")),
            ({"type": "multi_choice", "options": ["a"]}, ["a", 1],
             (None, "every option must be text")),
            ({"type": "multi_choice", "options": ["a"]}, ["a", "a"],
             (None, "must not repeat an option")),
            ({"type": "multi_choice", "options": ["a"]}, ["b"],
             (None, "must be one of the options")),
            ({"type": "duration"}, 10, (10, None)),
            ({"type": "duration"}, True, (None, "must be a whole number of seconds")),
            ({"type": "duration"}, 1.5, (None, "must be a whole number of seconds")),
            ({"type": "duration"}, -1, (None, "must be 0 seconds or more")),
            ({"type": "duration", "min": 2}, 1, (None, "below minimum (2)")),
            ({"type": "duration", "max": 2}, 3, (None, "above maximum (2)")),
            ({"type": "unknown"}, {"raw": True}, ({"raw": True}, None)),
        ]
        for field, value, expected in cases:
            with self.subTest(field_type=field["type"], value=repr(value)[:40]):
                self.assertEqual(self.check(field, value), expected)

    def test_schedule_results_and_errors_are_exact(self):
        cases = [
            (None, (None, "must be a schedule")),
            ({}, (None, "must be a schedule")),
            ({"minute": "*", "bogus": "x"}, (None, "unknown schedule key")),
            ({"minute": 1}, (None, "schedule parts must be cron fields")),
            ({"minute": "not cron!"}, (None, "schedule parts must be cron fields")),
            ({"minute": "*/5", "hour": "*"},
             ({"minute": "*/5", "hour": "*"}, None)),
        ]
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(self.check({"type": "schedule"}, value), expected)

    def test_host_list_errors_and_resolution_order_are_exact(self):
        self.assert_answer_error({"type": "hosts"}, "host", "must be a list of hosts")
        self.assert_answer_error(
            {"type": "hosts"}, ["h"] * (render.MAX_HOSTS + 1),
            f"too many hosts (maximum {render.MAX_HOSTS})",
        )
        with patch.object(render, "_resolve_host", return_value=(None, "no such host")):
            self.assert_answer_error({"type": "hosts"}, ["bad"], "no such host")
        with patch.object(render, "_resolve_host", return_value=({"id": "same"}, None)):
            self.assert_answer_error({"type": "hosts"}, ["one", "two"], "must not repeat a host")
        with patch.object(
            render, "_resolve_host", side_effect=[({"id": "one"}, None), ({"id": "two"}, None)]
        ):
            self.assertEqual(
                self.check({"type": "hosts"}, ["one", "two"]),
                ([{"id": "one"}, {"id": "two"}], None),
            )

    def test_single_picker_dispatch_preserves_resolver_results(self):
        resolvers = {
            "host": "_resolve_host",
            "site": "_resolve_site",
            "tag": "_resolve_tag",
            "credential": "_resolve_credential",
            "task": "_resolve_task",
            "policy": "_resolve_policy",
        }
        for field_type, resolver_name in resolvers.items():
            with self.subTest(field_type=field_type):
                with patch.object(render, resolver_name, return_value=({"resolved": field_type}, None)) as resolver:
                    self.assertEqual(
                        self.check({"type": field_type}, "raw", user="user"),
                        ({"resolved": field_type}, None),
                    )
                    resolver.assert_called_once_with("raw", "user")
                with patch.object(render, resolver_name, return_value=(None, "no such value")):
                    self.assert_answer_error({"type": field_type}, "raw", "no such value")

    def test_first_fault_wins_within_a_field_type(self):
        cases = [
            ({"type": "text", "min_length": 5}, "x" * (render.MAX_TEXT + 1),
             f"too long (maximum {render.MAX_TEXT})"),
            ({"type": "text", "regex": "^[a-z]+$"}, "1" * (render.MAX_PATTERN_TEXT + 1),
             f"too long (maximum {render.MAX_PATTERN_TEXT})"),
            ({"type": "number", "min": 2}, True, "must be a number"),
            ({"type": "multi_choice", "options": ["a"]}, ["a", 1],
             "every option must be text"),
            ({"type": "duration", "min": 2}, -1, "must be 0 seconds or more"),
        ]
        for field, value, message in cases:
            with self.subTest(field_type=field["type"], message=message):
                self.assert_answer_error(field, value, message)
