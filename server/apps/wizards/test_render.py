"""Tests for apps.wizards.render — the wizard answer/template engine.

The engine parses the template as YAML first and substitutes into the parsed
tree, so an answer can never inject YAML structure. Picker scoping is tested
elsewhere; every call here passes user=None.
"""
import uuid

import yaml
from django.test import TestCase

from apps.hosts.models import Host, Tag
from apps.stacks.models import GitCredential
from apps.wizards.render import (
    RenderError,
    render_template,
    static_validate_template,
    validate_answers,
)

SCHEDULE = {"minute": "*/5", "hour": "*"}
SITE_ID = str(uuid.uuid4())

STEPS = [
    {
        "id": "basics",
        "title": "Basics",
        "fields": [
            {"id": "name", "type": "text"},
            {"id": "desc", "type": "text", "min_length": 2, "max_length": 10},
            {"id": "code", "type": "text", "regex": r"^[a-z]+$"},
            {"id": "count", "type": "number", "min": 1, "max": 10},
            {"id": "enabled", "type": "bool"},
            {"id": "mode", "type": "choice", "options": ["fast", "slow"]},
            {"id": "tags_pick", "type": "multi_choice", "options": ["a", "b", "c"]},
            {"id": "window", "type": "duration", "min": 0, "max": 3600},
            {"id": "when", "type": "schedule"},
        ],
    },
    {
        "id": "pickers",
        "title": "Pickers",
        "fields": [
            {"id": "h", "type": "host"},
            {"id": "hs", "type": "hosts"},
            {"id": "site", "type": "site"},
            {"id": "tag", "type": "tag"},
            {"id": "cred", "type": "credential"},
        ],
    },
    {
        "id": "hidden",
        "title": "Hidden",
        "show_if": {"field": "enabled", "equals": False},
        "fields": [
            {"id": "secret_thing", "type": "text"},
        ],
    },
    {
        "id": "opt_step",
        "title": "Optional",
        "fields": [
            {"id": "extra", "type": "text"},
            {"id": "extra_only", "type": "text",
             "show_if": {"field": "enabled", "equals": True}},
        ],
    },
]

TYPED_TEMPLATE = """
kind: task
name: "{{ answers.name }}"
n: "{{ answers.count }}"
flag: "{{answers.enabled}}"
many: "{{ answers.tags_pick }}"
sched: "{{ answers.when }}"
dur: "{{ answers.window }}"
host: "{{ answers.h }}"
host_ids: "{{ answers.hs }}"
host_name: "{{ answers.h.name }}"
host_host: "{{ answers.h.hostname }}"
host_id: "{{ answers.h.id }}"
cred_name: "{{ answers.cred.name }}"
cred_id: "{{ answers.cred.id }}"
site_id: "{{ answers.site.id }}"
tag_name: "{{ answers.tag.name }}"
note: host {{ answers.h }} is up
flagline: flag={{ answers.enabled }}
pickedline: picked {{ answers.tags_pick }} done
"""

IF_TEMPLATE = """
items:
  - name: plain
  - $if:
      field: enabled
      equals: true
    name: conditional
after:
  maybe:
    $if:
      field: mode
      equals: fast
    v: 1
  always: 2
"""

NOT_EMPTY_IF_TEMPLATE = """
items:
  - name: plain
  - $if:
      field: enabled
      not_empty: false
    name: empty
"""

EACH_HOSTS_TEMPLATE = """
servers:
  - $each: answers.hs
    $as: s
    hostname: "{{ s.hostname }}"
    id: "{{ s.id }}"
    name: "{{ s.name }}"
    bare: "{{ s }}"
"""

EACH_CHOICE_TEMPLATE = """
rows:
  - $each: answers.tags_pick
    $as: opt
    value: "{{ opt }}"
"""

INJECTION_TEMPLATE = """
top:
  inner: "{{ answers.name }}"
  embedded: pre {{ answers.name }} post
"""

STATIC_CLEAN_TEMPLATE = """
name: "{{ answers.name }}"
when_fast:
  $if:
    field: mode
    equals: fast
  v: "{{ answers.count }}"
servers:
  - $each: answers.hs
    $as: s
    h: "{{ s.hostname }}"
    b: "{{ s }}"
"""


class RenderErrorTests(TestCase):

    def test_render_error_exposes_errors_list_and_first_as_str(self):
        err = RenderError(["one", "two"])
        self.assertIsInstance(err, ValueError)
        self.assertEqual(err.errors, ["one", "two"])
        self.assertEqual(str(err), "one")


class FixtureMixin:
    def setUp(self):
        self.host = Host.objects.create(
            hostname="web-01",
            agent_token="tok-" + "a" * 32,
            status=Host.Status.ONLINE,
            mode=Host.Mode.MONITOR,
        )
        self.host2 = Host.objects.create(
            hostname="web-02",
            agent_token="tok-" + "b" * 32,
            status=Host.Status.ONLINE,
            mode=Host.Mode.MONITOR,
        )
        self.tag = Tag.objects.create(name="Prod")
        self.cred = GitCredential.objects.create(
            name="gh", kind="token", git_host="github.com", secret_encrypted=b"x")

    def answers(self, **over):
        base = {
            "name": "deploy-app",
            "desc": "ok",
            "code": "abc",
            "count": 5,
            "enabled": True,
            "mode": "fast",
            "tags_pick": ["a", "b"],
            "window": 60,
            "when": dict(SCHEDULE),
            "h": str(self.host.id),
            "hs": [str(self.host.id), str(self.host2.id)],
            "site": SITE_ID,
            "tag": "prod",
            "cred": str(self.cred.id),
            "extra": "x",
            "extra_only": "y",
        }
        drop = over.pop("__drop__", ())
        base.update(over)
        for key in drop:
            base.pop(key, None)
        return base

    def errors_for(self, answers):
        try:
            validate_answers(STEPS, answers, user=None)
        except RenderError as err:
            return err.errors
        return []

    def render_errors_for(self, template, answers):
        try:
            render_template(template, STEPS, answers, user=None)
        except RenderError as err:
            return err.errors
        return []


class ValidateAnswersTests(FixtureMixin, TestCase):

    def test_happy_path_resolves_every_type(self):
        answers = self.answers()
        resolved = validate_answers(STEPS, answers, user=None)
        self.assertEqual(resolved["name"], "deploy-app")
        self.assertEqual(resolved["count"], 5)
        self.assertIs(resolved["enabled"], True)
        self.assertEqual(resolved["mode"], "fast")
        self.assertEqual(resolved["tags_pick"], ["a", "b"])
        self.assertIsInstance(resolved["tags_pick"], list)
        self.assertEqual(resolved["window"], 60)
        self.assertIsInstance(resolved["window"], int)
        self.assertEqual(resolved["when"], SCHEDULE)
        self.assertEqual(resolved["h"], {
            "id": str(self.host.id), "name": "web-01", "hostname": "web-01"})
        self.assertEqual(resolved["hs"], [
            {"id": str(self.host.id), "name": "web-01", "hostname": "web-01"},
            {"id": str(self.host2.id), "name": "web-02", "hostname": "web-02"},
        ])
        self.assertEqual(resolved["site"]["id"], SITE_ID)
        self.assertIsInstance(resolved["site"]["name"], str)
        self.assertEqual(resolved["tag"], {"name": "Prod"})
        self.assertEqual(resolved["cred"], {"id": str(self.cred.id), "name": "gh"})
        self.assertNotIn("secret_thing", resolved)

    def test_missing_active_field_is_required(self):
        errors = self.errors_for(self.answers(__drop__=("extra",)))
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("answers.extra"))
        self.assertIn("required", errors[0])

    def test_unknown_answer_key_errors(self):
        errors = self.errors_for(self.answers(bogus="x"))
        self.assertEqual(errors, ["answers.bogus: unknown field"])

    def test_text_length_bounds(self):
        errors = self.errors_for(self.answers(desc="x"))
        self.assertTrue(errors and errors[0].startswith("answers.desc"))
        errors = self.errors_for(self.answers(desc="way too long indeed"))
        self.assertTrue(errors and errors[0].startswith("answers.desc"))

    def test_text_regex_mismatch(self):
        errors = self.errors_for(self.answers(code="ABC1"))
        self.assertTrue(errors and errors[0].startswith("answers.code"))

    def test_number_type_and_bounds(self):
        errors = self.errors_for(self.answers(count="5"))
        self.assertTrue(errors and errors[0].startswith("answers.count"))
        errors = self.errors_for(self.answers(count=True))
        self.assertTrue(errors and errors[0].startswith("answers.count"))
        errors = self.errors_for(self.answers(count=0))
        self.assertTrue(errors and errors[0].startswith("answers.count"))
        errors = self.errors_for(self.answers(count=11))
        self.assertTrue(errors and errors[0].startswith("answers.count"))
        self.assertEqual(validate_answers(STEPS, self.answers(count=2.5),
                                          user=None)["count"], 2.5)

    def test_bool_requires_bool_instance(self):
        errors = self.errors_for(self.answers(enabled="true"))
        self.assertTrue(errors and errors[0].startswith("answers.enabled"))
        errors = self.errors_for(self.answers(enabled=1))
        self.assertTrue(errors and errors[0].startswith("answers.enabled"))

    def test_choice_must_be_in_options(self):
        errors = self.errors_for(self.answers(mode="turbo"))
        self.assertTrue(errors and errors[0].startswith("answers.mode"))

    def test_multi_choice_rejects_duplicates(self):
        errors = self.errors_for(self.answers(tags_pick=["a", "a"]))
        self.assertTrue(errors and errors[0].startswith("answers.tags_pick"))

    def test_multi_choice_type_and_options(self):
        errors = self.errors_for(self.answers(tags_pick="a"))
        self.assertTrue(errors and errors[0].startswith("answers.tags_pick"))
        errors = self.errors_for(self.answers(tags_pick=["a", "z"]))
        self.assertTrue(errors and errors[0].startswith("answers.tags_pick"))
        errors = self.errors_for(self.answers(tags_pick=["a", 2]))
        self.assertTrue(errors and errors[0].startswith("answers.tags_pick"))

    def test_host_answer_must_be_a_uuid_string(self):
        errors = self.errors_for(self.answers(h="web-01"))
        self.assertTrue(errors and errors[0].startswith("answers.h"))

    def test_missing_host_row_rejected(self):
        errors = self.errors_for(self.answers(h=str(uuid.uuid4())))
        self.assertTrue(errors and any("answers.h" in m for m in errors))

    def test_hosts_needs_one_unless_optional_and_rejects_missing_rows(self):
        self.assertEqual(self.errors_for(self.answers(hs=[])), ["answers.hs: required"])
        optional = [{"id": "s", "title": "S",
                     "fields": [{"id": "hs", "type": "hosts", "required": False}]}]
        self.assertEqual(validate_answers(optional, {"hs": []})["hs"], [])
        errors = self.errors_for(self.answers(hs=[str(self.host.id),
                                                  str(uuid.uuid4())]))
        self.assertTrue(errors and errors[0].startswith("answers.hs"))

    def test_site_requires_uuid_string(self):
        errors = self.errors_for(self.answers(site="main office"))
        self.assertTrue(errors and errors[0].startswith("answers.site"))

    def test_tag_must_exist_and_matches_canonical_key(self):
        errors = self.errors_for(self.answers(tag="no-such-tag"))
        self.assertTrue(errors and errors[0].startswith("answers.tag"))
        resolved = validate_answers(STEPS, self.answers(tag="PROD"), user=None)
        self.assertEqual(resolved["tag"], {"name": "Prod"})

    def test_credential_must_exist(self):
        errors = self.errors_for(self.answers(cred=str(uuid.uuid4())))
        self.assertTrue(errors and any("answers.cred" in m for m in errors))

    def test_schedule_rules(self):
        bad_values = [
            {},
            {"seconds": "1"},
            {"minute": ""},
            {"minute": "a"},
            {"minute": 5},
            {"minute": "*/5", "bogus": "x"},
        ]
        for value in bad_values:
            with self.subTest(value=value):
                errors = self.errors_for(self.answers(when=value))
                self.assertTrue(errors and errors[0].startswith("answers.when"))

    def test_duration_rules(self):
        for value in (-1, True, 5.5):
            with self.subTest(value=value):
                errors = self.errors_for(self.answers(window=value))
                self.assertTrue(errors and errors[0].startswith("answers.window"))
        self.assertEqual(validate_answers(STEPS, self.answers(window=0),
                                          user=None)["window"], 0)

    def test_hidden_step_missing_answers_no_error_and_strays_ignored(self):
        errors = self.errors_for(self.answers())
        self.assertEqual(errors, [])
        resolved = validate_answers(STEPS, self.answers(secret_thing="sneak"),
                                    user=None)
        self.assertNotIn("secret_thing", resolved)

    def test_hidden_step_active_makes_its_field_required(self):
        errors = self.errors_for(self.answers(enabled=False))
        self.assertTrue(errors and any(m.startswith("answers.secret_thing")
                                       for m in errors))
        resolved = validate_answers(STEPS,
                                    self.answers(enabled=False,
                                                 secret_thing="s"),
                                    user=None)
        self.assertEqual(resolved["secret_thing"], "s")
        self.assertNotIn("extra_only", resolved)

    def test_unknown_key_still_errors_next_to_hidden_step(self):
        errors = self.errors_for(self.answers(secret_thing="sneak", bogus="y"))
        self.assertEqual(errors, ["answers.bogus: unknown field"])

    def test_not_empty_false_shows_when_the_answer_is_empty(self):
        steps = [
            {"id": "gate", "title": "Gate",
             "fields": [{"id": "flag", "type": "bool"}]},
            {"id": "fallback", "title": "Fallback",
             "show_if": {"field": "flag", "not_empty": False},
             "fields": [{"id": "alt", "type": "text"}]},
        ]
        resolved = validate_answers(steps, {"flag": False, "alt": "x"}, user=None)
        self.assertEqual(resolved, {"flag": False, "alt": "x"})
        self.assertNotIn("alt", validate_answers(steps, {"flag": True}, user=None))


class RenderTemplateTests(FixtureMixin, TestCase):

    def test_invalid_yaml_renders_single_template_error(self):
        try:
            render_template("a: b: c\n", STEPS, self.answers(), user=None)
        except RenderError as err:
            self.assertEqual(len(err.errors), 1)
            self.assertIn("invalid YAML", err.errors[0])
        else:
            self.fail("invalid YAML must raise RenderError")

    def test_validation_errors_propagate_unchanged(self):
        errors = self.render_errors_for(TYPED_TEMPLATE,
                                        self.answers(__drop__=("extra",)))
        self.assertTrue(errors and errors[0].startswith("answers.extra"))

    def test_typed_exact_substitution_keeps_python_types(self):
        rendered = render_template(TYPED_TEMPLATE, STEPS, self.answers(),
                                   user=None)
        self.assertEqual(rendered["name"], "deploy-app")
        self.assertIsInstance(rendered["name"], str)
        self.assertEqual(rendered["n"], 5)
        self.assertIsInstance(rendered["n"], int)
        self.assertIs(rendered["flag"], True)
        self.assertEqual(rendered["many"], ["a", "b"])
        self.assertIsInstance(rendered["many"], list)
        self.assertIsInstance(rendered["sched"], dict)
        self.assertEqual(rendered["sched"], SCHEDULE)
        self.assertEqual(rendered["dur"], 60)
        self.assertIsInstance(rendered["dur"], int)

    def test_typed_picker_substitution_and_attributes(self):
        rendered = render_template(TYPED_TEMPLATE, STEPS, self.answers(),
                                   user=None)
        self.assertEqual(rendered["host"], "web-01")
        self.assertEqual(rendered["host_ids"],
                         [str(self.host.id), str(self.host2.id)])
        self.assertIsInstance(rendered["host_ids"], list)
        self.assertEqual(rendered["host_name"], "web-01")
        self.assertEqual(rendered["host_host"], "web-01")
        self.assertEqual(rendered["host_id"], str(self.host.id))
        self.assertEqual(rendered["cred_name"], "gh")
        self.assertEqual(rendered["cred_id"], str(self.cred.id))
        self.assertEqual(rendered["site_id"], SITE_ID)
        self.assertEqual(rendered["tag_name"], "Prod")

    def test_embedded_substitution_flattens_to_string(self):
        rendered = render_template(TYPED_TEMPLATE, STEPS, self.answers(),
                                   user=None)
        self.assertEqual(rendered["note"], "host web-01 is up")
        self.assertEqual(rendered["flagline"], "flag=True")
        self.assertEqual(rendered["pickedline"], "picked ['a', 'b'] done")
        self.assertIsInstance(rendered["note"], str)

    def test_embedded_substitution_uses_python_string_form(self):
        rendered = render_template(TYPED_TEMPLATE, STEPS, self.answers(),
                                   user=None)
        self.assertEqual(rendered["flagline"], f"flag={str(True)}")
        self.assertEqual(rendered["pickedline"], f"picked {str(['a', 'b'])} done")

    def test_if_kept_true_and_dropped_false_as_list_item(self):
        rendered = render_template(IF_TEMPLATE, STEPS, self.answers(),
                                   user=None)
        self.assertEqual(rendered["items"],
                         [{"name": "plain"}, {"name": "conditional"}])
        rendered = render_template(IF_TEMPLATE, STEPS, self.answers(enabled=False, secret_thing="x"),
                                   user=None)
        self.assertEqual(rendered["items"], [{"name": "plain"}])

    def test_if_kept_true_and_dropped_false_as_mapping_value(self):
        rendered = render_template(IF_TEMPLATE, STEPS, self.answers(), user=None)
        self.assertEqual(rendered["after"], {"maybe": {"v": 1}, "always": 2})
        rendered = render_template(IF_TEMPLATE, STEPS, self.answers(mode="slow"),
                                   user=None)
        self.assertEqual(rendered["after"], {"always": 2})

    def test_if_not_empty_false_keeps_only_when_answer_is_empty(self):
        rendered = render_template(NOT_EMPTY_IF_TEMPLATE, STEPS,
                                   self.answers(enabled=False, secret_thing="x"), user=None)
        self.assertEqual(rendered["items"],
                         [{"name": "plain"}, {"name": "empty"}])
        rendered = render_template(NOT_EMPTY_IF_TEMPLATE, STEPS,
                                   self.answers(enabled=True), user=None)
        self.assertEqual(rendered["items"], [{"name": "plain"}])

    def test_if_on_unknown_field_errors(self):
        template = """
x:
  $if:
    field: ghost
    equals: 1
  v: 1
"""
        errors = self.render_errors_for(template, self.answers())
        self.assertTrue(errors)

    def test_if_requires_exactly_one_operator(self):
        template = """
x:
  $if:
    field: enabled
    equals: true
    not_empty: true
  v: 1
"""
        errors = self.render_errors_for(template, self.answers())
        self.assertTrue(any("$if" in error for error in errors))

    def test_if_rejects_unknown_condition_keys(self):
        template = """
x:
  $if:
    field: enabled
    equals: true
    eqals: false
  v: 1
"""
        errors = self.render_errors_for(template, self.answers())
        self.assertTrue(any("$if" in error for error in errors))

    def test_each_over_hosts_repeats_per_element(self):
        rendered = render_template(EACH_HOSTS_TEMPLATE, STEPS, self.answers(),
                                   user=None)
        self.assertEqual(rendered["servers"], [
            {"hostname": "web-01", "id": str(self.host.id),
             "name": "web-01", "bare": "web-01"},
            {"hostname": "web-02", "id": str(self.host2.id),
             "name": "web-02", "bare": "web-02"},
        ])

    def test_each_over_multi_choice_repeats_per_element(self):
        rendered = render_template(EACH_CHOICE_TEMPLATE, STEPS,
                                   self.answers(tags_pick=["a", "b"]),
                                   user=None)
        self.assertEqual(rendered["rows"], [{"value": "a"}, {"value": "b"}])

    def test_each_misuse_errors_carry_node_path(self):
        cases = {
            "no $as": """
rows:
  - $each: answers.hs
    v: "1"
""",
            "bad $as": """
rows:
  - $each: answers.hs
    $as: 42
    v: "1"
""",
            "value not answers.<id>": """
rows:
  - $each: hs
    $as: s
    v: "1"
""",
            "outside a list": """
top:
  $each: answers.hs
  $as: s
  v: "{{ s }}"
""",
            "non-list field": """
rows:
  - $each: answers.name
    $as: s
    v: "1"
""",
        }
        for label, template in cases.items():
            with self.subTest(case=label):
                errors = self.render_errors_for(template, self.answers())
                self.assertTrue(errors)
                self.assertTrue(any("template" in m for m in errors))

    def test_each_var_used_outside_each_errors(self):
        for template in ('x: "{{ s.hostname }}"\n', 'x: "{{ s }}"\n'):
            with self.subTest(template=template):
                errors = self.render_errors_for(template, self.answers())
                self.assertTrue(errors)

    def test_other_var_inside_each_errors(self):
        template = """
rows:
  - $each: answers.hs
    $as: s
    v: "{{ other.hostname }}"
"""
        errors = self.render_errors_for(template, self.answers())
        self.assertTrue(errors)

    def test_attribute_on_non_picker_id_errors(self):
        errors = self.render_errors_for(
            'x: "{{ answers.count.x }}"\n', self.answers())
        self.assertTrue(errors)

    def test_unknown_placeholder_errors(self):
        errors = self.render_errors_for('x: "{{ answers.ghost }}"\n',
                                        self.answers())
        self.assertTrue(errors and any("unknown answer" in m for m in errors))

    def test_injection_multiline_answer_stays_plain_string(self):
        inj = "x\nrun: rm -rf /"
        rendered = render_template(INJECTION_TEMPLATE, STEPS,
                                   self.answers(name=inj), user=None)
        self.assertIsInstance(rendered["top"]["inner"], str)
        self.assertEqual(rendered["top"]["inner"], inj)
        self.assertEqual(rendered["top"]["embedded"],
                         f"pre {inj} post")
        self.assertNotIn("run", rendered)
        self.assertNotIn("run", rendered["top"])
        round_tripped = yaml.safe_load(yaml.safe_dump(rendered, sort_keys=False))
        self.assertEqual(round_tripped, rendered)

    def test_injection_mapping_answer_stays_plain_string(self):
        inj = "{a: 1}"
        rendered = render_template(INJECTION_TEMPLATE, STEPS,
                                   self.answers(name=inj), user=None)
        self.assertIsInstance(rendered["top"]["inner"], str)
        self.assertEqual(rendered["top"]["inner"], inj)
        self.assertNotIn("a", rendered["top"])
        round_tripped = yaml.safe_load(yaml.safe_dump(rendered, sort_keys=False))
        self.assertEqual(round_tripped, rendered)

    def test_missing_host_row_errors_via_render(self):
        errors = self.render_errors_for(TYPED_TEMPLATE,
                                        self.answers(h=str(uuid.uuid4())))
        self.assertTrue(errors and any("answers.h" in m for m in errors))


class StaticValidateTemplateTests(TestCase):

    def test_clean_template_returns_no_errors(self):
        self.assertEqual(static_validate_template(STATIC_CLEAN_TEMPLATE, STEPS),
                         [])
        self.assertEqual(static_validate_template(TYPED_TEMPLATE, STEPS), [])

    def test_invalid_yaml_exact_message(self):
        self.assertEqual(static_validate_template("a: b: c\n", STEPS),
                         ["template: invalid YAML"])

    def test_reports_each_over_text_field(self):
        template = """
rows:
  - $each: answers.name
    $as: s
    v: "{{ s }}"
"""
        self.assertTrue(static_validate_template(template, STEPS))

    def test_reports_unknown_placeholder_id(self):
        messages = static_validate_template('x: "{{ answers.ghost }}"\n', STEPS)
        self.assertTrue(messages)
        self.assertTrue(any("ghost" in m for m in messages))

    def test_reports_unknown_directive(self):
        self.assertTrue(static_validate_template("x:\n  $frobnicate: 1\n", STEPS))

    def test_reports_attribute_on_non_picker(self):
        self.assertTrue(static_validate_template(
            'x: "{{ answers.count.x }}"\n', STEPS))

    def test_reports_each_var_without_each(self):
        self.assertTrue(static_validate_template('x: "{{ s.hostname }}"\n',
                                                 STEPS))

    def test_reports_if_on_undeclared_field(self):
        template = """
x:
  $if:
    field: ghost
    equals: 1
  v: 1
"""
        self.assertTrue(static_validate_template(template, STEPS))

    def test_reports_if_with_multiple_operators(self):
        template = """
x:
  $if:
    field: enabled
    equals: true
    not_empty: true
  v: 1
"""
        self.assertTrue(static_validate_template(template, STEPS))

    def test_reports_unknown_if_condition_keys(self):
        template = """
x:
  $if:
    field: enabled
    equals: true
    eqals: false
  v: 1
"""
        self.assertTrue(static_validate_template(template, STEPS))
