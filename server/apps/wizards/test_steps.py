"""Contract tests for apps.wizards.steps.validate_steps.

Pure-function validation of a wizard step definition: no DB, no ORM, so
everything here is a SimpleTestCase. This file is the executable form of the
plan's contract.

Rejections come back as StepsError (a ValueError) whose message carries the
JSON path of the offending node ("steps[0]", "steps[1].fields[0].options").
Every rejection test asserts both the exception type and that path fragment,
because the path is the only thing the wizard editor can anchor an inline
error to.
"""
from django.test import SimpleTestCase

from apps.wizards.steps import StepsError, validate_steps

PICKER_TYPES = (
    "bool", "host", "hosts", "site", "tag", "credential", "schedule",
)
MAX_STEPS = 20
MAX_FIELDS = 30


def text_field(fid="name", **extra):
    field = {"id": fid, "type": "text"}
    field.update(extra)
    return field


def field_of_type(ftype, fid="v", **extra):
    field = {"id": fid, "type": ftype}
    field.update(extra)
    return field


def choice_field(fid="plan", options=("free", "pro"), **extra):
    field = {"id": fid, "type": "choice", "options": list(options)}
    field.update(extra)
    return field


def multi_choice_field(fid="addons", options=("a", "b"), **extra):
    field = {"id": fid, "type": "multi_choice", "options": list(options)}
    field.update(extra)
    return field


def step(fields, **extra):
    s = {"id": "s1", "title": "Step 1", "fields": list(fields)}
    s.update(extra)
    return s


def wizard(*steps):
    return list(steps) if steps else [step([text_field()])]


def clone(steps):
    return [dict(s) for s in steps]


def mutate_step(steps, index=0, **changes):
    """Return `steps` with step `index` re-built including `changes`."""
    steps = clone(steps)
    s = dict(steps[index])
    s.update(changes)
    steps[index] = s
    return steps


def drop_step_key(steps, index, key):
    steps = clone(steps)
    s = dict(steps[index])
    del s[key]
    steps[index] = s
    return steps


def mutate_field(steps, field_id, **changes):
    """Return `steps` with the field called `field_id` re-built."""
    out = clone(steps)
    for i, s in enumerate(steps):
        for j, f in enumerate(s.get("fields") or []):
            if isinstance(f, dict) and f.get("id") == field_id:
                mutated = dict(f)
                mutated.update(changes)
                fields = list(out[i]["fields"])
                fields[j] = mutated
                out[i]["fields"] = fields
                return out
    raise AssertionError(f"no field {field_id!r} in the fixture")


def assert_steps_error(case, steps, path):
    """validate_steps(steps) raises StepsError naming `path`."""
    with case.assertRaises(StepsError) as ctx:
        validate_steps(steps)
    case.assertIn(path, str(ctx.exception))


class StepsVocabularyTests(SimpleTestCase):
    """StepsError is catchable as the ValueError callers expect."""

    def test_steps_error_is_a_value_error(self):
        self.assertTrue(issubclass(StepsError, ValueError))

    def test_valid_minimal_wizard_returns_none(self):
        self.assertIsNone(validate_steps(wizard()))


class StepCollectionTests(SimpleTestCase):
    """steps: non-empty, capped, dicts only, unique ids, bounded keys."""

    def test_empty_step_list_rejected(self):
        assert_steps_error(self, [], "steps")

    def test_step_list_over_limit_rejected(self):
        steps = [
            step([text_field(f"f{i}")], id=f"s{i}", title=f"S {i}")
            for i in range(MAX_STEPS + 1)
        ]
        assert_steps_error(self, steps, f"steps[{MAX_STEPS}]")

    def test_step_list_at_limit_accepted(self):
        steps = [
            step([text_field(f"f{i}")], id=f"s{i}", title=f"S {i}")
            for i in range(MAX_STEPS)
        ]
        self.assertIsNone(validate_steps(steps))

    def test_non_dict_step_rejected(self):
        assert_steps_error(self, wizard("not-a-step"), "steps[0]")

    def test_unknown_step_key_rejected(self):
        assert_steps_error(
            self, mutate_step(wizard(), colour="red"), "steps[0]"
        )

    def test_step_help_accepted(self):
        self.assertIsNone(validate_steps(mutate_step(wizard(), help="hint")))

    def test_step_help_must_be_a_string(self):
        assert_steps_error(
            self, mutate_step(wizard(), help=7), "steps[0].help"
        )

    def test_duplicate_step_id_rejected(self):
        steps = [
            step([text_field("a")], id="dup", title="A"),
            step([text_field("b")], id="dup", title="B"),
        ]
        assert_steps_error(self, steps, "steps[1]")

    def test_blank_step_id_rejected(self):
        assert_steps_error(
            self, mutate_step(wizard(), id=""), "steps[0].id"
        )

    def test_non_string_step_id_rejected(self):
        assert_steps_error(
            self, mutate_step(wizard(), id=17), "steps[0].id"
        )

    def test_missing_title_rejected(self):
        steps = drop_step_key(wizard(), 0, "title")
        assert_steps_error(self, steps, "steps[0].title")

    def test_blank_title_rejected(self):
        assert_steps_error(
            self, mutate_step(wizard(), title=""), "steps[0].title"
        )

    def test_non_string_title_rejected(self):
        assert_steps_error(
            self, mutate_step(wizard(), title=3), "steps[0].title"
        )

    def test_step_without_fields_rejected(self):
        assert_steps_error(self, wizard(step([])), "steps[0].fields")

    def test_non_list_fields_rejected(self):
        assert_steps_error(self, wizard(step("nope")), "steps[0].fields")


class FieldCollectionTests(SimpleTestCase):
    """fields: non-empty, capped, dicts only, unique ids, bounded keys."""

    def test_field_list_over_limit_rejected(self):
        fields = [text_field(f"f{i}") for i in range(MAX_FIELDS + 1)]
        assert_steps_error(self, wizard(step(fields)), "steps[0].fields[30]")

    def test_field_list_at_limit_accepted(self):
        fields = [text_field(f"f{i}") for i in range(MAX_FIELDS)]
        self.assertIsNone(validate_steps(wizard(step(fields))))

    def test_non_dict_field_rejected(self):
        assert_steps_error(self, wizard(step(["nope"])), "steps[0].fields[0]")

    def test_unknown_field_key_rejected(self):
        steps = mutate_field(wizard(), "name", placeholder="x")
        assert_steps_error(self, steps, "steps[0].fields[0]")

    def test_uppercase_field_id_rejected(self):
        for bad in ("Name", "Host_Name", "host-name", "host.name", "a1!"):
            with self.subTest(bad=bad):
                steps = mutate_field(wizard(), "name", id=bad)
                assert_steps_error(self, steps, "steps[0].fields[0].id")

    def test_too_long_field_id_rejected(self):
        steps = mutate_field(wizard(), "name", id="a" * 41)
        assert_steps_error(self, steps, "steps[0].fields[0].id")

    def test_longest_valid_field_id_accepted(self):
        steps = mutate_field(wizard(), "name", id="a" * 40)
        self.assertIsNone(validate_steps(steps))

    def test_leading_digit_field_id_rejected(self):
        steps = mutate_field(wizard(), "name", id="1name")
        assert_steps_error(self, steps, "steps[0].fields[0].id")

    def test_blank_field_id_rejected(self):
        steps = mutate_field(wizard(), "name", id="")
        assert_steps_error(self, steps, "steps[0].fields[0].id")

    def test_duplicate_field_id_in_one_step_rejected(self):
        fields = [text_field("dup"), text_field("other")]
        steps = mutate_field(wizard(step(fields)), "other", id="dup")
        assert_steps_error(self, steps, "steps[0].fields[1]")

    def test_duplicate_field_id_across_steps_rejected(self):
        steps = [
            step([text_field("dup")], id="s1", title="A"),
            step([text_field("other")], id="s2", title="B"),
        ]
        steps = mutate_field(steps, "other", id="dup")
        assert_steps_error(self, steps, "steps[1].fields[0]")

    def test_unknown_field_type_rejected(self):
        steps = wizard(step([field_of_type("password")]))
        assert_steps_error(self, steps, "steps[0].fields[0].type")

    def test_missing_field_type_rejected(self):
        assert_steps_error(
            self, wizard(step([{"id": "name"}])), "steps[0].fields[0].type"
        )


class TextFieldTests(SimpleTestCase):
    def test_text_accepted(self):
        self.assertIsNone(validate_steps(wizard()))

    def test_text_with_full_config_accepted(self):
        field = text_field(min_length=1, max_length=50, regex=r"^[a-z]+$")
        self.assertIsNone(validate_steps(wizard(step([field]))))

    def test_min_length_negative_rejected(self):
        steps = mutate_field(wizard(), "name", min_length=-1)
        assert_steps_error(self, steps, "steps[0].fields[0].min_length")

    def test_min_length_zero_accepted(self):
        steps = mutate_field(wizard(), "name", min_length=0)
        self.assertIsNone(validate_steps(steps))

    def test_min_length_must_be_an_int(self):
        for bad in (True, "5", 2.5):
            with self.subTest(bad=bad):
                steps = mutate_field(wizard(), "name", min_length=bad)
                assert_steps_error(
                    self, steps, "steps[0].fields[0].min_length"
                )

    def test_max_length_zero_rejected(self):
        steps = mutate_field(wizard(), "name", max_length=0)
        assert_steps_error(self, steps, "steps[0].fields[0].max_length")

    def test_max_length_below_min_length_rejected(self):
        steps = mutate_field(wizard(), "name", min_length=10, max_length=5)
        assert_steps_error(self, steps, "steps[0].fields[0].max_length")

    def test_min_length_equal_to_max_length_accepted(self):
        steps = mutate_field(wizard(), "name", min_length=8, max_length=8)
        self.assertIsNone(validate_steps(steps))

    def test_regex_must_be_a_string(self):
        steps = mutate_field(wizard(), "name", regex=5)
        assert_steps_error(self, steps, "steps[0].fields[0].regex")

    def test_uncompilable_regex_rejected(self):
        steps = mutate_field(wizard(), "name", regex="[unclosed")
        assert_steps_error(self, steps, "steps[0].fields[0].regex")

    def test_valid_regex_accepted(self):
        steps = mutate_field(wizard(), "name", regex=r"^\d{3}-\d{4}$")
        self.assertIsNone(validate_steps(steps))

    def test_nested_quantifier_regex_rejected(self):
        for pattern in (r"(a+)+$", r"(?:a*)*b$", r"((a|b)+)+$"):
            with self.subTest(pattern=pattern):
                steps = mutate_field(wizard(), "name", regex=pattern)
                assert_steps_error(self, steps, "steps[0].fields[0].regex")

    def test_ambiguous_repeated_alternation_regex_rejected(self):
        for pattern in (r"(a|aa)+b$", r"(?:a|ab)+c$", r"(foo|foobar)+$"):
            with self.subTest(pattern=pattern):
                steps = mutate_field(wizard(), "name", regex=pattern)
                assert_steps_error(self, steps, "steps[0].fields[0].regex")

    def test_safe_quantified_alternation_regex_accepted(self):
        steps = mutate_field(wizard(), "name", regex=r"^(?:foo|bar)+$")
        self.assertIsNone(validate_steps(steps))

    def test_text_field_rejects_number_only_keys(self):
        steps = mutate_field(wizard(), "name", min=1)
        assert_steps_error(self, steps, "steps[0].fields[0]")


class NumberFieldTests(SimpleTestCase):
    NUMBER_TYPES = ("number", "duration")

    def test_number_accepted(self):
        self.assertIsNone(
            validate_steps(wizard(step([field_of_type("number")])))
        )

    def test_number_bounds_accepted(self):
        field = field_of_type("number", min=0, max=100)
        self.assertIsNone(validate_steps(wizard(step([field]))))

    def test_number_accepts_floats_and_negatives(self):
        field = field_of_type("number", min=-1.5, max=2.5)
        self.assertIsNone(validate_steps(wizard(step([field]))))

    def test_number_min_above_max_rejected(self):
        field = field_of_type("number", min=10, max=5)
        assert_steps_error(self, wizard(step([field])), "steps[0].fields[0]")

    def test_number_bounds_must_be_numeric(self):
        field = field_of_type("number", min="lots")
        assert_steps_error(self, wizard(step([field])), "steps[0].fields[0]")

    def test_number_bounds_reject_bool(self):
        field = field_of_type("number", min=False)
        assert_steps_error(self, wizard(step([field])), "steps[0].fields[0]")

    def test_duration_accepted(self):
        self.assertIsNone(
            validate_steps(wizard(step([field_of_type("duration")])))
        )

    def test_duration_bounds_accepted(self):
        field = field_of_type("duration", min=0, max=3600)
        self.assertIsNone(validate_steps(wizard(step([field]))))

    def test_duration_negative_min_rejected(self):
        field = field_of_type("duration", min=-1)
        assert_steps_error(self, wizard(step([field])), "steps[0].fields[0]")

    def test_duration_negative_max_rejected(self):
        field = field_of_type("duration", max=-5)
        assert_steps_error(self, wizard(step([field])), "steps[0].fields[0]")

    def test_duration_requires_whole_numbers(self):
        field = field_of_type("duration", min=1.5)
        assert_steps_error(self, wizard(step([field])), "steps[0].fields[0]")

    def test_number_and_duration_reject_text_only_keys(self):
        for ftype in self.NUMBER_TYPES:
            with self.subTest(ftype=ftype):
                field = field_of_type(ftype, regex="^x$")
                steps = wizard(step([field]))
                assert_steps_error(self, steps, "steps[0].fields[0]")


class ChoiceFieldTests(SimpleTestCase):
    CHOICE_TYPES = ("choice", "multi_choice")

    def test_choice_accepted(self):
        self.assertIsNone(validate_steps(wizard(step([choice_field()]))))

    def test_multi_choice_accepted(self):
        self.assertIsNone(
            validate_steps(wizard(step([multi_choice_field()])))
        )

    def test_options_missing_rejected(self):
        for ftype in self.CHOICE_TYPES:
            with self.subTest(ftype=ftype):
                steps = wizard(step([field_of_type(ftype)]))
                assert_steps_error(
                    self, steps, "steps[0].fields[0].options"
                )

    def test_options_empty_rejected(self):
        for ftype in self.CHOICE_TYPES:
            with self.subTest(ftype=ftype):
                field = field_of_type(ftype, options=[])
                assert_steps_error(
                    self, wizard(step([field])), "steps[0].fields[0].options"
                )

    def test_options_must_be_a_list(self):
        for ftype in self.CHOICE_TYPES:
            with self.subTest(ftype=ftype):
                field = field_of_type(ftype, options="free")
                assert_steps_error(
                    self, wizard(step([field])), "steps[0].fields[0].options"
                )

    def test_option_must_be_a_string(self):
        field = choice_field(options=("free", 2))
        assert_steps_error(
            self, wizard(step([field])), "steps[0].fields[0].options"
        )

    def test_blank_option_rejected(self):
        field = choice_field(options=("free", ""))
        assert_steps_error(
            self, wizard(step([field])), "steps[0].fields[0].options"
        )

    def test_duplicate_options_rejected(self):
        field = choice_field(options=("free", "pro", "free"))
        assert_steps_error(
            self, wizard(step([field])), "steps[0].fields[0].options"
        )

    def test_single_option_accepted(self):
        field = multi_choice_field(options=("only",))
        self.assertIsNone(validate_steps(wizard(step([field]))))


class PickerFieldTests(SimpleTestCase):
    """Pickers carry no config beyond id / type / show_if."""

    def test_every_picker_type_accepted_bare(self):
        for ftype in PICKER_TYPES:
            with self.subTest(ftype=ftype):
                steps = wizard(step([field_of_type(ftype, fid="p_" + ftype)]))
                self.assertIsNone(validate_steps(steps))

    def test_picker_rejects_text_only_keys(self):
        for ftype in PICKER_TYPES:
            for key in ("min_length", "max_length", "regex"):
                with self.subTest(ftype=ftype, key=key):
                    field = field_of_type(ftype, fid="p", **{key: 1})
                    steps = wizard(step([field]))
                    assert_steps_error(self, steps, "steps[0].fields[0]")

    def test_picker_rejects_number_only_keys(self):
        for ftype in PICKER_TYPES:
            with self.subTest(ftype=ftype):
                field = field_of_type(ftype, fid="p", min=1)
                steps = wizard(step([field]))
                assert_steps_error(self, steps, "steps[0].fields[0]")

    def test_picker_rejects_options(self):
        for ftype in PICKER_TYPES:
            with self.subTest(ftype=ftype):
                field = field_of_type(ftype, fid="p", options=["a", "b"])
                steps = wizard(step([field]))
                assert_steps_error(self, steps, "steps[0].fields[0]")


class ConditionShapeTests(SimpleTestCase):
    """A condition is {"field": id} plus exactly one operator."""

    def test_unknown_condition_key_rejected(self):
        show_if = {"field": "a", "matches": "x"}
        fields = [text_field("a"), text_field("b", show_if=show_if)]
        assert_steps_error(
            self, wizard(step(fields)), "steps[0].fields[1].show_if"
        )

    def test_condition_missing_field_rejected(self):
        steps = mutate_field(wizard(), "name", show_if={"equals": "x"})
        assert_steps_error(self, steps, "steps[0].fields[0].show_if")

    def test_condition_field_must_be_a_string(self):
        fields = [text_field("a"), text_field("b")]
        steps = mutate_field(wizard(step(fields)), "b", show_if={
            "field": 1, "equals": "x",
        })
        assert_steps_error(self, steps, "steps[0].fields[1].show_if")

    def test_condition_with_no_operator_rejected(self):
        fields = [text_field("a"), text_field("b")]
        steps = mutate_field(
            wizard(step(fields)), "b", show_if={"field": "a"}
        )
        assert_steps_error(self, steps, "steps[0].fields[1].show_if")

    def test_condition_with_two_operators_rejected(self):
        fields = [text_field("a"), text_field("b")]
        show_if = {"field": "a", "equals": "x", "not_empty": True}
        steps = mutate_field(wizard(step(fields)), "b", show_if=show_if)
        assert_steps_error(self, steps, "steps[0].fields[1].show_if")

    def test_in_operator_must_be_a_non_empty_list(self):
        for bad in ([], "x", None, 0):
            with self.subTest(bad=bad):
                fields = [text_field("a"), text_field("b")]
                show_if = {"field": "a", "in": bad}
                steps = mutate_field(
                    wizard(step(fields)), "b", show_if=show_if
                )
                assert_steps_error(self, steps, "steps[0].fields[1].show_if")

    def test_not_empty_operator_must_be_a_bool(self):
        for bad in ("true", 1, None):
            with self.subTest(bad=bad):
                fields = [text_field("a"), text_field("b")]
                show_if = {"field": "a", "not_empty": bad}
                steps = mutate_field(
                    wizard(step(fields)), "b", show_if=show_if
                )
                assert_steps_error(self, steps, "steps[0].fields[1].show_if")


class StepConditionTests(SimpleTestCase):
    """show_if on a step may only reference an earlier step's fields."""

    def test_valid_equals_accepted(self):
        steps = [
            step([choice_field("plan")], id="s1", title="A"),
            step(
                [text_field("seats")],
                id="s2",
                title="B",
                show_if={"field": "plan", "equals": "pro"},
            ),
        ]
        self.assertIsNone(validate_steps(steps))

    def test_valid_in_accepted(self):
        steps = [
            step([multi_choice_field("addons")], id="s1", title="A"),
            step(
                [text_field("extra")],
                id="s2",
                title="B",
                show_if={"field": "addons", "in": ["a", "b"]},
            ),
        ]
        self.assertIsNone(validate_steps(steps))

    def test_valid_not_empty_accepted(self):
        steps = [
            step([text_field("notes")], id="s1", title="A"),
            step(
                [text_field("more")],
                id="s2",
                title="B",
                show_if={"field": "notes", "not_empty": True},
            ),
        ]
        self.assertIsNone(validate_steps(steps))

    def test_equals_none_accepted(self):
        steps = [
            step([choice_field("plan")], id="s1", title="A"),
            step(
                [text_field("seats")],
                id="s2",
                title="B",
                show_if={"field": "plan", "equals": None},
            ),
        ]
        self.assertIsNone(validate_steps(steps))

    def test_condition_key_order_does_not_matter(self):
        earlier = step([text_field("name")], id="s1", title="A")
        later = {
            "show_if": {"field": "name", "not_empty": True},
            "id": "s2",
            "title": "B",
            "fields": [text_field("extra")],
        }
        self.assertIsNone(validate_steps([earlier, later]))

    def test_step_show_if_unknown_field_rejected(self):
        steps = mutate_step(
            wizard(), show_if={"field": "ghost", "equals": "x"}
        )
        assert_steps_error(self, steps, "steps[0].show_if")

    def test_step_show_if_cannot_reference_own_step(self):
        steps = wizard(step([text_field("name")], show_if={
            "field": "name", "equals": "x",
        }))
        assert_steps_error(self, steps, "steps[0].show_if")

    def test_step_show_if_cannot_reference_later_step(self):
        steps = [
            step(
                [text_field("a")],
                id="s1",
                title="A",
                show_if={"field": "b", "equals": "x"},
            ),
            step([text_field("b")], id="s2", title="B"),
        ]
        assert_steps_error(self, steps, "steps[0].show_if")


class FieldConditionTests(SimpleTestCase):
    """show_if on a field: earlier in the same step, or an earlier step."""

    def test_field_show_if_earlier_field_same_step_accepted(self):
        fields = [text_field("a"), text_field("b")]
        steps = mutate_field(
            wizard(step(fields)), "b", show_if={"field": "a", "equals": "x"}
        )
        self.assertIsNone(validate_steps(steps))

    def test_field_show_if_equals_none_accepted(self):
        fields = [text_field("a"), text_field("b")]
        steps = mutate_field(
            wizard(step(fields)), "b", show_if={"field": "a", "equals": None}
        )
        self.assertIsNone(validate_steps(steps))

    def test_field_show_if_earlier_step_accepted(self):
        steps = [
            step([text_field("a")], id="s1", title="A"),
            step([text_field("b")], id="s2", title="B"),
        ]
        steps = mutate_field(
            steps, "b", show_if={"field": "a", "not_empty": False}
        )
        self.assertIsNone(validate_steps(steps))

    def test_field_show_if_unknown_field_rejected(self):
        steps = mutate_field(
            wizard(), "name", show_if={"field": "ghost", "equals": "x"}
        )
        assert_steps_error(self, steps, "steps[0].fields[0].show_if")

    def test_field_show_if_self_reference_rejected(self):
        steps = mutate_field(
            wizard(), "name", show_if={"field": "name", "not_empty": True}
        )
        assert_steps_error(self, steps, "steps[0].fields[0].show_if")

    def test_field_show_if_forward_reference_same_step_rejected(self):
        fields = [text_field("a"), text_field("b")]
        steps = mutate_field(
            wizard(step(fields)), "a", show_if={"field": "b", "equals": "x"}
        )
        assert_steps_error(self, steps, "steps[0].fields[0].show_if")

    def test_field_show_if_forward_reference_other_step_rejected(self):
        steps = [
            step([text_field("a")], id="s1", title="A"),
            step([text_field("b")], id="s2", title="B"),
            step([text_field("c")], id="s3", title="C"),
        ]
        steps = mutate_field(
            steps, "b", show_if={"field": "c", "in": ["z"]}
        )
        assert_steps_error(self, steps, "steps[1].fields[0].show_if")
