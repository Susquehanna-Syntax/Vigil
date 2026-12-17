"""What a wizard must refuse: more authority than its runner has, documents
built to hang the server, and values the database cannot hold."""
import re
import time
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.automations.models import Automation
from apps.hosts.models import Host
from apps.policies.models import AppRule, UpdatePolicy
from apps.tasks.models import TaskDefinition
from apps.wizards.models import Wizard, WizardRun
from apps.wizards.render import RenderError, render_template, static_validate_template, validate_answers
from apps.wizards.steps import StepsError, validate_steps
from vigil.testsupport import requires_business

BASE = "/api/v1/wizards/"
POLICY = "name: '{{ answers.x }}'\n"
AUTOMATION = ("name: '{{ answers.x }}'\ntrigger: event\nevent: host_approved\n"
              "action_kind: task\ntask_definition: '%s'\n")
RULE = "policy: '%s'\napp: '{{ answers.x }}'\nstate: latest\n"
TASK = ("name: T\nrisk: low\nactions:\n  - id: c\n    type: check_service\n"
        "    params:\n      service_name: '{{ answers.x }}'\n")


def field(fid="x", ftype="text", **over):
    return {"id": fid, "type": ftype, **over}


def steps(*fields):
    return [{"id": "s", "title": "S", "fields": list(fields) or [field()]}]


def user(name, role=None, **kw):
    made = get_user_model().objects.create_user(name, password="x", **kw)
    if role:
        UserProfile.objects.create(user=made, role=role)
    return made


class Base(TestCase):
    def setUp(self):
        self.admin = user("root", is_staff=True)
        self.client.force_login(self.admin)
        self.definition = TaskDefinition.objects.create(
            name="Cleanup", owner=self.admin, yaml_source=TASK, parsed_spec={})
        self.policy = UpdatePolicy.objects.create(name="Base")

    def wizard(self, target, template, *fields, **over):
        return Wizard.objects.create(**{
            "name": target, "slug": f"w-{target}", "target": target, "steps": steps(*fields),
            "template": template, "created_by": self.admin, **over})

    def post(self, wizard, verb="create", **answers):
        return self.client.post(f"{BASE}{wizard.pk}/{verb}/", {"answers": answers},
                                content_type="application/json")

    def save(self, **over):
        return self.client.post(BASE, {"name": "W", "target": "task", "steps": steps(),
                                       "template": TASK, **over},
                                content_type="application/json")


class AuthorityTests(Base):
    def targets(self):
        return [self.wizard("automation", AUTOMATION % self.definition.pk),
                self.wizard("update_policy", POLICY),
                self.wizard("app_rule", RULE % self.policy.pk)]

    def test_running_never_grants_what_the_editor_would_refuse(self):
        wizards = self.targets()
        self.client.force_login(user("op", Role.OPERATOR))
        # Holding every wizard verb still leaves the target editor's own rule.
        with mock.patch("apps.wizards.views.can", return_value=True):
            for wizard in wizards:
                for verb in ("preview", "create"):
                    self.assertEqual(self.post(wizard, verb, x="vim").status_code, 403,
                                     (wizard.target, verb))
        self.assertFalse(Automation.objects.exists())
        self.assertEqual(UpdatePolicy.objects.count(), 1)
        self.assertFalse(AppRule.objects.exists())

    def test_an_administrator_creates_each_kind(self):
        for wizard in self.targets():
            reply = self.post(wizard, x="vim")
            self.assertEqual(reply.status_code, 201, (wizard.target, reply.content))
        self.assertEqual(WizardRun.objects.filter(status="created").count(), 3)

    def test_an_operator_sees_the_wizards_they_may_run(self):
        self.client.force_login(user("op", Role.OPERATOR))
        self.assertEqual(self.client.get(BASE).status_code, 200)
        self.assertEqual(self.save().status_code, 403)

    def test_a_two_factor_code_stays_used_when_the_create_fails_after_it(self):
        from apps.accounts.totp import generate_secret, generate_totp
        secret = generate_secret()
        UserProfile.objects.create(user=self.admin, role=Role.ADMIN, totp_secret=secret,
                                   totp_confirmed_at=now())
        wizard = self.wizard("update_policy", POLICY + "allow_high_risk: true\n")
        body = {"answers": {"x": "p"}, "totp": generate_totp(secret)}
        url = f"{BASE}{wizard.pk}/create/"
        with mock.patch("apps.policies.views.apply_fields", side_effect=TypeError):
            self.assertEqual(self.client.post(url, body, content_type="application/json").status_code, 400)
        again = self.client.post(url, body, content_type="application/json")
        self.assertEqual(again.status_code, 401, again.content)
        self.assertIn("already used", again.json()["detail"])

    def test_running_needs_the_run_verb_too(self):
        wizard = self.wizard("task", TASK)
        from apps.accounts.permissions import can
        with mock.patch("apps.wizards.views.can",
                        side_effect=lambda u, s, a, v: v != "run" and can(u, s, a, v)):
            self.assertEqual(self.post(wizard, x="nginx").status_code, 403)


@requires_business
class SiteAdministratorTests(Base):
    def test_a_site_administrator_cannot_change_every_sites_wizards(self):
        from apps_business.sites.models import Site, UserSiteRole
        wizard = self.wizard("task", TASK)
        dana = user("dana", Role.OPERATOR)
        UserSiteRole.objects.create(user=dana, role=Role.ADMIN,
                                    site=Site.objects.create(name="West", slug="west-wz"))
        self.client.force_login(dana)
        url = f"{BASE}{wizard.pk}/"
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(self.client.put(url, {"name": "mine"}, content_type="application/json").status_code, 403)
        self.assertEqual(self.client.delete(url).status_code, 403)
        self.assertEqual(self.save().status_code, 403)
        self.assertEqual(self.client.post(f"{BASE}import/", {"yaml": "name: x"},
                                          content_type="application/json").status_code, 403)


class HostileDocumentTests(Base):
    BOMB = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"{c}: &{c} [{','.join(['*' + p] * 9)}]\n" for p, c in zip("abcdefgh", "bcdefghi"))

    def test_yaml_aliases_are_refused_in_templates_and_imports(self):
        began = time.monotonic()
        self.assertTrue(static_validate_template(self.BOMB, steps()))
        self.assertEqual(self.save(template=self.BOMB).status_code, 400)
        self.assertEqual(self.client.post(f"{BASE}import/", {"yaml": self.BOMB},
                                          content_type="application/json").status_code, 400)
        self.assertEqual(self.save(template="a: &a [*a]").status_code, 400)
        self.assertLess(time.monotonic() - began, 5)

    def test_templates_that_break_the_parser_are_a_400(self):
        for text in ("[" * 5000, "when: 2026-13-45", "? [a]\n: b", "1: one", "x" * 70_000):
            self.assertEqual(self.save(template=text).status_code, 400, text[:20])

    def test_patterns_that_can_hang_are_refused(self):
        for pattern in (r"(?=(a+)+$)", r"(ab|ab)+$", r"(a|[ab][ab])+$", r"(a{0,30}){30}$",
                        r"(a|ab){30}$", r".*.*.*.*.*x",
                        r"^.{0,255}.{0,255}.{0,255}.{0,255}x$", r".*.*.*x",
                        r"^(.{0,200}b){4}$",
                        r"(?i)(ab|AB)+$", r"(?i:(ab|AB)+)$", r"^(?:(?=a)){4000000000}",
                        r"^(?:(?:^){1000}){1000}$", r"^((a{100}){100}){100}$",
                        r"^.*.*.*" + r"(?:^){1000}" * 30 + "x$", r"^.*.*.*a{200}b{200}x$",
                        "^" + "(a|bc)" * 60, "a" * 501, r"^(a?){5}$", r"^(^){9}$",
                        r"(?=a)b", r"(a)\1", r"(a)?(?(1)b|c)", r"(?>a+)b"):
            with self.subTest(pattern=pattern), self.assertRaises(StepsError):
                validate_steps(steps(field(regex=pattern)))

    def test_a_pattern_is_measured_before_it_is_compiled(self):
        with mock.patch("apps.wizards.steps.re.compile") as compiled, self.assertRaises(StepsError):
            validate_steps(steps(field(regex="a" * 501)))
        compiled.assert_not_called()

    def test_a_pattern_python_cannot_compile_is_a_refusal(self):
        for pattern in ("a{99999999999999999999}", "(" * 250 + "a" + ")" * 250, "(a"):
            with self.subTest(pattern=pattern[:20]), self.assertRaises(StepsError):
                validate_steps(steps(field(regex=pattern)))

    def test_the_patterns_of_a_wizard_share_one_limit(self):
        costly = [dict(field(regex="^.*a.*b.*c$"), id=f"f{i}") for i in range(30)]
        validate_steps(steps(costly[0]))
        with self.assertRaisesMessage(StepsError, "too slow together"):
            validate_steps(steps(*costly))
        validate_steps(steps(*[dict(field(regex=r"^\S+@\S+\.\S+$"), id=f"f{i}") for i in range(10)]))

    def test_everyday_patterns_are_accepted(self):
        for pattern in (r"^(\d{1,3}\.){3}\d{1,3}$", r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$",
                        r"^[a-z_][a-z0-9_-]{0,31}$", r"^\S+@\S+\.\S+$", r"^(foo|bar)+$"):
            with self.subTest(pattern=pattern):
                validate_steps(steps(field(regex=pattern)))
                began = time.monotonic()
                for text in ("a" * 255, "1." * 127, "a@" * 127, "foo" * 84 + "!"):
                    re.search(pattern, text)
                self.assertLess(time.monotonic() - began, 5)

    def test_an_answer_checked_against_a_pattern_is_short(self):
        with self.assertRaises(RenderError):
            validate_answers(steps(field(regex="^a.*b$")), {"x": "a" * 300})


class StorableTests(Base):
    def test_values_too_long_for_their_column_are_named(self):
        for key, value in (("name", "n" * 121), ("slug", "s" * 121), ("slug", "Not A Slug"),
                           ("icon", "i" * 65), ("description", "d" * 2001)):
            reply = self.save(**{key: value})
            self.assertEqual(reply.status_code, 400, key)
            self.assertTrue(reply.json()["errors"][0].startswith(f"{key}:"), reply.json())

    def test_nul_characters_are_refused_everywhere(self):
        self.assertEqual(self.save(name="a\x00b").status_code, 400)
        self.assertEqual(self.save(steps=steps(field(label="a\x00b"))).status_code, 400)
        self.assertEqual(self.post(self.wizard("task", TASK), x="a\x00b").status_code, 400)

    def test_a_number_must_be_finite(self):
        for value in (float("nan"), float("inf")):
            with self.assertRaises(RenderError):
                validate_answers(steps(field(ftype="number")), {"x": value})

    def test_only_the_questions_asked_are_recorded(self):
        wizard = self.wizard("task", TASK, field(), field("more", "bool"),
                             field("extra", show_if={"field": "more", "equals": True}))
        reply = self.post(wizard, x="nginx", more=False, extra="typed, then hidden")
        self.assertEqual(reply.status_code, 201, reply.content)
        self.assertEqual(WizardRun.objects.get().answers, {"x": "nginx", "more": False})

    def test_a_wrongly_typed_result_is_a_400_not_a_crash(self):
        for target, template in (("automation", "name: '{{ answers.n }}'\n"),
                                 ("automation", "name: a\nevent_tags: 5\n"),
                                 ("automation", "name: a\ntask_definition: nonsense\n"),
                                 ("update_policy", "name: p\nsite_id: [1]\ntarget_tags: 5\n")):
            wizard = self.wizard(target, template, field("n", "number"), slug=f"w{time.monotonic_ns()}")
            with self.subTest(template=template):
                self.assertEqual(self.post(wizard, n=5).status_code, 400)
                preview = self.post(wizard, "preview", n=5)
                self.assertEqual(preview.status_code, 200)
                self.assertTrue(preview.json()["errors"])

    def test_an_app_already_in_the_policy_is_refused(self):
        wizard = self.wizard("app_rule", RULE % self.policy.pk)
        self.assertEqual(self.post(wizard, x="vim").status_code, 201)
        self.assertTrue(self.post(wizard, "preview", x="vim").json()["errors"])
        self.assertEqual(self.post(wizard, x="vim").status_code, 400)
        self.assertEqual(self.policy.app_rules.count(), 1)


class FieldSettingsTests(TestCase):
    def test_label_help_required_and_default_are_accepted(self):
        validate_steps(steps(field(label="Service", help="The unit", required=False, default="ssh")))

    def test_each_is_checked(self):
        for bad in ({"label": 5}, {"label": "l" * 201}, {"help": []}, {"required": "yes"},
                    {"default": 5}, {"default": "toolong", "max_length": 3}):
            with self.subTest(bad=bad), self.assertRaises(StepsError) as caught:
                validate_steps(steps(field(**bad)))
            self.assertIn("steps[0].fields[0]", str(caught.exception))
        with self.assertRaises(StepsError):
            validate_steps(steps(field(ftype="host", default="web-1")))

    def test_a_default_answers_for_a_question_left_alone(self):
        self.assertEqual(render_template("a: '{{ answers.x }}'", steps(field(default="ssh")), {}), {"a": "ssh"})

    def test_a_required_question_needs_an_answer_even_when_conditional(self):
        shown = steps(field("more", "bool"), field(show_if={"field": "more", "equals": True}))
        for answers in ({"more": True}, {"more": True, "x": ""}):
            with self.assertRaises(RenderError) as caught:
                render_template("a: b", shown, answers)
            self.assertEqual(caught.exception.errors, ["answers.x: required"])

    def test_an_optional_question_may_be_left_empty(self):
        asked = steps(field(required=False), field("h", "host", required=False),
                      field("hs", "hosts", required=False))
        out = render_template(
            "a: '{{ answers.x }}'\nb: 'say {{ answers.x }}!'\nc: '{{ answers.h.name }}'\n"
            "d: '{{ answers.hs }}'\ne:\n  $if: {field: x, not_empty: true}\n  k: v\n", asked, {"x": ""})
        self.assertEqual(out, {"a": None, "b": "say !", "c": None, "d": []})

    def test_a_hidden_answer_does_not_reveal_another_question(self):
        chain = steps(field("a", "bool"),
                      field("b", "bool", show_if={"field": "a", "equals": True}),
                      field("c", show_if={"field": "b", "equals": True}))
        self.assertEqual(dict(validate_answers(chain, {"a": False, "b": True})), {"a": False})

    def test_if_compares_a_picker_by_its_id(self):
        host = Host.objects.create(hostname="web-1", agent_token="tok-wz")
        out = render_template("a:\n  $if: {field: h, equals: '%s'}\n  k: v\n" % host.pk,
                              steps(field("h", "host")), {"h": str(host.pk)})
        self.assertEqual(out, {"a": {"k": "v"}})

    def test_a_host_is_listed_once(self):
        host = Host.objects.create(hostname="web-1", agent_token="tok-wz")
        with self.assertRaises(RenderError):
            validate_answers(steps(field("h", "hosts")), {"h": [str(host.pk)] * 2})
