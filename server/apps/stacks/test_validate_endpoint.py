"""QA-19: POST /api/v1/stacks/validate/ — the stack editor's live validator."""
import time

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase

from apps.accounts.models import Role, UserProfile
from apps.stacks.validation import describe_compose

GOOD = """services:
  web:
    image: nginx
    ports:
      - "80:80"
    environment:
      - DB_PASSWORD=${DB_PASSWORD}
      - TZ=${TZ:-UTC}
"""


class ValidateEndpointTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("a", password="x")
        UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.client.force_login(self.user)

    def _post(self, compose_yaml, env_keys=None):
        body = {"compose_yaml": compose_yaml}
        if env_keys is not None:
            body["env_keys"] = env_keys
        return self.client.post("/api/v1/stacks/validate/", body,
                                content_type="application/json")

    def test_a_good_file_lists_services_and_env(self):
        resp = self._post(GOOD, [])
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["error"], "")
        self.assertIsNone(body["line"])
        self.assertEqual(
            body["services"],
            [{"name": "web", "image": "nginx", "ports": ["80:80"], "build": False}])
        self.assertEqual(body["env_refs"], ["DB_PASSWORD", "TZ"])
        self.assertEqual(body["missing_env"], ["DB_PASSWORD"])

    def test_env_keys_satisfy_refs(self):
        body = self._post(GOOD, ["DB_PASSWORD"]).json()
        self.assertEqual(body["missing_env"], [])
        self.assertEqual(body["env_refs"], ["DB_PASSWORD", "TZ"])

    def test_bad_yaml_reports_a_line(self):
        resp = self._post("services:\n  web:\n    image: [\n")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertFalse(body["ok"])
        self.assertIn("not valid YAML", body["error"])
        self.assertIsInstance(body["line"], int)
        self.assertGreaterEqual(body["line"], 2)
        self.assertEqual(body["services"], [])

    def test_sandbox_refusals_come_through(self):
        body = self._post("services:\n  web:\n    image: nginx\n    privileged: true\n")
        self.assertEqual(body.status_code, 200)
        body = body.json()
        self.assertFalse(body["ok"])
        self.assertIn("privileged", body["error"])
        self.assertEqual(body["services"], [])

    def test_admin_only(self):
        viewer = get_user_model().objects.create_user("v", password="x")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        self.client.force_login(viewer)
        self.assertEqual(self._post(GOOD).status_code, 403)

    def test_double_dollar_is_not_a_ref(self):
        body = self._post("services:\n  web:\n    image: nginx\n"
                          "    command: echo $$HOME\n").json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["env_refs"], [])
        self.assertEqual(body["missing_env"], [])


class ProblemPlaceTests(SimpleTestCase):
    """What the editor marks in its gutter."""

    def _problems(self, text, keys=()):
        return [(p["severity"], p["line"], p["column"]) for p in describe_compose(text, keys)["problems"]]

    def test_a_refusal_points_at_the_key_it_names(self):
        text = "services:\n  db:\n    image: a\n  web:\n    image: b\n    privileged: true\n"
        self.assertEqual(self._problems(text), [("error", 6, 5)])

    def test_a_refusal_with_no_key_points_at_the_service(self):
        self.assertEqual(self._problems("services:\n  db:\n    image: a\n  web: nginx\n"), [("error", 4, 3)])

    def test_a_top_level_key(self):
        text = "services:\n  web:\n    image: a\ninclude:\n  - other.yaml\n"
        self.assertEqual(self._problems(text), [("error", 4, 1)])

    def test_bad_yaml_has_a_column(self):
        severity, line, column = self._problems("services:\n  web:\n    image: 'a\n")[0]
        self.assertEqual(severity, "error")
        self.assertGreaterEqual(line, 3)
        self.assertGreaterEqual(column, 1)

    def test_a_missing_variable_points_at_its_first_real_use(self):
        text = "services:\n  web:\n    image: a\n    command: echo $$TAG\n    hostname: h-${TAG}\n"
        self.assertEqual(self._problems(text), [("warning", 5, 17)])

    def test_unused_variables_are_only_noted(self):
        self.assertEqual(self._problems(GOOD, ["DB_PASSWORD", "OLD"]), [("info", None, None)])
        self.assertEqual(describe_compose(GOOD, ["DB_PASSWORD", "OLD"])["unused_env"], ["OLD"])

    def test_a_service_that_reads_the_env_file_uses_all_of_it(self):
        text = "services:\n  web:\n    image: a\n    env_file: .env\n"
        self.assertEqual(describe_compose(text, ["ANY"])["unused_env"], [])

    def test_repeated_anchors_stay_cheap(self):
        bomb = "x-a: &a [1]\n" + "".join(
            f"x-{n}: &n{n} [{', '.join([f'*n{n - 1}' if n else '*a'] * 9)}]\n" for n in range(40))
        started = time.monotonic()
        self.assertEqual(self._problems(bomb + "services:\n  web:\n    privileged: true\n")[0][0], "error")
        self.assertLess(time.monotonic() - started, 5)

    def test_a_crafted_file_is_checked_in_step_with_its_size(self):
        start = "services:\n  web:\n    image: a\n    command: "
        many = " ".join(f"$V{n}" for n in range(25000))
        for text in (start + many, start + "${A-" * 45000, "a: ${B}\n" * 2_000_000, start + "[" * 150_000):
            started = time.monotonic()
            answer = describe_compose(text)
            self.assertLess(time.monotonic() - started, 5)
        self.assertFalse(answer["ok"])
        self.assertEqual(len(describe_compose(start + many)["problems"]), 25000)
        self.assertEqual(describe_compose("a: ${B}\n" * 200_000)["env_refs"], [])
