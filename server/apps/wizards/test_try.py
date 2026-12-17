"""The builder's Try it endpoint: an unsaved definition, validated and rendered
by the same code a saved wizard uses, and nothing written.

The builder cannot preview a wizard it has not saved yet, so this endpoint takes
the definition itself. Its refusals are the save path's refusals, and its
answer is the preview's answer.
"""
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.response import Response
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.tasks.models import TaskDefinition
from apps.wizards import views
from apps.wizards.models import Wizard
from apps.wizards.steps import TYPE_CONFIG

from .test_api import BAD_SPEC_TEMPLATE, BAD_STEPS, STEPS, TASK_TEMPLATE

TRY = "/api/v1/wizards/try/"


def _user(name, role=Role.ADMIN):
    user = get_user_model().objects.create_user(name, password="x")
    UserProfile.objects.create(user=user, role=role)
    return user


def _body(**over):
    body = {"target": "task", "steps": STEPS, "template": TASK_TEMPLATE,
            "answers": {"svc": "nginx"}}
    body.update(over)
    return body


class TryEndpointTests(TestCase):
    def setUp(self):
        self.admin = _user("try-admin")
        self.client.force_login(self.admin)

    def post(self, body, client=None):
        return (client or self.client).post(TRY, body, content_type="application/json")

    def test_anonymous_refused(self):
        # The same refusal every other wizard endpoint gives a stranger.
        self.assertEqual(APIClient().post(TRY, _body(), format="json").status_code, 403)

    def test_renders_the_unsaved_definition_with_the_sample_answers(self):
        response = self.post(_body())
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual(body["errors"], [])
        self.assertEqual(body["object"]["actions"][0]["params"]["service_name"], "nginx")

    def test_saves_nothing(self):
        wizards = Wizard.objects.count()
        tasks = TaskDefinition.objects.count()
        self.post(_body())
        self.post(_body(template=BAD_SPEC_TEMPLATE))
        self.assertEqual(Wizard.objects.count(), wizards)
        self.assertEqual(TaskDefinition.objects.count(), tasks)

    def test_the_editor_refusal_comes_back_as_errors_not_a_failure(self):
        response = self.post(_body(template=BAD_SPEC_TEMPLATE))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["errors"])

    def test_a_bad_definition_is_refused_with_the_save_paths_errors(self):
        response = self.post(_body(steps=BAD_STEPS))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"],
                         ["steps[0].fields[0].type: must be one of "
                          + ", ".join(sorted(TYPE_CONFIG))])

    def test_a_missing_steps_list_is_refused(self):
        body = _body()
        del body["steps"]
        response = self.post(body)
        self.assertEqual(response.status_code, 400)
        self.assertIn("errors", response.json())

    def test_an_unknown_target_is_refused(self):
        response = self.post(_body(target="spaceship"))
        self.assertEqual(response.status_code, 400)
        self.assertTrue(any(e.startswith("target:") for e in response.json()["errors"]))

    def test_a_placeholder_for_a_missing_answer_is_refused(self):
        response = self.post(_body(answers={}))
        self.assertEqual(response.status_code, 400)
        self.assertTrue(response.json()["errors"])

    def test_an_unknown_placeholder_is_refused_before_any_answer(self):
        response = self.post(_body(template=TASK_TEMPLATE.replace("answers.svc", "answers.ghost")))
        self.assertEqual(response.status_code, 400)
        self.assertTrue(any("ghost" in e for e in response.json()["errors"]))

    def test_non_object_body_is_refused(self):
        response = self.client.post(TRY, ["not", "an", "object"], content_type="application/json")
        self.assertEqual(response.status_code, 400)


class TryPermissionTests(TestCase):
    def test_a_viewer_is_refused(self):
        client = APIClient()
        client.force_login(_user("try-viewer", Role.VIEWER))
        self.assertEqual(client.post(TRY, _body(), format="json").status_code, 403)

    def test_an_operator_is_refused_because_they_cannot_manage_wizards(self):
        client = APIClient()
        client.force_login(_user("try-op", Role.OPERATOR))
        response = client.post(TRY, _body(), format="json")
        self.assertEqual(response.status_code, 403)
        self.assertIn("error", response.json())

    def test_a_manager_is_refused_when_their_role_may_not_run_the_target(self):
        client = APIClient()
        client.force_login(_user("try-admin-task"))
        refusal = Response({"error": "no"}, status=403)
        with mock.patch.object(views, "author_denied", return_value=refusal):
            self.assertEqual(client.post(TRY, _body(), format="json").status_code, 403)
