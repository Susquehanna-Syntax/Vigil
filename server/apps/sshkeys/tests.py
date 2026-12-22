"""SSH key sets: which keys are taken, where they go, and that they leave again."""

import base64
from datetime import timedelta
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.tasks.models import Task

from .keys import KeyProblem, clean_keys, fingerprint
from .models import SshKeyPlacement, SshKeySet
from .placing import ACTION, FEATURE, reconcile

TOTP = "apps.accounts.totp.require_totp_confirmation"


def public(private) -> str:
    return private.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                             serialization.PublicFormat.OpenSSH).decode()


KEY = public(ed25519.Ed25519PrivateKey.generate()) + " sam@laptop"
KEY2 = public(ed25519.Ed25519PrivateKey.generate())


class KeyTests(SimpleTestCase):
    def test_keys_people_have(self):
        good = [KEY, KEY2, public(rsa.generate_private_key(65537, 3072)),
                *(public(ec.generate_private_key(c())) for c in (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1))]
        text = "# team\n\n" + "\r\n".join(good) + f"\n{KEY.split()[0]}   {KEY.split()[1]} again\n"
        self.assertEqual(clean_keys(text), good)
        self.assertRegex(fingerprint(KEY), r"^SHA256:[A-Za-z0-9+/]{43}$")

    def test_a_known_fingerprint(self):
        # ssh-keygen -lf on GitHub's published ed25519 host key.
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        self.assertEqual(fingerprint(key), "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")

    def test_keys_that_are_not(self):
        blob = KEY.split()[1]
        weak = public(rsa.generate_private_key(65537, 2048))  # nosemgrep: insufficient-rsa-key-size -- must be refused
        for bad, why in ((weak, "3072"), ('command="x" ' + KEY, "options"), ("ssh-dss " + blob, "type"),
                         ("ssh-rsa " + blob, "match"), ("ssh-ed25519 !!!!", "base64"),
                         ("ssh-ed25519 " + base64.b64encode(b"\0\0\0\xffabc").decode(), "short"),
                         ("-----BEGIN OPENSSH PRIVATE KEY-----", "private")):
            with self.assertRaises(KeyProblem) as caught:
                clean_keys(KEY2 + "\n" + bad)
            self.assertIn(why, str(caught.exception))
            self.assertIn("line 2", str(caught.exception))
        self.assertEqual(clean_keys(KEY2 + " a\x1b[2J\u202eb"), [KEY2 + " a[2Jb"])

    def test_the_agent_takes_what_is_accepted_here(self):
        import re
        from pathlib import Path

        source = (Path(__file__).resolve().parents[3] / "agent/vigil_agent/actions/sshkeys.py").read_text()
        block = source[source.index("_KEY = re.compile("):source.index("_BEGIN = ")]
        pattern = re.compile("".join(re.findall(r'r"(.*?)"', block)))
        for key in clean_keys("\n".join([KEY, KEY2, public(rsa.generate_private_key(65537, 4096)) + " x",
                                         public(ec.generate_private_key(ec.SECP521R1()))])):
            self.assertRegex(key, pattern)
            self.assertIsNotNone(pattern.fullmatch(key))


class _Case(TestCase):
    def setUp(self):
        self.host = self.make_host("web-1", "a")
        self.set = SshKeySet.objects.create(name="ops", tag="srv", user="deploy", keys=[KEY])

    def make_host(self, name, token, **extra):
        return Host.objects.create(**{
            "hostname": name, "agent_token": token * 64, "status": Host.Status.ONLINE, "os": "Debian 13",
            "mode": Host.Mode.MANAGED, "tags": ["srv"], "agent_features": [FEATURE],
            "agent_allowlist": [ACTION], **extra})

    def finish(self, state=Task.State.COMPLETED, output=""):
        """The hosts answer every open task; what each was asked."""
        tasks = Task.objects.filter(action=ACTION, state=Task.State.PENDING)
        asked = [(t.host.hostname, t.params["user"], t.params["keys"]) for t in tasks]
        tasks.update(state=state, result_output=output, dispatched_at=now(), completed_at=now())
        return asked

    def later(self):
        SshKeyPlacement.objects.update(sent_at=now() - timedelta(hours=7))


class PlacingTests(_Case):
    def test_placed_once_then_checked_again_later(self):
        self.assertEqual(reconcile(), 1)
        self.assertEqual(reconcile(), 0, "not while the first is on its way")
        self.assertEqual(self.finish(), [("web-1", "deploy", [KEY])])
        self.assertEqual(reconcile(), 0)
        self.later()
        self.assertEqual(reconcile(), 1)

    def test_a_change_goes_out_at_once(self):
        reconcile()
        self.finish()
        self.set.keys = [KEY, KEY2]
        self.set.save()
        reconcile()
        self.assertEqual(self.finish(), [("web-1", "deploy", [KEY, KEY2])])

    def test_a_change_made_while_a_task_is_out_waits_for_it(self):
        reconcile()
        SshKeySet.objects.update(keys=[KEY2])
        self.assertEqual(reconcile(), 0)
        self.assertEqual(SshKeyPlacement.objects.get().error, "")
        self.finish()
        reconcile()
        self.assertEqual(self.finish(), [("web-1", "deploy", [KEY2])])

    def test_a_host_that_needs_approval_again_is_sent_nothing(self):
        reconcile()
        self.finish()
        Host.objects.update(status=Host.Status.PENDING)
        self.assertEqual(reconcile(), 0)
        Host.objects.update(status=Host.Status.ONLINE)
        self.assertEqual(reconcile(), 0, "its keys are still in place")

    def test_keys_leave_when_they_should(self):
        def deleted(s):
            s.delete()

        def off(s):
            SshKeySet.objects.update(enabled=False)

        def tag(s):
            Host.objects.update(tags=["other"])

        for change in (off, tag, deleted):
            with self.subTest(change=change.__name__):
                SshKeySet.objects.update(enabled=True)
                Host.objects.update(tags=["srv"])
                SshKeyPlacement.objects.all().delete()
                reconcile()
                self.finish()
                change(self.set)
                reconcile()
                self.assertEqual(self.finish(Task.State.FAILED), [("web-1", "deploy", [])])
                reconcile()
                self.assertTrue(SshKeyPlacement.objects.exists(), "not forgotten until the host confirms")
                self.later()
                reconcile()
                self.assertEqual(self.finish(), [("web-1", "deploy", [])])
                reconcile()
                self.assertFalse(SshKeyPlacement.objects.exists())
                self.assertEqual(reconcile(), 0)

    def test_another_user_gets_them_and_the_first_loses_them(self):
        reconcile()
        self.finish()
        SshKeySet.objects.update(user="sam")
        reconcile()
        self.assertCountEqual(self.finish(), [("web-1", "deploy", []), ("web-1", "sam", [KEY])])

    def test_a_removal_is_never_exclusive(self):
        SshKeySet.objects.update(exclusive=True)
        reconcile()
        self.assertTrue(Task.objects.get().params["exclusive"])
        self.finish()
        SshKeySet.objects.all().delete()
        reconcile()
        self.assertFalse(Task.objects.get(state=Task.State.PENDING).params["exclusive"])

    def test_a_failure_waits_before_the_next_try(self):
        reconcile()
        self.finish(Task.State.FAILED, "[FAIL]\n.ssh is a link")
        self.assertEqual(reconcile(), 0)
        self.assertEqual(SshKeyPlacement.objects.get().error, ".ssh is a link")
        self.later()
        self.assertEqual(reconcile(), 1)

    def test_hosts_that_are_left_alone(self):
        Host.objects.all().delete()
        self.make_host("tagged-alike", "b", tags=["srv-old"])
        self.make_host("old-agent", "c", agent_features=[])
        self.make_host("not-allowed", "d", agent_allowlist=[])
        self.make_host("waiting", "e", status=Host.Status.PENDING)
        self.make_host("monitor", "f", mode=Host.Mode.MONITOR)
        self.assertEqual(reconcile(), 0)

    def test_nobody_can_build_a_task_with_it(self):
        from apps.tasks.registry import ACTION_REGISTRY, SERVER_ONLY_ACTIONS
        self.assertIn(ACTION, SERVER_ONLY_ACTIONS)
        self.assertNotIn(ACTION, ACTION_REGISTRY)


class ApiTests(_Case):
    url = "/api/v1/ssh-keys/"

    def client_as(self, role=Role.ADMIN):
        user = get_user_model().objects.create_user(f"u{get_user_model().objects.count()}", password="pw")
        UserProfile.objects.create(user=user, role=role)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def body(self, **extra):
        return {"name": "new", "tag": "srv", "user": "sam", "keys_text": KEY + "\n" + KEY2, "totp": "1", **extra}

    def test_every_change_needs_a_code(self):
        client, one = self.client_as(), f"{self.url}{self.set.pk}/"
        with patch(TOTP, return_value="wrong"):
            answers = [client.post(self.url, self.body(), format="json"),
                       client.patch(one, {"enabled": False}, format="json"), client.delete(one)]
        self.assertEqual([a.status_code for a in answers], [401] * 3)
        self.assertEqual(list(SshKeySet.objects.values_list("name", "enabled")), [("ops", True)])

    def test_changes(self):
        client = self.client_as()
        with patch(TOTP, return_value=None), patch("apps.sshkeys.tasks.reconcile_ssh_keys.delay") as again, \
                self.captureOnCommitCallbacks(execute=True):
            made = client.post(self.url, self.body(), format="json")
            one = f"{self.url}{made.json()['id']}/"
            renamed = client.patch(one, {"name": "renamed"}, format="json")
        self.assertEqual((made.status_code, again.call_count), (201, 2))
        self.assertEqual([k["comment"] for k in renamed.json()["keys"]], ["sam@laptop", ""])
        with patch(TOTP, return_value=None), patch("apps.sshkeys.tasks.reconcile_ssh_keys.delay"):
            self.assertEqual(client.delete(one).status_code, 204)
            for bad in ({"user": "a/b"}, {"user": ""}, {"tag": ""}, {"keys_text": "# none"}, {"keys_text": "x"},
                        {"name": "ops"}):
                self.assertEqual(client.post(self.url, self.body(**bad), format="json").status_code, 400, bad)

    def test_who(self):
        for role in (Role.VIEWER, Role.OPERATOR):
            self.assertEqual(self.client_as(role).get(self.url).status_code, 403)
        client = self.client_as()
        with patch(TOTP, return_value=None), patch("vigil.scoping.is_instance_admin", return_value=False):
            one = f"{self.url}{self.set.pk}/"
            for call in (client.post(self.url, self.body(), format="json"),
                         client.patch(one, {"enabled": False}, format="json"), client.delete(one)):
                self.assertEqual(call.status_code, 403)

    def test_only_placements_on_hosts_the_caller_is_an_admin_of(self):
        client = self.client_as()
        for name in ("mine", "theirs"):
            SshKeyPlacement.objects.create(host=self.make_host(name, name * 10), set_id=self.set.pk, set_name="ops",
                                           user="sam")
        with patch("apps.sshkeys.views.is_admin_of", side_effect=lambda _user, host: host.hostname == "mine"):
            rows = client.get(self.url).json()["placements"]
        self.assertEqual([row["hostname"] for row in rows], ["mine"])

    def test_what_the_page_says(self):
        client = self.client_as()

        def state():
            [row] = client.get(self.url).json()["placements"]
            return row["state"], row["detail"]

        reconcile()
        self.assertEqual(state(), ("waiting", ""))
        self.finish()
        reconcile()
        self.assertEqual(state(), ("applied", ""))
        SshKeySet.objects.update(keys=[KEY2])
        Host.objects.update(agent_allowlist=[])
        self.assertEqual(state()[0], "refused")
        SshKeySet.objects.update(enabled=False)
        self.assertEqual(state()[0], "removing")
