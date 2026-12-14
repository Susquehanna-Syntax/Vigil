"""Server half of lost-device lock and wipe (phase lock.1b).

device_lock/device_unlock/device_wipe are the agent actions from lock.1a;
the server only queues them, behind the host's own opt-in (the two flags the
agent reports at check-in), 2FA, and — for the wipe — a second admin's
approval inside 24 hours. A precondition that is known before the code is
spent is checked before the code is spent: a refused request must leave the
one-time code good for the retry.
"""
import secrets
from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.accounts.totp import generate_secret, generate_totp
from apps.hosts.models import DangerousActionApproval, Host
from apps.tasks.models import Task
from vigil.testsupport import requires_business


def _admin(username, role=Role.ADMIN):
    user = get_user_model().objects.create_user(username, password="pw")
    profile = UserProfile.objects.create(user=user, role=role)
    profile.totp_secret = generate_secret()
    profile.totp_confirmed_at = timezone.now()
    profile.save()
    return user


def _code(user):
    return generate_totp(UserProfile.objects.get(user=user).totp_secret)


def _host(name="laptop1", **overrides):
    fields = dict(hostname=name, agent_token=name + "-" + "t" * 32,
                  status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
                  agent_allowlist=["device_lock", "device_unlock"],
                  agent_features=["device_lock", "device_wipe_windows"],
                  agent_allow_device_lock=True, agent_allow_device_wipe=True,
                  os="Windows 11 Pro")
    fields.update(overrides)
    return Host.objects.create(**fields)


class LockTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = _admin("op1")
        self.client.force_authenticate(self.user)
        self.host = _host()

    def _post(self, suffix, body):
        return self.client.post(f"/api/v1/hosts/{self.host.id}/{suffix}", body, format="json")

    def test_lock_without_code_is_unauthorized_and_queues_nothing(self):
        resp = self._post("lock/", {"message": "found? call +1555"})
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(Task.objects.filter(host=self.host, action="device_lock").count(), 0)

    def test_lock_queues_the_action_with_the_message(self):
        resp = self._post("lock/", {"message": "found? call +1555", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 201, resp.data)
        task = Task.objects.get(host=self.host, action="device_lock")
        self.assertEqual(task.params["message"], "found? call +1555")
        self.assertEqual(task.state, Task.State.PENDING)

    def test_lock_needs_a_message(self):
        """Checked before the code is spent, so the dialog can fix the form and
        resend the same code."""
        code = _code(self.user)
        resp = self._post("lock/", {"totp": code})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("message", str(resp.data["error"]).lower())
        resp = self._post("lock/", {"message": "call me", "totp": code})
        self.assertEqual(resp.status_code, 201, resp.data)

    def test_lock_refused_when_the_agent_did_not_opt_in(self):
        self.host.agent_allow_device_lock = False
        self.host.save(update_fields=["agent_allow_device_lock"])
        resp = self._post("lock/", {"message": "call me", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("allow_device_lock", str(resp.data["error"]))

    def test_lock_refused_in_monitor_mode(self):
        self.host.mode = Host.Mode.MONITOR
        self.host.save(update_fields=["mode"])
        resp = self._post("lock/", {"message": "call me", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("monitor", str(resp.data["error"]))

    def test_lock_refused_until_the_agent_advertises_the_feature(self):
        self.host.agent_features = []
        self.host.save(update_fields=["agent_features"])
        resp = self._post("lock/", {"message": "call me", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("2027.1", str(resp.data["error"]))

    def test_a_live_lock_task_is_reported_without_spending_the_code(self):
        Task.objects.create(host=self.host, requested_by=self.user, action="device_lock",
                            params={"message": "call me"}, risk_level=Task.RiskLevel.HIGH,
                            state=Task.State.DISPATCHED, nonce=secrets.token_hex(32))
        code = _code(self.user)
        resp = self._post("lock/", {"message": "call me", "totp": code})
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.data["status"], "already_queued")
        # Same code, same request: the retry must not need a fresh one.
        resp = self._post("lock/", {"message": "call me", "totp": code})
        self.assertEqual(resp.status_code, 409)

    def test_viewer_is_refused(self):
        viewer = get_user_model().objects.create_user("watcher", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        client = APIClient()
        client.force_authenticate(viewer)
        resp = client.post(f"/api/v1/hosts/{self.host.id}/lock/",
                           {"message": "call me", "totp": "000000"}, format="json")
        self.assertEqual(resp.status_code, 403)

    def test_unlock_queues_the_action(self):
        resp = self._post("unlock/", {"totp": _code(self.user)})
        self.assertEqual(resp.status_code, 201, resp.data)
        self.assertTrue(Task.objects.filter(host=self.host, action="device_unlock").exists())

    def test_unlock_refused_without_the_opt_in(self):
        self.host.agent_allow_device_lock = False
        self.host.save(update_fields=["agent_allow_device_lock"])
        resp = self._post("unlock/", {"totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)


@requires_business
class LockAuditTests(TestCase):
    def setUp(self):
        from apps_business.audits.apps import wire
        wire()
        self.client = APIClient()
        self.user = _admin("op-audit")
        self.client.force_authenticate(self.user)
        self.host = _host("audit-laptop")

    def test_lock_writes_an_audit_row(self):
        from apps_business.audits.models import AuditEvent
        resp = self.client.post(f"/api/v1/hosts/{self.host.id}/lock/",
                                {"message": "call me", "totp": _code(self.user)}, format="json")
        self.assertEqual(resp.status_code, 201, resp.data)
        self.assertTrue(AuditEvent.objects.filter(action="host.device_lock",
                                                  target="audit-laptop").exists())

    def test_unlock_writes_an_audit_row(self):
        from apps_business.audits.models import AuditEvent
        self.client.post(f"/api/v1/hosts/{self.host.id}/unlock/",
                         {"totp": _code(self.user)}, format="json")
        self.assertTrue(AuditEvent.objects.filter(action="host.device_unlock",
                                                  target="audit-laptop").exists())


class WipeRequestTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = _admin("op-wipe")
        self.client.force_authenticate(self.user)
        self.host = _host()

    def _post(self, body):
        return self.client.post(f"/api/v1/hosts/{self.host.id}/wipe/request/", body, format="json")

    def test_wrong_typed_hostname_is_refused_before_the_code_is_spent(self):
        code = _code(self.user)
        resp = self._post({"confirm_hostname": "not-this-host", "totp": code})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("hostname", str(resp.data["error"]).lower())
        self.assertEqual(DangerousActionApproval.objects.count(), 0)
        # The retry with the right name and the SAME code must succeed.
        resp = self._post({"confirm_hostname": "laptop1", "totp": code})
        self.assertEqual(resp.status_code, 201, resp.data)

    def test_a_non_windows_host_cannot_be_wiped(self):
        self.host.os = "Ubuntu 24.04"
        self.host.save(update_fields=["os"])
        resp = self._post({"confirm_hostname": "laptop1", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Windows only", resp.data["error"])
        self.assertEqual(DangerousActionApproval.objects.count(), 0)

    def test_request_creates_a_24h_approval_and_queues_nothing(self):
        resp = self._post({"confirm_hostname": "laptop1", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 201, resp.data)
        approval = DangerousActionApproval.objects.get()
        self.assertEqual(approval.requester, self.user)
        self.assertIsNone(approval.approver)
        self.assertIsNone(approval.approved_at)
        self.assertEqual(approval.action, "device_wipe")
        self.assertLessEqual(abs(approval.expires_at - (timezone.now() + timedelta(hours=24))),
                             timedelta(minutes=5))
        self.assertEqual(Task.objects.filter(host=self.host, action="device_wipe").count(), 0)
        self.assertEqual(resp.data["approval_id"], str(approval.id))

    def test_wipe_refused_when_the_agent_did_not_opt_in(self):
        self.host.agent_allow_device_wipe = False
        self.host.save(update_fields=["agent_allow_device_wipe"])
        resp = self._post({"confirm_hostname": "laptop1", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("allow_device_wipe", str(resp.data["error"]))

    def test_wipe_refused_until_the_agent_advertises_the_feature(self):
        self.host.agent_features = ["device_lock"]
        self.host.save(update_fields=["agent_features"])
        resp = self._post({"confirm_hostname": "laptop1", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("2027.1", str(resp.data["error"]))

    def test_a_pending_request_is_not_duplicated_and_spends_nothing(self):
        DangerousActionApproval.objects.create(
            requester=self.user, host=self.host, action="device_wipe",
            expires_at=timezone.now() + timedelta(hours=12))
        resp = self._post({"confirm_hostname": "laptop1", "totp": _code(self.user)})
        self.assertEqual(resp.status_code, 409)

    def test_viewer_is_refused(self):
        viewer = get_user_model().objects.create_user("watcher2", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        client = APIClient()
        client.force_authenticate(viewer)
        resp = client.post(f"/api/v1/hosts/{self.host.id}/wipe/request/",
                           {"confirm_hostname": "laptop1", "totp": "000000"}, format="json")
        self.assertEqual(resp.status_code, 403)


class WipeApprovalTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.requester = _admin("asker")
        self.approver = _admin("approver")
        self.host = _host()
        self.approval = DangerousActionApproval.objects.create(
            requester=self.requester, host=self.host, action="device_wipe",
            expires_at=timezone.now() + timedelta(hours=24))

    def _approve(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client.post(
            f"/api/v1/hosts/{self.host.id}/wipe/approve/{self.approval.id}/",
            {"totp": _code(user)}, format="json")

    def test_requester_cannot_approve_their_own_request(self):
        resp = self._approve(self.requester)
        self.assertEqual(resp.status_code, 403)
        self.assertIn("cannot approve", str(resp.data["error"]))
        self.approval.refresh_from_db()
        self.assertIsNone(self.approval.approved_at)
        self.assertEqual(Task.objects.filter(action="device_wipe").count(), 0)

    def test_a_second_admins_approval_queues_the_wipe(self):
        resp = self._approve(self.approver)
        self.assertEqual(resp.status_code, 201, resp.data)
        self.approval.refresh_from_db()
        self.assertEqual(self.approval.approver, self.approver)
        self.assertIsNotNone(self.approval.approved_at)
        task = Task.objects.get(host=self.host, action="device_wipe")
        self.assertEqual(task.state, Task.State.PENDING)
        self.assertEqual(task.risk_level, Task.RiskLevel.HIGH)

    def test_approval_needs_the_approver_code(self):
        client = APIClient()
        client.force_authenticate(self.approver)
        resp = client.post(
            f"/api/v1/hosts/{self.host.id}/wipe/approve/{self.approval.id}/", {}, format="json")
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(Task.objects.filter(action="device_wipe").count(), 0)

    def test_an_expired_approval_is_gone(self):
        self.approval.expires_at = timezone.now() - timedelta(minutes=1)
        self.approval.save(update_fields=["expires_at"])
        resp = self._approve(self.approver)
        self.assertEqual(resp.status_code, 410)
        self.assertIn("expired", str(resp.data["error"]).lower())
        self.assertEqual(Task.objects.filter(action="device_wipe").count(), 0)

    def test_approving_twice_is_refused(self):
        self.assertEqual(self._approve(self.approver).status_code, 201)
        third = _admin("third")
        resp = self._approve(third)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(Task.objects.filter(action="device_wipe").count(), 1)

    def test_two_approvals_at_once_queue_one_wipe(self):
        # The other admin's approval lands after this request read the row
        # (still pending) and before it writes: only one wipe may be queued.
        from apps.accounts import totp as totp_mod

        third = _admin("third-racer")
        real = totp_mod.require_totp_confirmation

        def other_admin_wins(user, data):
            DangerousActionApproval.objects.filter(pk=self.approval.pk).update(
                approver=third, approved_at=timezone.now())
            return real(user, data)

        with mock.patch.object(totp_mod, "require_totp_confirmation", other_admin_wins):
            resp = self._approve(self.approver)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(Task.objects.filter(action="device_wipe").count(), 0)
        self.approval.refresh_from_db()
        self.assertEqual(self.approval.approver, third)

    def test_a_non_admin_cannot_approve(self):
        op = _admin("operator2", role=Role.OPERATOR)
        resp = self._approve(op)
        self.assertEqual(resp.status_code, 403)
        self.approval.refresh_from_db()
        self.assertIsNone(self.approval.approved_at)


@requires_business
class WipeAuditTests(TestCase):
    def setUp(self):
        from apps_business.audits.apps import wire
        wire()
        self.client = APIClient()
        self.requester = _admin("asker-a")
        self.approver = _admin("approver-a")
        self.host = _host("audit-wipe")
        self.client.force_authenticate(self.requester)

    def test_request_and_approval_each_write_an_audit_row(self):
        from apps_business.audits.models import AuditEvent
        resp = self.client.post(f"/api/v1/hosts/{self.host.id}/wipe/request/",
                                {"confirm_hostname": "audit-wipe", "totp": _code(self.requester)},
                                format="json")
        self.assertEqual(resp.status_code, 201, resp.data)
        approval_id = resp.data["approval_id"]
        client2 = APIClient()
        client2.force_authenticate(self.approver)
        resp = client2.post(f"/api/v1/hosts/{self.host.id}/wipe/approve/{approval_id}/",
                            {"totp": _code(self.approver)}, format="json")
        self.assertEqual(resp.status_code, 201, resp.data)
        self.assertTrue(AuditEvent.objects.filter(action="host.device_wipe_request",
                                                  target="audit-wipe").exists())
        self.assertTrue(AuditEvent.objects.filter(action="host.device_wipe",
                                                  target="audit-wipe").exists())


class CheckinDeviceFlagsTests(TestCase):
    def _checkin(self, host, **payload):
        return self.client.post("/api/v1/checkin",
                                {"hostname": host.hostname, "metrics": {}, **payload},
                                content_type="application/json",
                                HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")

    def test_checkin_stores_device_flags(self):
        host = _host("ci-flags", agent_allow_device_lock=False, agent_allow_device_wipe=False)
        self._checkin(host, allow_device_lock=True, allow_device_wipe=True)
        host.refresh_from_db()
        self.assertTrue(host.agent_allow_device_lock)
        self.assertTrue(host.agent_allow_device_wipe)

    def test_non_boolean_values_are_not_consent(self):
        host = _host("ci-flags2")
        self._checkin(host, allow_device_lock="false", allow_device_wipe="true")
        self._checkin(host)
        host.refresh_from_db()
        self.assertTrue(host.agent_allow_device_lock)
        self.assertTrue(host.agent_allow_device_wipe)


class LostModeBannerTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = _admin("op-banner")
        self.client.force_authenticate(self.user)
        self.host = _host("banner-laptop")

    def _locked_task(self, action="device_lock", completed_at=None, steps=None):
        return Task.objects.create(
            host=self.host, requested_by=self.user, action=action, params={},
            risk_level=Task.RiskLevel.HIGH, state=Task.State.COMPLETED,
            completed_at=completed_at or timezone.now(),
            result_output="Device locked; 2 account(s): alice, bob",
            result_data=steps if steps is not None else
            [{"id": "lock", "status": "done", "result": "Device locked; 2 account(s): alice, bob",
              "data": {"locked_users": ["alice", "bob"], "skipped_users": ["guest"],
                       "platform": "windows"}}],
            nonce=secrets.token_hex(32))

    def _lost(self):
        resp = self.client.get(f"/api/v1/hosts/{self.host.id}/")
        self.assertEqual(resp.status_code, 200)
        return resp.json()["lost_mode"]

    def test_a_completed_lock_makes_the_host_lost(self):
        self._locked_task()
        lost = self._lost()
        self.assertTrue(lost["locked"])
        self.assertEqual(lost["skipped_users"], [])

    def test_skipped_accounts_come_from_the_agents_output_line(self):
        # A single-action task reports text only; result_data stays empty.
        task = self._locked_task(steps={})
        task.result_output = ("Device locked; 2 account(s): alice, bob; skipped "
                              "(name not safe to pass to a command): we ird, gu$st")
        task.save(update_fields=["result_output"])
        self.assertEqual(self._lost()["skipped_users"], ["we ird", "gu$st"])

    def test_a_later_unlock_ends_the_lost_state(self):
        self._locked_task(completed_at=timezone.now() - timedelta(hours=2))
        self._locked_task(action="device_unlock")
        self.assertFalse(self._lost()["locked"])

    def test_failed_lock_tasks_do_not_claim_a_lock(self):
        task = self._locked_task()
        task.state = Task.State.FAILED
        task.save(update_fields=["state"])
        self.assertFalse(self._lost()["locked"])

    def test_pending_wipe_shows_in_the_state(self):
        DangerousActionApproval.objects.create(
            requester=self.user, host=self.host, action="device_wipe",
            expires_at=timezone.now() + timedelta(hours=12))
        self.assertTrue(self._lost()["wipe_pending"])
        DangerousActionApproval.objects.update(approved_at=timezone.now())
        self.assertFalse(self._lost()["wipe_pending"])

    def test_healthy_host_is_not_lost(self):
        lost = self._lost()
        self.assertEqual(lost["locked"], False)
        self.assertEqual(lost["wipe_pending"], False)

    def test_wipe_request_names_the_requester_while_pending(self):
        approval = DangerousActionApproval.objects.create(
            requester=self.user, host=self.host, action="device_wipe",
            expires_at=timezone.now() + timedelta(hours=12))
        req = self._lost()["wipe_request"]
        self.assertEqual(req["id"], approval.id)
        self.assertEqual(req["requester"], "op-banner")
        self.assertEqual(req["expires_at"], approval.expires_at.isoformat())

    def test_wipe_request_is_null_when_nothing_is_pending(self):
        self.assertIsNone(self._lost()["wipe_request"])
        DangerousActionApproval.objects.create(
            requester=self.user, host=self.host, action="device_wipe",
            expires_at=timezone.now() + timedelta(hours=12))
        DangerousActionApproval.objects.update(approved_at=timezone.now())
        self.assertIsNone(self._lost()["wipe_request"])
        DangerousActionApproval.objects.update(approved_at=None,
                                               expires_at=timezone.now() - timedelta(minutes=5))
        self.assertIsNone(self._lost()["wipe_request"])

    def test_detail_offers_the_agent_device_fields(self):
        # The drawer decides which lost-device controls to offer from these
        # (lock.1c), so the single-host read has to carry them.
        resp = self.client.get(f"/api/v1/hosts/{self.host.id}/")
        data = resp.json()
        self.assertIn("device_lock", data["agent_features"])
        self.assertTrue(data["agent_allow_device_lock"])
        self.assertTrue(data["agent_allow_device_wipe"])


class LostDevicePermissionsTests(TestCase):
    """The drawer offers only what the server would allow this user (lock.1c)."""

    def setUp(self):
        self.host = _host("perm-laptop")
        self.requester = _admin("asker")

    def _perms(self, user):
        client = APIClient()
        client.force_authenticate(user)
        resp = client.get(f"/api/v1/hosts/{self.host.id}/")
        self.assertEqual(resp.status_code, 200)
        return resp.json()["lost_device_permissions"]

    def test_a_viewer_may_do_nothing(self):
        self.assertEqual(self._perms(_admin("vic", role=Role.VIEWER)),
                         {"drive": False, "wipe": False, "approve": False})

    def test_an_operator_without_the_drive_capability_may_do_nothing(self):
        # hosts/update_agent is granted per site; a default operator lacks it,
        # and the lock endpoint refuses them the same way.
        self.assertEqual(self._perms(_admin("olga", role=Role.OPERATOR)),
                         {"drive": False, "wipe": False, "approve": False})

    def test_only_a_second_admin_may_approve_a_pending_wipe(self):
        self.assertFalse(self._perms(self.requester)["approve"])
        DangerousActionApproval.objects.create(
            requester=self.requester, host=self.host, action="device_wipe",
            expires_at=timezone.now() + timedelta(hours=12))
        self.assertFalse(self._perms(self.requester)["approve"])
        other = self._perms(_admin("second"))
        self.assertEqual(other, {"drive": True, "wipe": True, "approve": True})
