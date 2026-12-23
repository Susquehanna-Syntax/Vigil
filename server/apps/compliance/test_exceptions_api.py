"""Who may grant a benchmark exception, and who may only read it.

An exception is a policy statement — "this rule does not apply here" — so it is
authorized with the Policies module's ``edit`` verb: an install admin or a site
admin has it, a Viewer never does, and an Operator has it only where someone
granted ``policies:edit`` for that site. A Viewer must still be able to *see*
the exceptions that cover their hosts: an accepted risk that is invisible is
indistinguishable from a bug nobody triaged.
"""
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.compliance.models import ComplianceException
from apps.hosts.models import Host

User = get_user_model()

RULE = "xccdf_org.ssgproject.content_rule_sshd_disable_root"


def _body(host=None, **over):
    payload = {
        "rule_id": RULE,
        "reason": "Root SSH is banned at the jump host, per runbook SEC-12",
        "expires_at": (now() + timedelta(days=30)).isoformat(),
    }
    if host is not None:
        payload["hosts"] = [str(host.id)]
    payload.update(over)
    return payload


class ExceptionPermissionTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="web-01", os="Linux 6.9",
                                        agent_token="tok-rbac", status=Host.Status.ONLINE,
                                        mode=Host.Mode.MANAGED)

    def _login(self, role):
        user = User.objects.create_user(username=f"u-{role}", password="pw")
        UserProfile.objects.create(user=user, role=role)
        self.client.force_login(user)
        return user

    def test_a_viewer_may_read_but_not_grant(self):
        self._login(Role.VIEWER)
        ComplianceException.objects.create(
            rule_id=RULE, host=self.host, reason="already on record",
            expires_at=now() + timedelta(days=5))
        read = self.client.get(f"/api/v1/compliance/exceptions/?host={self.host.id}")
        self.assertEqual(read.status_code, 200)
        self.assertEqual(len(read.json()["exceptions"]), 1)

        refused = self.client.post("/api/v1/compliance/exceptions/", _body(self.host),
                                   content_type="application/json")
        self.assertEqual(refused.status_code, 403)
        self.assertIn("Policies", refused.json()["error"])
        self.assertEqual(ComplianceException.objects.count(), 1)

    def test_an_operator_needs_the_policies_grant(self):
        self._login(Role.OPERATOR)
        refused = self.client.post("/api/v1/compliance/exceptions/", _body(self.host),
                                   content_type="application/json")
        self.assertEqual(refused.status_code, 403)
        # The legacy operator set predates this module and deliberately does not
        # include it: turning the feature on must not retroactively let every
        # operator excuse rules.
        from apps.accounts.permissions import LEGACY_OPERATOR

        self.assertNotIn(("policies", "edit"), set(LEGACY_OPERATOR))
        self.assertEqual(ComplianceException.objects.count(), 0)

    def test_an_admin_grants_it(self):
        self._login(Role.ADMIN)
        created = self.client.post("/api/v1/compliance/exceptions/", _body(self.host),
                                   content_type="application/json")
        self.assertEqual(created.status_code, 201, created.content)
        [row] = created.json()["exceptions"]
        self.assertTrue(row["active"])
        self.assertEqual(row["created_by"], "u-admin")
        exc = ComplianceException.objects.get()
        self.assertEqual(exc.created_by.username, "u-admin")

    def test_an_admin_withdraws_it(self):
        self._login(Role.ADMIN)
        created = self.client.post("/api/v1/compliance/exceptions/", _body(self.host),
                                   content_type="application/json").json()["exceptions"][0]
        gone = self.client.delete(f"/api/v1/compliance/exceptions/{created['id']}/")
        self.assertEqual(gone.status_code, 200)
        self.assertFalse(ComplianceException.objects.exists())

    def test_several_hosts_get_one_each_and_a_second_time_renews_it(self):
        self._login(Role.ADMIN)
        other = Host.objects.create(hostname="web-02", agent_token="tok-2", status=Host.Status.ONLINE)
        ComplianceException.objects.create(rule_id=RULE, host=self.host, reason="ran out", expires_at=now() - timedelta(days=5))
        created = self.client.post("/api/v1/compliance/exceptions/", _body(hosts=[str(self.host.id), str(other.id)]),
                                   content_type="application/json")
        self.assertEqual(created.status_code, 201, created.content)
        self.assertEqual(ComplianceException.objects.active().count(), 2)
        self.assertEqual(ComplianceException.objects.count(), 2)

    def test_a_tag_scoped_exception_names_its_tags(self):
        self._login(Role.ADMIN)
        created = self.client.post("/api/v1/compliance/exceptions/",
                                   _body(None, tags=["prod"]),
                                   content_type="application/json")
        self.assertEqual(created.status_code, 201, created.content)
        exc = ComplianceException.objects.get()
        self.assertIsNone(exc.host_id)
        self.assertEqual([t.key for t in exc.tag_rows.all()], ["prod"])


class ExceptionValidationTests(TestCase):
    def setUp(self):
        self._login_admin = User.objects.create_user("validator", password="pw")
        UserProfile.objects.create(user=self._login_admin, role=Role.ADMIN)
        self.client.force_login(self._login_admin)

    def _post(self, **over):
        body = _body(**over)
        return self.client.post("/api/v1/compliance/exceptions/", body,
                                content_type="application/json")

    def test_a_reason_is_required(self):
        resp = self._post(reason="   ", host=Host.objects.create(
            hostname="h", agent_token="t-v", status=Host.Status.ONLINE))
        self.assertEqual(resp.status_code, 400)
        self.assertIn("reason", resp.json()["error"])

    def test_an_exception_must_cover_a_host_or_a_tag(self):
        resp = self._post()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("hosts or tags", resp.json()["error"])

    def test_the_expiry_must_be_in_the_future(self):
        target = Host.objects.create(hostname="past", agent_token="t-past",
                                     status=Host.Status.ONLINE)
        past = self._post(host=target, expires_at=(now() - timedelta(days=1)).isoformat())
        self.assertEqual(past.status_code, 400)
        self.assertIn("future", past.json()["error"])
        self.assertEqual(ComplianceException.objects.count(), 0)

    def test_an_exception_cannot_be_permanent(self):
        # The horizon is the model's: an exception outliving it is refused by the
        # view before full_clean() would have to say so.
        target = Host.objects.create(hostname="forever", agent_token="t-fvr",
                                     status=Host.Status.ONLINE)
        self.assertGreater(ComplianceException.MAX_DAYS, 365)
        forever = self._post(host=target, expires_at=(
            now() + timedelta(days=ComplianceException.MAX_DAYS + 10)).isoformat())
        self.assertEqual(forever.status_code, 400)
        self.assertIn(str(ComplianceException.MAX_DAYS), forever.json()["error"])
        self.assertEqual(ComplianceException.objects.count(), 0)

    def test_the_end_of_a_named_day_is_what_a_bare_date_means(self):
        """A date alone is the operator's calendar day, not a UTC instant.

        The install's timezone (``TIME_ZONE``, UTC here) says where that day ends:
        stored at its first second, the rule would count against the score all
        day while the operator believes it is excused until midnight — and read in
        UTC when the person typing it is not, the exception can even be spent
        before they saved it. So this asserts on the *duration* rather than on a
        wall-clock hour: an expiry named one day out must be worth more than a day
        and less than two, whatever either clock reads.
        """
        target = Host.objects.create(hostname="d3", agent_token="t-d3",
                                     status=Host.Status.ONLINE)
        tomorrow = (now().date() + timedelta(days=1)).isoformat()
        accepted = self._post(host=target, expires_at=tomorrow)
        self.assertEqual(accepted.status_code, 201, accepted.content)
        exc = ComplianceException.objects.get(rule_id=RULE, host=target)
        self.assertGreater(exc.expires_at, now() + timedelta(days=1))
        self.assertLessEqual(exc.expires_at, now() + timedelta(days=2))

    def test_an_unknown_os_is_refused(self):
        target = Host.objects.create(hostname="o", agent_token="t-o",
                                     status=Host.Status.ONLINE)
        resp = self._post(host=target, os="plan9")
        from unittest.mock import patch

        target = Host.objects.create(hostname="secret", agent_token="t-s",
                                     status=Host.Status.ONLINE)
        with patch("apps.compliance.views.scoping.filter_by_site", return_value=Host.objects.none()):
            resp = self._post(host=target)
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(ComplianceException.objects.filter(host=target).exists())
