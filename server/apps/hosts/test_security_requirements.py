"""103.2: site security requirements — the alerts they raise, and the fleet CSV.

Rules under test: a requirement raises one rule-less alert per check
(``security:<check>:<host>``) and resolves it on compliance; a stale or null
snapshot is never evidence of anything, so it raises nothing and resolves
nothing; and a host that never reported a posture is "not reported" in the
CSV — never non-compliant, never a blank lie.
"""

from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import Alert
from apps.alerts.tasks import evaluate_security_requirements
from vigil import scoping
from vigil.testsupport import requires_business

from .models import Host, SecurityRequirement

REQUIREMENTS_URL = "/api/v1/hosts/security/requirements/"
CSV_URL = "/api/v1/hosts/security/posture.csv"

_COMPLIANT = {
    "av": {"products": [{"name": "Microsoft Defender Antivirus", "enabled": True}],
           "defender": {"signature_age_days": 1,
                        "signature_updated_at": "2026-12-14T04:00:00+00:00"}},
    "encryption": {"volumes": [{"mount": "C:", "method": "XTS-AES-256", "protected": True},
                               {"mount": "D:", "method": "", "protected": True}]},
    "local_admins": {"group": "Administrators", "members": ["CORP\\admin"], "count": 1},
}


def _user(name, role):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


class _EvaluatorCase(TestCase):
    def setUp(self):
        self.req = SecurityRequirement.objects.create(
            site_id=None, require_av=True, max_signature_age_days=7,
            require_encryption=True, max_local_admins=2, enabled=True)

    def _host(self, name, posture, at=None):
        host = Host.objects.create(
            hostname=name, ip_address="10.98.0.7", agent_token=f"tok-{name}",
            status=Host.Status.ONLINE, mode="managed")
        host.security_posture = posture
        host.security_posture_at = at if at is not None else now()
        host.save(update_fields=["security_posture", "security_posture_at"])
        return host

    def _open(self, host, check):
        return Alert.objects.filter(host=host, rule=None, source_key=f"security:{check}:{host.id}",
                                    state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED])


class RequirementAlertTests(_EvaluatorCase):
    def test_av_off_raises_on_the_next_evaluation(self):
        host = self._host("sec-av-off", {**_COMPLIANT, "av": {
            "products": [{"name": "Norte Security Agent", "enabled": False}]}})
        evaluate_security_requirements()
        alert = self._open(host, "av").get()
        self.assertIsNone(alert.rule)
        self.assertEqual(alert.severity, "warning")
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertFalse(self._open(host, "encryption").exists())
        self.assertFalse(self._open(host, "admins").exists())

    def test_a_stale_signature_age_raises_the_av_check(self):
        host = self._host("sec-sig", {**_COMPLIANT, "av": {
            "products": [{"name": "Microsoft Defender Antivirus", "enabled": True}],
            "defender": {"signature_age_days": 30, "signature_updated_at": None}}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)

    def test_defenders_age_does_not_count_while_another_antivirus_is_on(self):
        old = {"signature_age_days": 400, "signature_updated_at": None}
        other = {"name": "Other AV", "enabled": True}
        host = self._host("sec-other-av", {**_COMPLIANT, "av": {"defender": old, "products": [
            {"name": "Windows Defender", "enabled": False}, other]}})
        both = self._host("sec-both-av", {**_COMPLIANT, "av": {"defender": old, "products": [
            {"name": "Windows Defender", "enabled": True}, other]}})
        evaluate_security_requirements()
        self.assertFalse(self._open(host, "av").exists())
        self.assertTrue(self._open(both, "av").exists())

    def test_a_section_that_stops_arriving_goes_stale_on_its_own(self):
        from .security_posture import fresh_posture, ingest_security_posture

        host = self._host("sec-partial", None)
        ingest_security_posture(host, _COMPLIANT)
        late = now() + timedelta(hours=3)
        with patch("apps.hosts.security_posture.timezone.now", lambda: late):
            ingest_security_posture(host, {"av": _COMPLIANT["av"]})
            self.assertEqual(set(fresh_posture(host)), {"av"})

    def test_an_unknown_answer_does_not_close_an_alert(self):
        off = {"volumes": [{"mount": "C:", "method": "", "protected": False}]}
        host = self._host("sec-unknown", {**_COMPLIANT, "encryption": off})
        evaluate_security_requirements()
        for encryption in ({"volumes": [{"mount": "C:", "method": "", "protected": None}]}, None):
            posture = {**_COMPLIANT, "encryption": encryption}
            Host.objects.filter(pk=host.pk).update(security_posture=posture)
            evaluate_security_requirements()
            self.assertTrue(self._open(host, "encryption").exists())

    def test_another_hosts_alert_cannot_pose_as_this_ones(self):
        bad = {**_COMPLIANT, "av": {"products": [{"name": "X", "enabled": False}]}}
        host, other = self._host("sec-victim", bad), self._host("sec-forger", _COMPLIANT)
        forged = Alert.objects.create(host=other, rule=None, state=Alert.State.FIRING, severity="info",
                                      message="mine", source_key=f"security:av:{host.pk}")
        evaluate_security_requirements()
        self.assertTrue(self._open(host, "av").exists())
        forged.refresh_from_db()
        self.assertEqual(forged.state, Alert.State.FIRING)

    def test_a_task_cannot_open_or_close_vigils_own_alerts(self):
        from types import SimpleNamespace

        from apps.alerts.task_actions import _raise, _resolve

        host = self._host("sec-task", {**_COMPLIANT, "av": {"products": [{"name": "X", "enabled": False}]}})
        task = SimpleNamespace(pk=1, host=host)

        def step(key):
            return {"params": {"key": key, "severity": "info", "message": "m"}}

        own = [f"security:av:{host.pk}", f"service:{host.pk}:{host.pk}", f"logreview:{host.pk}"]
        for key in own:
            _raise(task, step(key), {})
        self.assertFalse(Alert.objects.exists())
        evaluate_security_requirements()
        _resolve(task, step(own[0]), {})
        self.assertTrue(self._open(host, "av").exists())
        _raise(task, step("service:nginx"), {})
        self.assertTrue(Alert.objects.filter(source_key="service:nginx").exists())

    def test_maintenance_and_unapproved_hosts_raise_nothing(self):
        from apps.alerts.models import MaintenanceWindow

        bad = {**_COMPLIANT, "av": {"products": [{"name": "X", "enabled": False}]}}
        rebuilding = self._host("sec-rebuild", bad)
        Host.objects.filter(pk=rebuilding.pk).update(maintenance_until=now() + timedelta(hours=1))
        for status in (Host.Status.PENDING, Host.Status.REJECTED):
            Host.objects.filter(pk=self._host(f"sec-{status}", bad).pk).update(status=status)
        planned = self._host("sec-window", bad)
        Host.objects.filter(pk=planned.pk).update(tags=["patching"])
        MaintenanceWindow.objects.create(name="w", tags=["patching"],
                                         starts_at=now() - timedelta(hours=1), ends_at=now() + timedelta(hours=1))
        evaluate_security_requirements()
        self.assertFalse(Alert.objects.exists())

    def test_a_fresh_signature_does_not_raise(self):
        self._host("sec-sig-ok", _COMPLIANT)
        evaluate_security_requirements()
        self.assertEqual(Alert.objects.count(), 0)

    def test_encryption_with_one_unprotected_volume_raises(self):
        host = self._host("sec-enc", {**_COMPLIANT, "encryption": {"volumes": [
            {"mount": "C:", "method": "XTS-AES-256", "protected": True},
            {"mount": "E:", "method": "", "protected": False}]}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "encryption").count(), 1)
        self.assertFalse(self._open(host, "av").exists())

    def test_unknown_protection_is_not_a_violation(self):
        self._host("sec-enc-unknown", {**_COMPLIANT, "encryption": {"volumes": [
            {"mount": "C:", "method": "", "protected": None}]}})
        evaluate_security_requirements()
        self.assertEqual(Alert.objects.count(), 0)

    def test_more_local_admins_than_the_cap_raises(self):
        host = self._host("sec-adm", {**_COMPLIANT, "local_admins": {
            "group": "Administrators",
            "members": ["a", "b", "c"], "count": 3}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "admins").count(), 1)

    def test_exactly_at_the_cap_does_not_raise(self):
        self._host("sec-adm-cap", {**_COMPLIANT, "local_admins": {
            "group": "Administrators", "members": ["a", "b"], "count": 2}})
        evaluate_security_requirements()
        self.assertEqual(Alert.objects.count(), 0)

    def test_a_zero_admin_cap_is_still_a_cap(self):
        self.req.require_av = False
        self.req.require_encryption = False
        self.req.max_local_admins = 0
        self.req.save(update_fields=["require_av", "require_encryption", "max_local_admins"])
        host = self._host("sec-adm-zero", {**_COMPLIANT, "local_admins": {
            "group": "Administrators", "members": ["root"], "count": 1}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "admins").count(), 1)

    def test_a_compliant_host_resolves(self):
        host = self._host("sec-fix", {**_COMPLIANT, "av": {
            "products": [{"name": "Defender", "enabled": False}]}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)
        host.security_posture = _COMPLIANT
        host.security_posture_at = now()
        host.save(update_fields=["security_posture", "security_posture_at"])
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 0)
        resolved = Alert.objects.filter(host=host, source_key=f"security:av:{host.id}").get()
        self.assertEqual(resolved.state, Alert.State.RESOLVED)
        self.assertIsNotNone(resolved.resolved_at)

    def test_one_alert_per_check(self):
        host = self._host("sec-dupe", {**_COMPLIANT,
                                       "av": {"products": [{"name": "X", "enabled": False}]},
                                       "encryption": {"volumes": [
                                           {"mount": "C:", "method": "", "protected": False}]}})
        evaluate_security_requirements()
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)
        self.assertEqual(self._open(host, "encryption").count(), 1)
        self.assertEqual(Alert.objects.filter(host=host).count(), 2)

    def test_a_stale_snapshot_raises_nothing(self):
        stale = now() - timedelta(hours=3)  # older than 2x the hourly refresh
        self._host("sec-stale", {**_COMPLIANT, "av": {
            "products": [{"name": "X", "enabled": False}]}}, at=stale)
        evaluate_security_requirements()
        self.assertEqual(Alert.objects.count(), 0)

    def test_a_stale_snapshot_does_not_resolve_either(self):
        """Old data is not evidence of compliance: yesterday's violation stays open."""
        host = self._host("sec-stale-open", {**_COMPLIANT, "av": {
            "products": [{"name": "X", "enabled": False}]}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)
        Host.objects.filter(pk=host.pk).update(security_posture_at=now() - timedelta(hours=3))
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)

    def test_a_null_snapshot_raises_nothing(self):
        self._host("sec-null", None)
        evaluate_security_requirements()
        self.assertEqual(Alert.objects.count(), 0)

    def test_turning_a_requirement_off_resolves_only_its_check(self):
        host = self._host("sec-partial", {**_COMPLIANT,
                                          "av": {"products": [{"name": "X", "enabled": False}]},
                                          "encryption": {"volumes": [
                                              {"mount": "C:", "method": "", "protected": False}]}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)
        self.req.require_av = False
        self.req.save(update_fields=["require_av"])
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 0)
        self.assertEqual(self._open(host, "encryption").count(), 1)

    def test_a_disabled_row_resolves_every_check(self):
        host = self._host("sec-off", {**_COMPLIANT, "av": {
            "products": [{"name": "X", "enabled": False}]}})
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 1)
        self.req.enabled = False
        self.req.save(update_fields=["enabled"])
        evaluate_security_requirements()
        self.assertEqual(self._open(host, "av").count(), 0)

    def test_a_site_row_wins_over_the_global_one(self):
        if scoping._sites_models() is None:
            self.skipTest("the Business sites app is not installed")
        from apps_business.sites.models import HostSiteAssignment, Site
        site = Site.objects.create(name="West", slug="west")
        host = self._host("sec-site", {**_COMPLIANT, "av": {
            "products": [{"name": "X", "enabled": False}]}})
        HostSiteAssignment.objects.create(host=host, site=site)
        SecurityRequirement.objects.create(
            site_id=site.pk, require_av=False, require_encryption=False,
            max_local_admins=None, enabled=True)
        evaluate_security_requirements()
        self.assertEqual(Alert.objects.filter(host=host).count(), 0)


class SecurityRequirementApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.admin = _user("sec-admin", Role.ADMIN)

    def test_an_admin_creates_updates_and_deletes_a_requirement(self):
        self.client.force_authenticate(self.admin)
        answer = self.client.post(REQUIREMENTS_URL, {
            "require_av": True, "max_signature_age_days": 14,
            "require_encryption": True, "max_local_admins": 3, "enabled": True},
            format="json")
        self.assertEqual(answer.status_code, 201, answer.data)
        row = answer.data
        self.assertIsNone(row["site_id"])
        self.assertEqual(row["max_signature_age_days"], 14)
        detail = self.client.get(f"{REQUIREMENTS_URL}{row['id']}/")
        self.assertEqual(detail.status_code, 200)
        patched = self.client.patch(f"{REQUIREMENTS_URL}{row['id']}/",
                                    {"max_local_admins": None}, format="json")
        self.assertEqual(patched.status_code, 200, patched.data)
        self.assertIsNone(patched.data["max_local_admins"])
        listed = self.client.get(REQUIREMENTS_URL).data
        self.assertEqual([r["id"] for r in listed], [row["id"]])
        self.assertEqual(self.client.delete(f"{REQUIREMENTS_URL}{row['id']}/").status_code, 204)
        self.assertEqual(self.client.get(REQUIREMENTS_URL).data, [])

    def test_one_requirement_per_site(self):
        self.client.force_authenticate(self.admin)
        self.assertEqual(self.client.post(REQUIREMENTS_URL, {"require_av": True}, format="json").status_code, 201)
        answer = self.client.post(REQUIREMENTS_URL, {"require_encryption": True}, format="json")
        self.assertEqual(answer.status_code, 400)
        self.assertIn("already has", answer.data["error"])

    def test_a_flag_must_be_a_real_boolean(self):
        self.client.force_authenticate(self.admin)
        answer = self.client.post(REQUIREMENTS_URL, {"require_av": "false"}, format="json")
        self.assertEqual(answer.status_code, 400)

    def test_a_bad_number_is_refused(self):
        self.client.force_authenticate(self.admin)
        self.assertEqual(self.client.post(
            REQUIREMENTS_URL, {"max_signature_age_days": -1}, format="json").status_code, 400)
        self.assertEqual(self.client.post(
            REQUIREMENTS_URL, {"max_local_admins": "many"}, format="json").status_code, 400)

    def test_an_omitted_field_keeps_its_default_on_create(self):
        self.client.force_authenticate(self.admin)
        answer = self.client.post(REQUIREMENTS_URL, {"require_av": True}, format="json")
        self.assertEqual(answer.status_code, 201, getattr(answer, "data", answer))
        self.assertIs(answer.data["require_av"], True)
        self.assertIs(answer.data["require_encryption"], False)
        self.assertIs(answer.data["enabled"], True)
        self.assertEqual(answer.data["max_signature_age_days"], 7)
        self.assertIsNone(answer.data["max_local_admins"])

    def test_the_api_is_admin_only(self):
        operator = _user("sec-op", Role.OPERATOR)
        self.client.force_authenticate(operator)
        self.assertEqual(self.client.get(REQUIREMENTS_URL).status_code, 403)
        self.assertEqual(self.client.post(REQUIREMENTS_URL, {"require_av": True},
                                          format="json").status_code, 403)


class FleetPostureCsvTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.admin = _user("csv-admin", Role.ADMIN)
        self.client.force_authenticate(self.admin)

    def _host(self, name, posture, at=None):
        host = Host.objects.create(
            hostname=name, ip_address="10.98.0.8", agent_token=f"csv-{name}",
            status=Host.Status.ONLINE, mode="managed")
        host.security_posture = posture
        host.security_posture_at = at if at is not None else now()
        host.save(update_fields=["security_posture", "security_posture_at"])
        return host

    def _csv_lines(self):
        answer = self.client.get(CSV_URL)
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer["Content-Type"], "text/csv")
        return answer.content.decode("utf-8").strip().splitlines()

    def test_csv_columns_are_exact(self):
        self.assertEqual(
            self._csv_lines()[0],
            "hostname,site,av_on,signature_age_days,encrypted_volumes,total_volumes,admin_count")

    def test_a_host_without_the_feature_shows_not_reported_and_blanks(self):
        self._host("csv-old-agent", None)
        lines = self._csv_lines()
        self.assertEqual(lines[1], "csv-old-agent,,not_reported,,,,")

    def test_the_csv_matches_the_drawer(self):
        self._host("csv-good", _COMPLIANT)
        self._host("csv-off", {
            "av": {"products": [{"name": "X", "enabled": False}]},
            "encryption": {"volumes": [{"mount": "C:", "method": "", "protected": False},
                                       {"mount": "D:", "method": "", "protected": True}]},
            "local_admins": {"group": "Administrators", "members": ["a", "b", "c"], "count": 3}})
        # Antivirus section missing, admins unknown-count, no defender key at all.
        self._host("csv-partial", {
            "encryption": {"volumes": []},
            "local_admins": {"group": "admin", "members": ["u", "v"], "count": 2}})
        lines = self._csv_lines()
        self.assertEqual(len(lines), 4)
        rows = {line.split(",")[0]: line for line in lines[1:]}
        self.assertEqual(rows["csv-good"], "csv-good,,true,1,2,2,1")
        self.assertEqual(rows["csv-off"], "csv-off,,false,,1,2,3")
        self.assertEqual(rows["csv-partial"], "csv-partial,,not_reported,,0,0,2")

    def test_a_defender_report_without_a_product_list_matches_the_drawer(self):
        # The agent can report Defender signatures without an antivirus
        # product list; the drawer shows the AV state as unknown and still
        # reads the age, so the CSV must do the same, not call it not reported.
        self._host("csv-defender", {
            "av": {"defender": {"signature_age_days": 5, "signature_updated_at": None}}})
        lines = self._csv_lines()
        self.assertEqual(lines[1], "csv-defender,,unknown,5,,,")

    def test_a_cell_cannot_start_a_formula(self):
        # A host names itself; a spreadsheet must not run it as a formula the
        # way the reports CSV already refuses to (apps/reports/widgets.py).
        import csv as _csv
        import io as _io
        self._host("=HYPERLINK(\"http://evil\",\"x\")", None)
        answer = self.client.get(CSV_URL)
        self.assertEqual(answer.status_code, 200)
        rows = list(_csv.reader(_io.StringIO(answer.content.decode("utf-8"))))
        self.assertEqual(len(rows), 2)
        for cell in rows[1]:
            self.assertFalse(cell.startswith(("=", "+", "-", "@", "\t", "\r")),
                             f"CSV cell would run as a formula: {cell!r}")

    @requires_business
    def test_a_site_admin_exports_only_their_own_sites_hosts(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        west = Site.objects.create(name="West", slug="west-csv")
        east = Site.objects.create(name="East", slug="east-csv")
        for name, site in (("mine-1", west), ("theirs-1", east)):
            host = Host.objects.create(hostname=name, agent_token=f"tok-{name}", status=Host.Status.ONLINE)
            HostSiteAssignment.objects.create(host=host, site=site)
        user = _user("west-csv-admin", Role.VIEWER)
        UserSiteRole.objects.create(user=user, site=west, role="admin")
        client = APIClient()
        client.force_authenticate(user)
        answer = client.get(CSV_URL)
        self.assertEqual(answer.status_code, 200)
        self.assertIn("mine-1", answer.content.decode())
        self.assertNotIn("theirs-1", answer.content.decode())

    def test_the_csv_is_admin_only(self):
        self.client.force_authenticate(_user("csv-op", Role.OPERATOR))
        self.assertEqual(self.client.get(CSV_URL).status_code, 403)
        self.client.force_authenticate(_user("csv-view", Role.VIEWER))
        self.assertEqual(self.client.get(CSV_URL).status_code, 403)
        self.client.force_authenticate(None)
        self.assertIn(self.client.get(CSV_URL).status_code, (401, 403))
