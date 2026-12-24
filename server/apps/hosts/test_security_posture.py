"""103.1 server half: the security-posture snapshot an agent reports.

Product rule under test everywhere: absent is "not reported" — never a wipe
of what the host said last hour, and never a pass or a fail. Nulls inside a
reported snapshot (enabled unknown, protection unknown) must survive the
round trip as nulls: the UI shows them as unknown, and coercing them to
false/0 would turn an unanswered question into a wrong answer.
"""

from django.contrib.auth import get_user_model
from django.test import TestCase

from .models import Host

_POSTURE = {
    "av": {
        "products": [{"name": "Microsoft Defender Antivirus", "enabled": True},
                     {"name": "Somewhere AV", "enabled": False}],
        "defender": {"signature_age_days": 1,
                     "signature_updated_at": "2026-12-13T04:00:00+00:00"},
    },
    "encryption": {"volumes": [{"mount": "C:", "method": "XTS-AES-256", "protected": True},
                               {"mount": "D:", "method": "", "protected": False}]},
    "local_admins": {"group": "Administrators",
                     "members": ["CORP\\svc-backup", "CORP\\admin"],
                     "count": 2},
}


class SecurityPostureIngestTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="posture-01", ip_address="10.97.0.7", agent_token="ptok",
            status=Host.Status.ONLINE, mode="managed")

    def _checkin(self, payload):
        return self.client.post(
            "/api/v1/checkin", {"hostname": "posture-01", **payload},
            content_type="application/json", HTTP_AUTHORIZATION="Bearer ptok")

    def test_a_reported_snapshot_is_stored(self):
        self._checkin({"security_posture": _POSTURE})
        self.host.refresh_from_db()
        self.assertEqual(self.host.security_posture["local_admins"]["members"],
                         ["CORP\\svc-backup", "CORP\\admin"])
        self.assertEqual(self.host.security_posture["av"]["products"][0]["name"],
                         "Microsoft Defender Antivirus")
        self.assertEqual(self.host.security_posture["encryption"]["volumes"][0]["method"],
                         "XTS-AES-256")
        self.assertIsNotNone(self.host.security_posture_at)

    def test_unknown_keys_are_dropped(self):
        """The wire is agent-supplied; only the three known sections land."""
        self._checkin({"security_posture": {**_POSTURE,
                                            "recovery_keys": ["SECRET"],
                                            "made_up": {"a": 1}}})
        self.host.refresh_from_db()
        self.assertEqual(set(self.host.security_posture),
                         {"av", "encryption", "local_admins", "reported_at"})

    def test_caps_bound_what_a_chatty_agent_can_stash(self):
        big = {
            "av": {"products": [{"name": f"AV {i}", "enabled": True} for i in range(25)]},
            "encryption": {"volumes": [{"mount": f"{i}:", "method": "x", "protected": True}
                                       for i in range(25)]},
            "local_admins": {"group": "Administrators",
                             "members": [f"user{i}" for i in range(60)],
                             "count": 60},
        }
        self._checkin({"security_posture": big})
        self.host.refresh_from_db()
        stored = self.host.security_posture
        self.assertEqual(len(stored["av"]["products"]), 20)
        self.assertEqual(len(stored["encryption"]["volumes"]), 20)
        self.assertEqual(len(stored["local_admins"]["members"]), 50)
        self.assertEqual(stored["local_admins"]["count"], 60)

    def test_long_names_are_truncated(self):
        self._checkin({"security_posture": {
            "local_admins": {"group": "Administrators",
                             "members": ["x" * 200], "count": 1}}})
        self.host.refresh_from_db()
        self.assertEqual(self.host.security_posture["local_admins"]["members"],
                         ["x" * 120])

    def test_nulls_survive_as_nulls(self):
        """unknown stays unknown: enabled null, protected null, age null."""
        self._checkin({"security_posture": {
            "av": {"products": [{"name": "Mystery AV", "enabled": None}],
                   "defender": {"signature_age_days": None,
                                "signature_updated_at": None}},
            "encryption": {"volumes": [{"mount": "C:", "method": "", "protected": None}]},
            "local_admins": {"group": "Administrators", "members": [], "count": 0}}})
        self.host.refresh_from_db()
        stored = self.host.security_posture
        self.assertIsNone(stored["av"]["products"][0]["enabled"])
        self.assertIsNone(stored["av"]["defender"]["signature_age_days"])
        self.assertIsNone(stored["encryption"]["volumes"][0]["protected"])
        self.assertEqual(stored["local_admins"]["members"], [])

    def test_an_absent_section_keeps_the_previous_one(self):
        """A macOS agent reports no av: the last Windows report stays, and a
        section that IS present replaces its old value wholesale."""
        self._checkin({"security_posture": _POSTURE})
        self._checkin({"security_posture": {
            "local_admins": {"group": "admin", "members": ["cthorpe"], "count": 1}}})
        self.host.refresh_from_db()
        stored = self.host.security_posture
        self.assertEqual(stored["local_admins"]["members"], ["cthorpe"])
        self.assertEqual(stored["av"]["products"][0]["name"],
                         "Microsoft Defender Antivirus")
        self.assertEqual(len(stored["encryption"]["volumes"]), 2)

    def test_a_checkin_without_the_key_changes_nothing(self):
        """An old agent must not wipe or timestamp the posture."""
        self._checkin({"security_posture": _POSTURE})
        self.host.refresh_from_db()
        before = self.host.security_posture_at
        self._checkin({"metrics": []})
        self.host.refresh_from_db()
        self.assertEqual(self.host.security_posture["local_admins"]["count"], 2)
        self.assertEqual(self.host.security_posture_at, before)

    def test_junk_in_the_payload_does_not_break_a_checkin(self):
        for junk in ("not a dict", [], {"av": "nope"}, {}):
            resp = self._checkin({"security_posture": junk})
            self.assertEqual(resp.status_code, 200)
            self.host.refresh_from_db()
            self.assertIsNone(self.host.security_posture)
            self.assertIsNone(self.host.security_posture_at)


class SecurityPostureApiTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("op", password="pw", is_staff=True)
        self.client.force_login(self.user)
        self.host = Host.objects.create(
            hostname="posture-02", ip_address="10.97.0.8", agent_token="ptok2",
            status=Host.Status.ONLINE, mode="managed")

    def _row(self):
        return next(r for r in self.client.get("/api/v1/hosts/").json()
                    if r["hostname"] == "posture-02")

    def test_a_host_that_never_reported_sends_nulls(self):
        row = self._row()
        self.assertIsNone(row["security_posture"])
        self.assertIsNone(row["security_posture_at"])

    def test_the_reported_snapshot_reaches_the_api(self):
        self.client.post("/api/v1/checkin",
                         {"hostname": "posture-02", "security_posture": _POSTURE},
                         content_type="application/json", HTTP_AUTHORIZATION="Bearer ptok2")
        row = self._row()
        self.assertEqual(row["security_posture"]["local_admins"]["count"], 2)
        self.assertIsNotNone(row["security_posture_at"])
