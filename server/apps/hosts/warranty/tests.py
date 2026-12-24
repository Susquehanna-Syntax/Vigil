"""Vendor warranty lookup (#107.2): provider interface, per-host refresh task,
weekly beat, the manual refresh endpoint, and the Business gate.

The whole feature is Business-locked and, on top of that, off until a vendor's
API keys are entered — so the two rules that matter most are "nothing leaves
the box with no keys set" and "no vendor HTTP from a unit test". Every HTTP
call here is mocked; the vendor endpoints themselves are marked ``verify`` in
their modules.
"""
from datetime import date, datetime, timedelta, timezone as dt_timezone
from unittest import mock

from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts import tasks, warranty
from apps.hosts.models import Host, HostInventory, HostLifecycle
from apps.hosts.warranty import apple, dell, framework, hp, lenovo, microsoft
from apps.hosts.warranty.base import Unsupported, VendorError, WarrantyProvider, WarrantyResult
from apps.hosts.warranty.refresh import configured_provider, refresh_host
from apps.instance import config, registry
from vigil import scoping

# Every vendor key, cleared so a stray value in the environment or a row from a
# sibling test can never turn the feature "on" by accident.
ALL_VENDOR_KEYS = {
    "DELL_CLIENT_ID": "", "DELL_CLIENT_SECRET": "",
    "LENOVO_WARRANTY_API_KEY": "",
}


def _host(name, **kwargs):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}" + "a" * 24,
                               os="linux", status=Host.Status.ONLINE, **kwargs)


def _inventory(host, serial, manufacturer):
    with scoping.system(reason="test"):
        HostInventory.objects.update_or_create(
            host=host, defaults={"service_tag": serial, "manufacturer": manufacturer})


def _lifecycle(host_id):
    with scoping.system(reason="test"):
        return HostLifecycle.objects.filter(host_id=host_id).first()


def _admin(name="wl-admin"):
    user = get_user_model().objects.create_user(name, password="x")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


class _FakeProvider:
    """A WarrantyProvider whose answer the test dictates."""

    def __init__(self, name="dell", result=None, raises=None, is_configured=True):
        self.name = name
        self._result = result
        self._raises = raises
        self._configured = is_configured
        self.calls = []

    def configured(self):
        return self._configured

    def lookup(self, serial):
        self.calls.append(serial)
        if self._raises is not None:
            raise self._raises
        return self._result


# ── provider interface & configuration ───────────────────────────────────────
class ProviderInterfaceTests(SimpleTestCase):
    def test_every_provider_is_a_warranty_provider(self):
        for provider in warranty.PROVIDERS:
            self.assertIsInstance(provider, WarrantyProvider, provider.name)
            self.assertTrue(callable(provider.configured))
            self.assertTrue(callable(provider.lookup))

    def test_provider_names_are_lifecycle_choices(self):
        names = [p.name for p in warranty.PROVIDERS]
        self.assertEqual(sorted(names), sorted(set(names)), "a provider name repeats")
        choices = {value for value, _ in HostLifecycle.Provider.choices}
        for name in names:
            self.assertIn(name, choices, f"{name} is not a warranty_provider choice")

    @override_settings(**ALL_VENDOR_KEYS)
    def test_off_until_keys_are_set(self):
        # Framework has no keys at all; the rest need theirs. Nothing is on.
        for provider in warranty.PROVIDERS:
            self.assertFalse(provider.configured(), f"{provider.name} is on with no keys")

    @override_settings(**ALL_VENDOR_KEYS)
    def test_framework_is_always_off(self):
        # No public warranty API exists, so Framework never looks configured and
        # never queries: a lookup says so rather than dialing out.
        self.assertFalse(framework.provider.configured())
        with self.assertRaises(Unsupported):
            framework.provider.lookup("ANYTHING")

    @override_settings(**{**ALL_VENDOR_KEYS, "DELL_CLIENT_ID": "cid", "DELL_CLIENT_SECRET": "sec"})
    def test_dell_on_only_with_both_client_fields(self):
        self.assertTrue(dell.provider.configured())

    @override_settings(**{**ALL_VENDOR_KEYS, "LENOVO_WARRANTY_API_KEY": "k"})
    def test_lenovo_on_with_api_key(self):
        self.assertTrue(lenovo.provider.configured())

    def test_hp_apple_and_microsoft_never_query(self):
        # No warranty API Vigil can use (checked 2026-12-21): like Framework,
        # never configured, and a lookup says so without dialing anyone.
        with mock.patch("apps.hosts.warranty.base.requests.request") as req:
            for provider in (hp.provider, apple.provider, microsoft.provider):
                self.assertFalse(provider.configured(), provider.name)
                with self.assertRaises(Unsupported):
                    provider.lookup("ANYTHING")
        req.assert_not_called()

    def test_manufacturer_matching(self):
        cases = {
            "Dell Inc.": "dell", "LENOVO": "lenovo", "Dell": "dell",
            "Hewlett-Packard": "hp", "HP": "hp", "HPE": "hp",
            "Apple Inc.": "apple", "Apple": "apple",
            "Framework": "framework", "FRAMEWORK Computer, Inc": "framework",
            "Microsoft Corporation": "microsoft", "Microsoft Surface": "microsoft",
            "Toshiba": None, "": None, None: None,
        }
        for manufacturer, expected in cases.items():
            got = warranty.provider_for_manufacturer(manufacturer)
            self.assertEqual(got.name if got else None, expected, manufacturer)


# ── HTTP seam: no request leaves it unguarded ────────────────────────────────
class HttpSeamTests(SimpleTestCase):
    def test_get_json_always_sets_a_timeout(self):
        resp = mock.Mock(status_code=200)
        resp.json.return_value = {"ok": True}
        with mock.patch("apps.hosts.warranty.base.requests.request",
                        return_value=resp) as req:
            warranty.base.http_json("GET", "https://vendor.invalid/x")
        self.assertEqual(req.call_args.kwargs["timeout"], warranty.base.DEFAULT_TIMEOUT)
        self.assertLessEqual(req.call_args.kwargs["timeout"], 30)

    def test_get_json_maps_missing_to_none(self):
        resp = mock.Mock(status_code=404)
        with mock.patch("apps.hosts.warranty.base.requests.request", return_value=resp):
            self.assertIsNone(warranty.base.http_json("GET", "https://vendor.invalid/x"))

    def test_get_json_maps_server_errors_to_vendor_error(self):
        resp = mock.Mock(status_code=500)
        resp.raise_for_status.side_effect = ValueError("boom")
        with mock.patch("apps.hosts.warranty.base.requests.request", return_value=resp):
            with self.assertRaises(VendorError):
                warranty.base.http_json("GET", "https://vendor.invalid/x")

    def test_get_json_maps_connection_errors_to_vendor_error(self):
        with mock.patch("apps.hosts.warranty.base.requests.request",
                        side_effect=__import__("requests").exceptions.ConnectionError):
            with self.assertRaises(VendorError):
                warranty.base.http_json("GET", "https://vendor.invalid/x")


# ── each vendor parses its own coverage blob into a date ─────────────────────
# The response shapes are what the modules claim (every endpoint carries a
# "verify" note); parse() is a pure function, so these tests pin the mapping
# without any network.
class ProviderParseTests(SimpleTestCase):
    def test_dell(self):
        got = dell.provider.parse([{"serviceTag": "ABC1234", "invalid": False, "entitlements": [
            {"startDate": "2024-08-15T00:00:00Z", "endDate": "2025-08-15T23:59:59.000Z",
             "serviceLevelDescription": "Basic"},
            {"startDate": "2025-08-16T00:00:00Z", "endDate": "2027-08-15T23:59:59.000Z",
             "serviceLevelDescription": "ProSupport"}]}])
        self.assertEqual(got.end, date(2027, 8, 15))
        self.assertEqual(got.start, date(2025, 8, 16))
        self.assertEqual(got.service_level, "ProSupport")

    def test_dell_invalid_tag_is_not_found(self):
        self.assertIsNone(dell.provider.parse([{"serviceTag": "NOPE", "invalid": True,
                                                "entitlements": []}]))

    def test_lenovo(self):
        got = lenovo.provider.parse({"Serial": "PF0ABCDE", "Warranty": [
            {"Name": "Base Warranty", "Start": "2023-01-30", "End": "2026-01-30"},
            {"Name": "Premier Support", "Start": "2023-01-30", "End": "2027-01-30"}]})
        self.assertEqual(got.end, date(2027, 1, 30))
        self.assertEqual(got.service_level, "Premier Support")

    def test_empty_means_not_found(self):
        for provider in (dell.provider, lenovo.provider):
            self.assertIsNone(provider.parse({}), provider.name)
            self.assertIsNone(provider.parse([]), provider.name)
            self.assertIsNone(provider.parse({"Warranty": []}), provider.name)

    def test_no_usable_date_is_not_found(self):
        # A vendor that returns no usable date is not "ok": parse says None so the
        # task records not_found rather than a null end with status ok.
        self.assertIsNone(dell.provider.parse([{"entitlements": [{}]}]))
        self.assertIsNone(lenovo.provider.parse({"Warranty": [{"End": "soon"}]}))


class ProviderRequestTests(SimpleTestCase):
    """What actually goes on the wire, with the vendor mocked."""

    @override_settings(**{**ALL_VENDOR_KEYS, "DELL_CLIENT_ID": "cid", "DELL_CLIENT_SECRET": "sec"})
    def test_dell_gets_a_token_then_asks_for_the_tag(self):
        token = mock.Mock(status_code=200); token.json.return_value = {"access_token": "T"}
        lookup = mock.Mock(status_code=200); lookup.json.return_value = []
        with mock.patch("apps.hosts.warranty.base.requests.request",
                        side_effect=[token, lookup]) as req:
            dell.provider.lookup("ABC1234")
        first, second = req.call_args_list
        self.assertEqual(first.args, ("POST", dell.TOKEN_URL))
        self.assertEqual(first.kwargs["data"], {"grant_type": "client_credentials",
                                                "client_id": "cid", "client_secret": "sec"})
        self.assertEqual(second.args, ("GET", dell.WARRANTY_URL))
        self.assertEqual(second.kwargs["headers"], {"Authorization": "Bearer T"})
        self.assertEqual(second.kwargs["params"], {"servicetags": "ABC1234"})

    @override_settings(**{**ALL_VENDOR_KEYS, "DELL_CLIENT_ID": "cid", "DELL_CLIENT_SECRET": "sec"})
    def test_dell_without_a_token_asks_nothing_more(self):
        token = mock.Mock(status_code=200); token.json.return_value = {}
        with mock.patch("apps.hosts.warranty.base.requests.request",
                        side_effect=[token]) as req:
            with self.assertRaises(VendorError):
                dell.provider.lookup("ABC1234")
        self.assertEqual(req.call_count, 1)

    @override_settings(**{**ALL_VENDOR_KEYS, "LENOVO_WARRANTY_API_KEY": "cid"})
    def test_lenovo_sends_the_client_id_header(self):
        resp = mock.Mock(status_code=200); resp.json.return_value = {"Warranty": []}
        with mock.patch("apps.hosts.warranty.base.requests.request", return_value=resp) as req:
            lenovo.provider.lookup("PF0ABCDE")
        self.assertEqual(req.call_args.args, ("GET", lenovo.WARRANTY_URL))
        self.assertEqual(req.call_args.kwargs["headers"], {"ClientID": "cid"})
        self.assertEqual(req.call_args.kwargs["params"], {"Serial": "PF0ABCDE"})

    def test_every_vendor_url_is_https(self):
        for url in (dell.TOKEN_URL, dell.WARRANTY_URL, lenovo.WARRANTY_URL):
            self.assertTrue(url.startswith("https://"), url)


# ── per-host refresh logic ───────────────────────────────────────────────────
class RefreshHostTests(TestCase):
    def setUp(self):
        config.invalidate()

    def tearDown(self):
        config.invalidate()

    def test_business_off_writes_nothing_and_calls_nothing(self):
        host = _host("wl-off")
        _inventory(host, "SN1", "Dell Inc.")
        fake = _FakeProvider()
        with mock.patch("vigil.licensing.has_feature", return_value=False), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake), \
                mock.patch("apps.hosts.warranty.base.requests.request") as http:
            self.assertEqual(refresh_host(host.pk), "skipped")
        self.assertIsNone(_lifecycle(host.pk), "Business-off refresh made a row")
        self.assertEqual(fake.calls, [])
        http.assert_not_called()

    def test_no_provider_configured_skips_without_a_row(self):
        host = _host("wl-nokey")
        _inventory(host, "SN2", "Dell Inc.")
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.base.requests.request") as http:
            with override_settings(**ALL_VENDOR_KEYS):  # nothing configured
                self.assertEqual(refresh_host(host.pk), "skipped")
        self.assertIsNone(_lifecycle(host.pk))
        http.assert_not_called()

    def test_empty_serial_skips(self):
        host = _host("wl-noserial")
        _inventory(host, "", "Dell Inc.")
        fake = _FakeProvider()
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "skipped")
        self.assertEqual(fake.calls, [])

    def test_recent_check_skips(self):
        host = _host("wl-fresh")
        _inventory(host, "SN3", "Dell Inc.")
        HostLifecycle.objects.create(host=host, warranty_checked_at=django_now_minus(days=1))
        fake = _FakeProvider()
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "skipped")
        self.assertEqual(fake.calls, [])

    def test_stale_check_is_refreshed(self):
        host = _host("wl-stale")
        _inventory(host, "SN4", "Dell Inc.")
        HostLifecycle.objects.create(host=host,
                                     warranty_checked_at=django_now_minus(days=8),
                                     warranty_status="ok")
        fake = _FakeProvider(result=WarrantyResult(end=date(2027, 1, 1)))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "ok")
        self.assertEqual(fake.calls, ["SN4"])

    def test_ok_writes_end_provider_and_checked_at(self):
        host = _host("wl-ok")
        _inventory(host, "SN5", "Lenovo")
        fake = _FakeProvider(name="lenovo", result=WarrantyResult(end=date(2026, 5, 4)))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "ok")
        row = _lifecycle(host.pk)
        self.assertEqual(row.warranty_end, date(2026, 5, 4))
        self.assertEqual(row.warranty_provider, "lenovo")
        self.assertEqual(row.warranty_status, "ok")
        self.assertIsNotNone(row.warranty_checked_at)

    def test_not_found_when_provider_returns_none(self):
        host = _host("wl-404")
        _inventory(host, "SN6", "Dell Inc.")
        fake = _FakeProvider(result=None)
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "not_found")
        row = _lifecycle(host.pk)
        self.assertEqual(row.warranty_status, "not_found")
        self.assertEqual(row.warranty_provider, "dell")

    def test_error_when_vendor_errors(self):
        host = _host("wl-500")
        _inventory(host, "SN7", "Dell Inc.")
        fake = _FakeProvider(raises=VendorError("HTTP 500"))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "error")
        self.assertEqual(_lifecycle(host.pk).warranty_status, "error")

    def test_unsupported_when_vendor_cannot(self):
        host = _host("wl-unsupported")
        _inventory(host, "SN8", "Apple Inc.")
        fake = _FakeProvider(name="apple", raises=Unsupported("no registered access"))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "unsupported")
        self.assertEqual(_lifecycle(host.pk).warranty_status, "unsupported")

    def test_manual_end_date_survives_a_lookup(self):
        # A date a person typed (warranty_provider "manual") is theirs: the
        # lookup may stamp status and time on the row, never the end date or
        # who it came from.
        host = _host("wl-manual")
        _inventory(host, "SN-M", "Dell Inc.")
        HostLifecycle.objects.create(host=host, warranty_end=date(2030, 12, 31),
                                     warranty_provider="manual")
        fake = _FakeProvider(result=WarrantyResult(end=date(2026, 6, 1)))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(refresh_host(host.pk), "ok")
        row = _lifecycle(host.pk)
        self.assertEqual(row.warranty_end, date(2030, 12, 31))
        self.assertEqual(row.warranty_provider, "manual")
        self.assertEqual(row.warranty_status, "ok")
        self.assertIsNotNone(row.warranty_checked_at)

    def test_error_does_not_clobber_a_known_end_date(self):
        host = _host("wl-keep")
        _inventory(host, "SN9", "Dell Inc.")
        HostLifecycle.objects.create(host=host, warranty_end=date(2027, 3, 3))
        fake = _FakeProvider(raises=VendorError("HTTP 500"))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            refresh_host(host.pk)
        self.assertEqual(_lifecycle(host.pk).warranty_end, date(2027, 3, 3),
                         "a failed lookup wiped a date an operator typed")

    def test_task_wrapper_runs_under_system_scope(self):
        host = _host("wl-task")
        _inventory(host, "SN10", "Dell Inc.")
        fake = _FakeProvider(result=WarrantyResult(end=date(2026, 9, 9)))
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.warranty.refresh.configured_provider",
                           return_value=fake):
            self.assertEqual(tasks.refresh_warranty(host.pk), "ok")
        self.assertEqual(_lifecycle(host.pk).warranty_status, "ok")


def django_now_minus(days):
    return datetime.now(dt_timezone.utc) - timedelta(days=days)


class FanOutTests(TestCase):
    def setUp(self):
        config.invalidate()

    def test_weekly_fanout_enqueues_hosts_with_serials(self):
        keep = _host("wl-keep2")
        _inventory(keep, "SN-A", "Dell Inc.")
        blank = _host("wl-blank")
        _inventory(blank, "", "Dell Inc.")
        delayed = []
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.tasks.refresh_warranty") as per_host:
            per_host.delay.side_effect = lambda hid: delayed.append(hid)
            tasks.refresh_all_warranties()
        self.assertIn(str(keep.pk), [str(x) for x in delayed])
        self.assertNotIn(str(blank.pk), [str(x) for x in delayed])

    def test_fanout_is_a_no_op_when_business_off(self):
        _inventory(_host("wl-off2"), "SN-B", "Dell Inc.")
        with mock.patch("vigil.licensing.has_feature", return_value=False), \
                mock.patch("apps.hosts.tasks.refresh_warranty") as per_host:
            tasks.refresh_all_warranties()
        per_host.delay.assert_not_called()


# ── the manual refresh endpoint ──────────────────────────────────────────────
class RefreshEndpointTests(TestCase):
    def setUp(self):
        config.invalidate()
        self.admin = _admin()
        self.viewer = get_user_model().objects.create_user("wl-viewer", password="x")
        UserProfile.objects.create(user=self.viewer, role=Role.VIEWER)
        self.host = _host("wl-ep")
        _inventory(self.host, "SN-EP", "Dell Inc.")
        self.url = f"/api/v1/hosts/{self.host.pk}/lifecycle/refresh/"

    def tearDown(self):
        config.invalidate()

    def _client(self, user):
        c = APIClient()
        c.force_authenticate(user)
        return c

    def test_anonymous_cannot_refresh(self):
        self.assertIn(APIClient().post(self.url).status_code, (401, 403))

    def test_viewer_cannot_refresh(self):
        self.assertEqual(self._client(self.viewer).post(self.url).status_code, 403)

    def test_unknown_host_is_404(self):
        import uuid
        self.assertEqual(self._client(self.admin).post(
            f"/api/v1/hosts/{uuid.uuid4()}/lifecycle/refresh/").status_code, 404)

    @override_settings(**{**ALL_VENDOR_KEYS, "DELL_CLIENT_ID": "c", "DELL_CLIENT_SECRET": "s"})
    def test_without_business_is_forbidden(self):
        with mock.patch("vigil.licensing.has_feature", return_value=False):
            self.assertEqual(self._client(self.admin).post(self.url).status_code, 403)

    def test_without_a_configured_provider_is_conflict(self):
        # Business is on but no vendor keys are set: there is nothing to ask.
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                override_settings(**ALL_VENDOR_KEYS):
            self.assertEqual(self._client(self.admin).post(self.url).status_code, 409)

    @override_settings(**{**ALL_VENDOR_KEYS, "DELL_CLIENT_ID": "c", "DELL_CLIENT_SECRET": "s"})
    def test_queues_when_on_and_configured(self):
        queued = mock.Mock(id="task-123")
        with mock.patch("vigil.licensing.has_feature", return_value=True), \
                mock.patch("apps.hosts.tasks.refresh_warranty.delay", return_value=queued) as d:
            resp = self._client(self.admin).post(self.url)
        self.assertEqual(resp.status_code, 202)
        self.assertTrue(resp.json()["queued"])
        d.assert_called_once_with(str(self.host.pk))


# ── feature flag, settings registry and beat schedule ────────────────────────
class FeatureFlagTests(SimpleTestCase):
    def test_warranty_lookup_is_a_business_feature(self):
        from vigil import editions, licensing

        self.assertIn("warranty_lookup", licensing.BUSINESS_FEATURES)
        self.assertEqual(editions.FEATURE_TIERS["warranty_lookup"], editions.BUSINESS)


class WarrantySettingsRegistryTests(SimpleTestCase):
    def test_warranty_group_exists_with_an_off_until_blurb(self):
        groups = {gid: (label, blurb) for gid, label, blurb in registry.GROUPS}
        self.assertIn("warranty", groups)
        self.assertIn("off", groups["warranty"][1].lower())

    def test_no_keys_for_vendors_vigil_cannot_ask(self):
        for name in ("HP_WARRANTY_API_KEY", "APPLE_COVERAGE_CLIENT_ID",
                     "APPLE_COVERAGE_CLIENT_SECRET", "MICROSOFT_WARRANTY_API_KEY"):
            self.assertNotIn(name, registry.BY_NAME, name)

    def test_every_vendor_key_lives_in_the_warranty_group(self):
        for name in ALL_VENDOR_KEYS:
            self.assertIn(name, registry.BY_NAME, name)
            self.assertEqual(registry.BY_NAME[name].group, "warranty", name)

    def test_the_secrets_are_secret_kind_and_never_returned(self):
        secrets = {"DELL_CLIENT_SECRET", "LENOVO_WARRANTY_API_KEY"}
        for name in secrets:
            self.assertEqual(registry.BY_NAME[name].kind, registry.SECRET, name)
            self.assertIn(name, registry.SECRET_NAMES, f"{name} could be returned by the API")

    def test_the_client_ids_are_plain_strings_not_secrets(self):
        # The Dell client id is STR (it identifies, not authenticates), so it
        # is not in the never-returned secret set.
        for name in ("DELL_CLIENT_ID",):
            self.assertEqual(registry.BY_NAME[name].kind, registry.STR, name)
            self.assertNotIn(name, registry.SECRET_NAMES, name)


class BeatScheduleTests(SimpleTestCase):
    def test_warranties_refresh_weekly(self):
        entry = django_settings.CELERY_BEAT_SCHEDULE.get("refresh-warranties")
        self.assertIsNotNone(entry, "no weekly warranty beat entry")
        self.assertEqual(entry["task"], "hosts.refresh_all_warranties")
        self.assertEqual(float(entry["schedule"]), 7 * 24 * 3600.0)
