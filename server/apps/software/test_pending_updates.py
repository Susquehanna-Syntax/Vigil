"""Pending updates: the Windows list from the check-in, Linux from inventory,
and first_seen surviving every report so an update's age is real."""
import json
import secrets
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from apps.hosts.models import Host

from .models import PendingUpdate, SoftwareItem
from .test_software_ingest import digest_of, ingest_software, item, payload
from .updates import update_macos_pending


def _update(kb, severity="critical", categories=("Security Updates",), **extra):
    return {"update_id": f"id-{kb}", "kb": kb, "title": f"Update {kb}",
            "severity": severity, "categories": list(categories),
            "reboot_required": False, **extra}


class WindowsListTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="win", agent_token="wtok",
                                        status=Host.Status.ONLINE, mode="managed")

    def _checkin(self, body):
        return self.client.post("/api/v1/checkin", {"hostname": "win", **body},
                                content_type="application/json",
                                HTTP_AUTHORIZATION="Bearer wtok")

    def test_list_is_stored_and_replaced_keeping_first_seen(self):
        self._checkin({"windows_update_list": [
            _update("KB1"), _update("", categories=["Windows Defender", "Definition Updates"])]})
        rows = {p.key: p for p in PendingUpdate.objects.filter(host=self.host)}
        self.assertEqual(set(rows), {"KB1", "id-"})
        self.assertEqual(rows["KB1"].classification, "Security Updates")
        self.assertEqual(rows["id-"].classification, "Definition Updates")
        old = timezone.now() - timedelta(days=20)
        PendingUpdate.objects.filter(key="KB1").update(first_seen=old)

        self._checkin({"windows_update_list": [_update("KB1"), _update("KB2")]})
        rows = {p.key: p for p in PendingUpdate.objects.filter(host=self.host)}
        self.assertEqual(set(rows), {"KB1", "KB2"}, "an installed update drops out")
        self.assertEqual(rows["KB1"].first_seen, old)
        self.assertEqual(rows["KB1"].kind, "windows")

    def test_absent_key_leaves_rows_alone_and_empty_list_clears(self):
        self._checkin({"windows_update_list": [_update("KB1")]})
        self._checkin({"windows_updates": {"pending": 1}})
        self.assertEqual(PendingUpdate.objects.count(), 1)
        self._checkin({"windows_update_list": []})
        self.assertEqual(PendingUpdate.objects.count(), 0)

    def test_junk_is_ignored(self):
        self._checkin({"windows_update_list": "nope"})
        self._checkin({"windows_update_list": [None, {"title": "no key"}, 7]})
        self.assertEqual(PendingUpdate.objects.count(), 0)


class LinuxPendingTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="lin", agent_token="ltok",
                                        status=Host.Status.ONLINE)

    def _report(self, *items):
        ingest_software(self.host, payload(digest_of(*[i["id"] + i["version"] + i["latest"]
                                                         for i in items]), list(items)))

    def test_brew_formula_and_cask_become_pending_rows(self):
        self._report(item("brew", "curl", "curl", "8.4.0", "8.5.0"),
                     item("brew", "firefox", "Firefox", "130.0", "131.0"),
                     item("brew", "wget", "wget", "1.25", "1.25"))
        rows = {p.key: p for p in PendingUpdate.objects.filter(host=self.host)}
        self.assertEqual(set(rows), {"curl", "firefox"},
                         "a brew formula and a cask, both outdated")
        self.assertEqual((rows["curl"].kind, rows["curl"].version), ("linux", "8.5.0"))
        self.assertEqual({r.classification for r in rows.values()}, {"brew"},
                         "the brew source survives into the row")

    def test_linux_rows_and_brew_do_not_mix_wrongly(self):
        self._report(item("dpkg", "curl", "curl", "8.4", "8.5"))
        self._report(item("brew", "curl", "curl", "2.0", "2.1"))
        keys = set(PendingUpdate.objects.values_list("key", flat=True))
        self.assertEqual(keys, {"curl"})

    def test_outdated_since_and_linux_rows(self):
        self._report(item("dpkg", "curl", "curl", "8.4", "8.5"),
                     item("dpkg", "vim", "vim", "9.0", "9.0"),
                     item("snap", "lxd", "lxd", "5.0", "5.1"))
        curl = SoftwareItem.objects.get(package_id="curl")
        self.assertIsNotNone(curl.outdated_since)
        self.assertIsNone(SoftwareItem.objects.get(package_id="vim").outdated_since)
        pending = PendingUpdate.objects.get(host=self.host)
        self.assertEqual((pending.kind, pending.key, pending.version),
                         ("linux", "curl", "8.5"))
        self.assertEqual(pending.first_seen, curl.outdated_since,
                         "a snap is app policy territory, not patching")

        # Still outdated on the next report: the clock keeps running.
        since = curl.outdated_since
        later = timezone.now() + timedelta(hours=1)
        with mock.patch("apps.software.ingest.timezone.now", return_value=later):
            self._report(item("dpkg", "curl", "curl", "8.4", "8.6"))
        self.assertEqual(SoftwareItem.objects.get(package_id="curl").outdated_since, since)

        # Upgraded: cleared, and the pending row goes.
        self._report(item("dpkg", "curl", "curl", "8.6", "8.6"))
        self.assertIsNone(SoftwareItem.objects.get(package_id="curl").outdated_since)
        self.assertFalse(PendingUpdate.objects.exists())


def _macos_row(label, title=None, version="", restart=False, recommended=True):
    return {"label": label, "title": title or label, "version": version,
            "restart_required": restart, "recommended": recommended}


class MacOSPendingTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="mac-1", agent_token="mtok",
                                        status=Host.Status.ONLINE, mode="managed")

    def _rows(self):
        return {p.key: p for p in PendingUpdate.objects.filter(host=self.host)}

    def test_rows_land_as_the_macos_kind(self):
        update_macos_pending(self.host, [
            _macos_row("macOS Sonoma 14.5-23F79", "macOS Sonoma 14.5", "14.5", restart=True),
            _macos_row("Security Update 2024-004", version="13.6.8")])
        rows = self._rows()
        self.assertEqual(set(rows), {"macOS Sonoma 14.5-23F79", "Security Update 2024-004"})
        big = rows["macOS Sonoma 14.5-23F79"]
        self.assertEqual((big.kind, big.title, big.version),
                         ("macos", "macOS Sonoma 14.5", "14.5"))
        self.assertTrue(big.reboot_required)
        self.assertFalse(rows["Security Update 2024-004"].reboot_required)

    def test_a_label_that_would_split_or_read_as_an_option_is_dropped(self):
        update_macos_pending(self.host, [_macos_row(label) for label in (
            "Safari 18", "Safari 18,macOS 15", "-force", "bad\nlabel")])
        self.assertEqual(set(self._rows()), {"Safari 18"})

    def test_one_host_cannot_report_without_end(self):
        update_macos_pending(self.host, [_macos_row(f"U{i}") for i in range(600)])
        self.assertEqual(len(self._rows()), 500)

    def test_a_rescan_replaces_rows_and_keeps_first_seen(self):
        update_macos_pending(self.host, [_macos_row("A", version="1.0"),
                                         _macos_row("B", version="2.0")])
        old = timezone.now() - timedelta(days=12)
        PendingUpdate.objects.filter(key="A").update(first_seen=old)

        update_macos_pending(self.host, [_macos_row("A", version="1.1")])
        rows = self._rows()
        self.assertEqual(set(rows), {"A"}, "an installed update drops out")
        self.assertEqual(rows["A"].first_seen, old)
        self.assertEqual(rows["A"].version, "1.1", "the new version is reported")

    def test_other_kinds_survive_a_macos_scan(self):
        PendingUpdate.objects.create(host=self.host, kind=PendingUpdate.Kind.LINUX,
                                     key="curl", title="curl", version="8.5",
                                     first_seen=timezone.now(), last_seen=timezone.now())
        update_macos_pending(self.host, [_macos_row("A")])
        self.assertEqual(set(PendingUpdate.objects.values_list("kind", flat=True)),
                         {"linux", "macos"})

    def test_junk_is_ignored(self):
        self.assertFalse(update_macos_pending(self.host, "nope"),
                         "a payload that is not a list changes nothing")
        self.assertTrue(update_macos_pending(self.host, [None, {"title": "no label"}, 7]))
        self.assertEqual(PendingUpdate.objects.count(), 0)

    def test_an_empty_scan_clears_the_rows(self):
        update_macos_pending(self.host, [_macos_row("A")])
        self.assertTrue(update_macos_pending(self.host, []))
        self.assertEqual(PendingUpdate.objects.count(), 0)


class MacOSScanIngestTests(TestCase):
    """The scan task's result_output is what fills the rows."""

    def setUp(self):
        self.host = Host.objects.create(hostname="mac-2", agent_token="m2tok",
                                        status=Host.Status.ONLINE, mode="managed")

    def _complete(self, payload, action="macos_update_scan", params=None, prefix=""):
        from apps.tasks.models import Task
        from apps.tasks.views import _maybe_ingest_macos_updates

        output = prefix + json.dumps(payload)
        task = Task.objects.create(host=self.host, action=action, params=params or {},
                                  state=Task.State.COMPLETED,
                                  nonce=secrets.token_hex(16), result_output=output)
        _maybe_ingest_macos_updates(task, output)
        return task

    def test_a_scan_result_becomes_pending_rows(self):
        self._complete({"kind": "macos_update_scan", "supported": True, "count": 1,
                        "truncated": False,
                        "updates": [_macos_row("macOS Sonoma 14.5", version="14.5",
                                               restart=True)]})
        row = PendingUpdate.objects.get(host=self.host)
        self.assertEqual((row.kind, row.key, row.version), ("macos", "macOS Sonoma 14.5", "14.5"))
        self.assertTrue(row.reboot_required)

    def test_a_multi_step_transcript_is_handled(self):
        out = {"kind": "macos_update_scan", "supported": True, "count": 1,
               "truncated": False, "updates": [_macos_row("A", version="1")]}
        self._complete(out, action="_script",
                       params={"steps": [{"action": "macos_update_scan"}]},
                       prefix="[OK] scan: ")
        self.assertEqual(PendingUpdate.objects.filter(host=self.host).count(), 1)

    def test_another_action_is_left_alone(self):
        self._complete({"kind": "macos_update_scan", "supported": True, "count": 1,
                        "truncated": False, "updates": [_macos_row("A")]},
                       action="check_service")
        self.assertEqual(PendingUpdate.objects.count(), 0,
                         "the marker only counts when the task ran the scan")

    def test_a_broken_or_empty_payload_stores_nothing(self):
        self._complete({"kind": "macos_update_scan", "supported": True, "count": 0,
                        "truncated": False, "updates": "nope"})
        self.assertEqual(PendingUpdate.objects.count(), 0)
