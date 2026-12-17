"""The Vigil audit source (Spec 5): store entries for server-side events.

The store mirrors the audit log through one of two paths — a signal on the
Business audit rows, or the hook bus on Free — and these tests exercise
each path on its own so an event is counted exactly once.
"""
from unittest import mock

from django.apps import apps as django_apps
from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.hosts.models import Host
from apps.logs import vigil_source
from apps.logs.models import LogEntry
from vigil import hooks
from vigil.testsupport import requires_business


def _audit_messages():
    return list(LogEntry.objects.filter(source="vigil", stream="audit")
                .order_by("message").values_list("message", flat=True))


def _wire_bus():
    """Bus handlers only; silent where the signal path is the live one."""
    vigil_source.connect_bus()
    if django_apps.is_installed(vigil_source.AUDIT_APP):
        vigil_source.disconnect_audit()


def _unwire_bus():
    for event, handler in vigil_source.HANDLERS.items():
        subs = hooks._subscribers.get(event)
        if subs and handler in subs:
            subs.remove(handler)


class VigilSourceWiringTests(TestCase):
    def setUp(self):
        _wire_bus()

    def tearDown(self):
        _unwire_bus()
        vigil_source.connect()

    def test_bus_wiring_covers_the_audit_events(self):
        self.assertEqual(set(vigil_source.HANDLERS), {
            "host_approved", "host_rejected", "alert_sent", "alert_refired",
            "alert_resolved", "task_finished", "instance_settings_changed",
            "device_config_fetched", "rebuild_requested", "rebuild_state_changed",
            "rebuild_answer_fetched", "rebuild_completed", "hunt_text_requested",
            "stack_saved", "stack_deployed", "stack_env_revealed",
            "stack_revisions_pruned", "git_credential_added",
        })
        for event, handler in vigil_source.HANDLERS.items():
            self.assertIn(handler, hooks.subscribers(event), event)

    def test_connect_falls_back_to_the_bus_without_the_audit_log(self):
        _unwire_bus()
        with mock.patch.object(django_apps, "is_installed", return_value=False):
            vigil_source.connect()
        for event, handler in vigil_source.HANDLERS.items():
            self.assertIn(handler, hooks.subscribers(event), event)


@requires_business
class VigilSourcePreferenceTests(TestCase):
    """With an audit log in the install, connect() mirrors it — not the bus."""

    def setUp(self):
        vigil_source.connect()
        _unwire_bus()

    def tearDown(self):
        LogEntry.objects.all().delete()

    def test_bus_event_is_entered_once_via_the_audit_log(self):
        host = Host.objects.create(hostname="vs-pref", agent_token="tok-vs-pref")
        alice = get_user_model().objects.create_user("pref-alice", password="pw")
        hooks.emit("host_rejected", host=host, rejected_by=alice)
        entries = LogEntry.objects.filter(source="vigil", stream="audit")
        self.assertEqual(entries.count(), 1, _audit_messages())
        self.assertEqual(entries.get().fields["event"], "audit_event")


@requires_business
class VigilSourceSignalTests(TestCase):
    """The audit-log path: actor/action/object mirrored, nothing else."""

    def setUp(self):
        vigil_source.connect()
        _unwire_bus()

    def tearDown(self):
        LogEntry.objects.all().delete()

    def _event(self, **kw):
        from apps_business.audits.models import AuditEvent
        kw.setdefault("action", "host.approve")
        kw.setdefault("target", "web-1")
        return AuditEvent.objects.create(**kw)

    def test_audit_event_mirrors_into_the_store(self):
        self._event(username="carol", auth_method="password", ip="10.9.8.7",
                    detail={"enroll_token": "abc123"})
        entries = LogEntry.objects.filter(source="vigil", stream="audit")
        self.assertEqual(entries.count(), 1, _audit_messages())
        e = entries.get()
        self.assertIsNone(e.host)
        self.assertEqual(e.fields["event"], "audit_event")
        self.assertEqual(e.fields["action"], "host.approve")
        self.assertEqual(e.fields["actor"], "carol")
        self.assertEqual(e.fields["target"], "web-1")
        self.assertIn("web-1", e.message)
        self.assertIn("carol", e.message)

    def test_secrets_of_the_audit_row_stay_out_of_the_store(self):
        self._event(username="carol", auth_method="password", ip="10.9.8.7",
                    detail={"enroll_token": "abc123", "note": "sesame"})
        blob = "".join(f"{e.message}{e.fields}"
                       for e in LogEntry.objects.filter(source="vigil"))
        for secret in ("abc123", "sesame", "10.9.8.7", "password"):
            self.assertNotIn(secret, blob)

    def test_edits_to_an_audit_row_are_not_rewritten(self):
        row = self._event(username="carol")
        self.assertEqual(LogEntry.objects.filter(source="vigil").count(), 1)
        row.target = "web-2"
        row.save()
        self.assertEqual(LogEntry.objects.filter(source="vigil").count(), 1)

    def test_a_failing_mirror_never_breaks_the_audit_log(self):
        from apps_business.audits.models import AuditEvent
        with mock.patch.object(vigil_source, "_write",
                               side_effect=RuntimeError("store down")):
            row = AuditEvent.objects.create(action="host.approve", target="web-9",
                                            username="carol")
        self.assertTrue(AuditEvent.objects.filter(pk=row.pk).exists())
        self.assertEqual(LogEntry.objects.filter(source="vigil").count(), 0)


@requires_business
class VigilSourceBusTests(TestCase):
    """The bus fallback: one entry per event, payload secrets left behind."""

    def setUp(self):
        _wire_bus()

    def tearDown(self):
        _unwire_bus()
        vigil_source.connect()
        LogEntry.objects.all().delete()

    def test_host_approved_becomes_an_audit_entry(self):
        host = Host.objects.create(hostname="vs-1", agent_token="tok-vs-1")
        alice = get_user_model().objects.create_user("alice", password="pw")
        hooks.emit("host_approved", host=host, approved_by=alice)
        entries = LogEntry.objects.filter(source="vigil", stream="audit")
        self.assertEqual(entries.count(), 1)
        e = entries.get()
        self.assertIsNone(e.host)
        self.assertIn("vs-1", e.message)
        self.assertEqual(e.fields["event"], "host_approved")
        self.assertEqual(e.fields["actor"], "alice")
        self.assertNotIn("pw", e.message + str(e.fields))

    def test_alert_and_task_and_settings_events(self):
        class Alert:
            pk = "al-9"
            title = "disk >90%"

        class Task:
            pk = "tk-9"
            action = "service.restart"
            state = "failed"

        alice = get_user_model().objects.create_user("bob", password="pw")
        hooks.emit("alert_sent", alert=Alert())
        hooks.emit("task_finished", task=Task(), host=None)
        hooks.emit("instance_settings_changed", names=["smtp_password", "org_name"],
                   changed_by=alice)
        msgs = _audit_messages()
        self.assertEqual(len(msgs), 3)
        self.assertTrue(any("al-9" in m for m in msgs))
        self.assertTrue(any("tk-9" in m for m in msgs))
        settings_entry = LogEntry.objects.get(message__icontains="smtp_password")
        self.assertEqual(sorted(settings_entry.fields["names"]),
                         ["org_name", "smtp_password"])

    def test_rebuild_hunt_stack_and_device_events(self):
        class Job:
            pk = "rb-1"
            state = "failed"

        class Run:
            pk = "run-4"

        class Stack:
            pk = "st-2"

        class Check:
            pk = "dc-3"

        hooks.emit("rebuild_state_changed", job=Job(), previous="queued")
        hooks.emit("hunt_text_requested", run=Run(), actor=None,
                   step="matched contents: s3shkit")
        hooks.emit("stack_env_revealed", stack=Stack(), user=None,
                   names=["DB_PASSWORD"], values=["hunter2"])
        hooks.emit("device_config_fetched", check=Check(),
                   output="enable secret明文", sha256="deadbeef")
        msgs = _audit_messages()
        self.assertEqual(len(msgs), 4, msgs)
        self.assertTrue(any("rb-1" in m for m in msgs))
        blob = "".join(f"{e.message}{e.fields}"
                       for e in LogEntry.objects.filter(source="vigil"))
        for secret in ("s3shkit", "hunter2", "DB_PASSWORD", "enable secret"):
            self.assertNotIn(secret, blob)

    def test_missing_actor_is_not_fatal(self):
        hooks.emit("instance_settings_changed", names=["a"], changed_by=None)
        self.assertEqual(LogEntry.objects.filter(source="vigil").count(), 1)

    def test_garbage_payload_never_breaks_the_bus(self):
        before = LogEntry.objects.count()
        hooks.emit("host_approved", host="not-a-host", approved_by=None)
        hooks.emit("alert_refired", alert=None)
        hooks.emit("rebuild_state_changed", job=None)
        hooks.emit("stack_revisions_pruned", stack=None, numbers="not-a-list")
        self.assertEqual(LogEntry.objects.count(), before)
