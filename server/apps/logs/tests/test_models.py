"""Model limits, truncation and defaults (Spec 1)."""

from django.core.exceptions import ValidationError
from django.test import TestCase
from django.utils.timezone import now

from apps.hosts.models import Host
from apps.logs.models import LogEntry, LogRetention, LogShipRule


def _host(name="mdl-1"):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE)


class LogEntryTests(TestCase):
    def test_defaults_and_create(self):
        e = LogEntry.objects.create(host=_host(), source="journald",
                                    stream="nginx.service", severity=3,
                                    message="boom", ts=now())
        self.assertIsNotNone(e.received_at)
        self.assertEqual(e.fields, {})

    def test_vigil_source_has_no_host(self):
        e = LogEntry.objects.create(source="vigil", stream="audit",
                                    severity=6, message="settings changed", ts=now())
        self.assertIsNone(e.host)

    def test_message_capped_at_8kib_with_marker(self):
        e = LogEntry(host=_host(), source="syslog", message="x" * 20000, ts=now())
        e.normalize_message()
        self.assertLessEqual(len(e.message.encode("utf-8")), 8192)
        self.assertTrue(e.message.endswith(LogEntry.TRUNCATION_MARKER))

    def test_short_message_untouched(self):
        e = LogEntry(source="syslog", message="plain line", ts=now())
        e.normalize_message()
        self.assertEqual(e.message, "plain line")

    def test_multibyte_message_stays_valid_utf8_under_cap(self):
        e = LogEntry(source="syslog", message="é" * 9000, ts=now())
        e.normalize_message()
        self.assertLessEqual(len(e.message.encode("utf-8")), 8192)
        self.assertTrue(e.message.endswith(LogEntry.TRUNCATION_MARKER))

    def test_fields_capped_at_4kib(self):
        fields = {f"key{i}": "v" * 100 for i in range(100)}
        e = LogEntry(source="syslog", message="m", ts=now(), fields=fields)
        e.normalize_fields()
        self.assertLessEqual(len(__import__("json").dumps(e.fields).encode("utf-8")), 4096)
        # The cap drops whole keys, never corrupts the JSON.
        self.assertIsInstance(e.fields, dict)
        self.assertTrue(e.fields)

    def test_query_indexes_cover_the_spec_paths(self):
        combos = {tuple(field.lstrip("-") for field in index.fields)
                  for index in LogEntry._meta.indexes}
        self.assertEqual(combos, {("host", "ts"), ("ts",), ("source", "ts"),
                                  ("severity", "ts"), ("received_at",)})

    def test_severity_normalization(self):
        cases = {
            0: 0, 7: 7, "error": 3, "ERR": 3, "warning": 4, "warn": 4,
            "information": 6, "info": 6, "critical": 2, "verbose": 7,
            "debug": 7, "notice": 5, None: 6, "": 6, "nonsense": 6, 9: 7, -3: 0,
        }
        for raw, want in cases.items():
            self.assertEqual(LogEntry.normalize_severity(raw), want, repr(raw))


class LogShipRuleTests(TestCase):
    def _rule(self, **kw):
        base = dict(name="r1", sources=["journald"], streams=["nginx*"])
        base.update(kw)
        return LogShipRule(**base)

    def test_defaults(self):
        r = self._rule()
        r.full_clean(exclude=["site_id", "target_host"])
        self.assertTrue(r.enabled)
        self.assertEqual(r.scope, LogShipRule.Scope.ALL)
        self.assertEqual(r.max_lines_per_minute, 600)

    def test_exclude_patterns_must_compile(self):
        r = self._rule(exclude_patterns=["nginx[bad"])
        with self.assertRaises(ValidationError):
            r.full_clean(exclude=["site_id", "target_host"])

    def test_exclude_pattern_max_length(self):
        r = self._rule(exclude_patterns=["a" * 201])
        with self.assertRaises(ValidationError):
            r.full_clean(exclude=["site_id", "target_host"])

    def test_exclude_patterns_max_count(self):
        r = self._rule(exclude_patterns=[f"x{i}" for i in range(21)])
        with self.assertRaises(ValidationError):
            r.full_clean(exclude=["site_id", "target_host"])

    def test_matches_scopes(self):
        host = _host("scope-1")
        other = _host("scope-2")
        host.tags = ["prod"]
        host.save()

        all_rule = self._rule(scope=LogShipRule.Scope.ALL)
        self.assertTrue(all_rule.matches(host))

        host_rule = self._rule(scope=LogShipRule.Scope.HOST, target_host=host)
        self.assertTrue(host_rule.matches(host))
        self.assertFalse(host_rule.matches(other))

        tag_rule = self._rule(scope=LogShipRule.Scope.TAGS, target_tags=["Prod"])
        self.assertTrue(tag_rule.matches(host))
        self.assertFalse(tag_rule.matches(other))

    def test_min_severity_bounds(self):
        r = self._rule(min_severity=8)
        with self.assertRaises(ValidationError):
            r.full_clean(exclude=["site_id", "target_host"])


class LogRetentionTests(TestCase):
    def test_default_days_is_14(self):
        self.assertEqual(LogRetention.load().days, 14)

    def test_singleton(self):
        a = LogRetention.load()
        a.days = 30
        a.save()
        self.assertEqual(LogRetention.objects.count(), 1)
        self.assertEqual(LogRetention.load().days, 30)

    def test_days_bounds(self):
        for days in (0, -1, 366):
            r = LogRetention(days=days)
            with self.assertRaises(ValidationError, msg=f"days={days}"):
                r.full_clean()
        for days in (1, 14, 365):
            LogRetention(days=days).full_clean()
