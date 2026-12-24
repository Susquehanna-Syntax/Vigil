"""The log store: entries, ship rules, the retention window, and saved analyses."""
import json
import math
import re
import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from vigil import scoping
from vigil.regexcost import regex_cost

#: Anything past this many bytes is cut with a visible marker. 8 KiB keeps a
#: single line's redaction cheap and a 2000-entry batch inside the POST limit.
MAX_MESSAGE_BYTES = 8 * 1024
#: The structured side must stay small too — it is what search filters on.
MAX_FIELDS_BYTES = 4 * 1024


#: How deep a structured field is followed; what lies below is not kept.
MAX_FIELD_DEPTH = 6


def clean_text(text: str) -> str:
    """*text* without what the database refuses to store: NUL characters and
    halves of a surrogate pair, both common in raw container output."""
    return text.replace("\x00", "").encode("utf-8", errors="replace").decode("utf-8")


def _clean_field(name, value, depth=0):
    from .redact import REPLACEMENT, names_a_secret, redact
    if names_a_secret(name) and value not in (None, "", True, False):
        return REPLACEMENT
    if isinstance(value, str):
        return redact(clean_text(value[:MAX_FIELDS_BYTES]))
    if isinstance(value, float) and not math.isfinite(value):
        return None   # not JSON, and the database says so
    if isinstance(value, (dict, list)):
        if depth >= MAX_FIELD_DEPTH:
            return None
        if isinstance(value, list):
            return [_clean_field(name, item, depth + 1) for item in value[:200]]
        return {clean_text(str(key))[:200]: _clean_field(str(key), item, depth + 1)
                for key, item in list(value.items())[:200]}
    return value


#: How much of a line an agent shows an exclude pattern, and the most single
#: comparisons one match may come to: an agent does nothing else meanwhile.
EXCLUDE_WINDOW = 512
EXCLUDE_WORK = 1_000_000_000


class LogEntry(models.Model):
    """One log line the server kept, from an agent or from Vigil itself.

    Written by the agent ingest endpoint and by the Vigil audit source — never
    by the dashboard. Search is read-only over this table; retention prunes it.
    """

    class Source(models.TextChoices):
        JOURNALD = "journald", "journald"
        SYSLOG = "syslog", "syslog"
        EVENTLOG = "eventlog", "Windows event log"
        CONTAINER = "container", "Container stdout"
        FILE = "file", "File tail"
        VIGIL = "vigil", "Vigil itself"

    TRUNCATION_MARKER = "… [truncated]"

    #: Names the severity normaliser understands beyond the digits 0-7.
    SEVERITY_WORDS = {
        "emerg": 0, "panic": 0, "alert": 1, "crit": 2, "critical": 2,
        "fatal": 2, "err": 3, "error": 3, "warning": 4, "warn": 4,
        "notice": 5, "info": 6, "information": 6, "debug": 7, "trace": 7,
        "verbose": 7,
    }

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: Null only for the Vigil audit source, which describes the instance,
    #: not a machine.
    host = models.ForeignKey("hosts.Host", null=True, blank=True,
                             on_delete=models.CASCADE, related_name="log_entries")
    source = models.CharField(max_length=20, choices=Source.choices)
    #: Where within the source: a unit, a file path, an event-log channel.
    stream = models.CharField(max_length=200, blank=True, default="")
    #: syslog severity, 0 (emerg) through 7 (debug). Normalised on the way in.
    severity = models.SmallIntegerField(default=6, validators=[
        MinValueValidator(0), MaxValueValidator(7)])
    ts = models.DateTimeField(help_text="Time the line happened, per the source.")
    received_at = models.DateTimeField(auto_now_add=True)
    message = models.TextField(blank=True, default="")
    fields = models.JSONField(default=dict, blank=True)

    objects = scoping.SiteScopedManager(path="host__", app="logs")

    class Meta:
        ordering = ["-ts", "-id"]
        indexes = [
            models.Index(fields=["host", "-ts"]),
            models.Index(fields=["-ts"]),
            models.Index(fields=["source", "-ts"]),
            models.Index(fields=["severity", "-ts"]),
            models.Index(fields=["received_at"]),
        ]

    def __str__(self):
        return f"{self.source} {self.stream} {self.ts:%Y-%m-%d %H:%M:%S}"

    @staticmethod
    def normalize_severity(raw):
        """Coerce an agent-supplied severity to 0-7; unknown shapes -> 6."""
        if isinstance(raw, bool) or raw is None:
            return 6
        if isinstance(raw, int):
            return max(0, min(7, raw))
        if isinstance(raw, str):
            word = raw.strip().lower()
            if word in LogEntry.SEVERITY_WORDS:
                return LogEntry.SEVERITY_WORDS[word]
            try:
                return max(0, min(7, int(word)))
            except ValueError:
                return 6
        return 6

    def normalize_message(self):
        """Redact likely secrets, then cut to the byte cap — with a marker."""
        from .redact import redact
        # Cut once before the redaction too, well past what is kept, so a huge
        # line costs no more than a long one.
        text = redact(clean_text(self.message[:MAX_MESSAGE_BYTES * 4]))
        encoded = text.encode("utf-8")
        if len(encoded) > MAX_MESSAGE_BYTES or len(self.message) > MAX_MESSAGE_BYTES * 4:
            budget = MAX_MESSAGE_BYTES - len(self.TRUNCATION_MARKER.encode("utf-8"))
            text = encoded[:budget].decode("utf-8", errors="ignore")
            text += self.TRUNCATION_MARKER
        self.message = text

    def normalize_fields(self):
        """Hide secrets by name and by shape at any depth, and keep the members
        that fit the cap."""
        kept, size = {}, 2
        for key, value in (self.fields.items() if isinstance(self.fields, dict) else ()):
            key = clean_text(str(key))[:200]
            if not key:
                continue
            value = _clean_field(key, value)
            size += len(json.dumps({key: value}))
            if size > MAX_FIELDS_BYTES:
                break
            kept[key] = value
        self.fields = kept


class LogShipRule(models.Model):
    """What a set of hosts should ship, and how loudly.

    The server is the decision point: it evaluates these at check-in and
    hands the agent one merged ship configuration, so the agent never carries
    rule logic or site membership. Deletion cascades to nothing stored (rules
    only steer delivery).
    """

    class Scope(models.TextChoices):
        ALL = "all", "Every host"
        SITE = "site", "One site"
        TAGS = "tags", "Hosts with a tag"
        HOST = "host", "One host"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    enabled = models.BooleanField(default=True)
    scope = models.CharField(max_length=10, choices=Scope.choices, default=Scope.ALL)
    #: Plain UUID like UnmanagedDevice.site_id: a plain column keeps Free from
    #: joining the Business sites app, and an empty site means "everywhere".
    site_id = models.UUIDField(null=True, blank=True)
    target_tags = models.JSONField(default=list, blank=True)
    target_host = models.ForeignKey("hosts.Host", null=True, blank=True,
                                    on_delete=models.CASCADE, related_name="ship_rules")
    #: Which sources ship; an empty list is a wildcard ("everything").
    sources = models.JSONField(default=list, blank=True)
    #: Glob patterns for ``stream``; empty means every stream of the source.
    streams = models.JSONField(default=list, blank=True)
    #: Ship lines at least this severe: kept where ``severity <= min_severity``.
    #: 7 (debug) ships everything; 3 ships errors and worse.
    min_severity = models.SmallIntegerField(default=7, validators=[
        MinValueValidator(0), MaxValueValidator(7)])
    #: Regexes; a line whose message matches any is dropped. Compiled at
    #: clean() so a bad pattern never reaches an agent.
    exclude_patterns = models.JSONField(default=list, blank=True)
    max_lines_per_minute = models.PositiveIntegerField(default=600, validators=[
        MinValueValidator(1), MaxValueValidator(100_000)])
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = scoping.SiteScopedManager(field="site_id", app="logs")

    MAX_EXCLUDES = 20
    MAX_EXCLUDE_LEN = 200
    #: Entries in a source, stream or tag list, and the length of each.
    MAX_LIST = 50
    MAX_LIST_ITEM = 200

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def clean(self):
        for name in ("sources", "streams", "target_tags"):
            items = getattr(self, name)
            if not isinstance(items, list) or any(not isinstance(i, str) for i in items):
                raise ValidationError({name: "Must be a list of strings."})
            if len(items) > self.MAX_LIST or any(len(i) > self.MAX_LIST_ITEM for i in items):
                raise ValidationError({name: f"At most {self.MAX_LIST} entries of "
                                             f"{self.MAX_LIST_ITEM} characters."})
        if unknown := set(self.sources) - set(LogEntry.Source.values):
            raise ValidationError({"sources": f"Unknown source: {', '.join(sorted(unknown))}."})
        # A scope that names nothing would silently ship nothing.
        for scope, field, what in ((self.Scope.SITE, "site_id", "a site"),
                                   (self.Scope.TAGS, "target_tags", "at least one tag"),
                                   (self.Scope.HOST, "target_host_id", "a host")):
            if self.scope == scope and not getattr(self, field):
                raise ValidationError({"scope": f"This scope needs {what}."})
        patterns = self.exclude_patterns
        if not isinstance(patterns, list) or any(not isinstance(p, str) for p in patterns):
            raise ValidationError({"exclude_patterns": "Must be a list of strings."})
        if len(patterns) > self.MAX_EXCLUDES:
            raise ValidationError({"exclude_patterns":
                                   f"At most {self.MAX_EXCLUDES} patterns."})
        for pattern in patterns:
            if len(pattern) > self.MAX_EXCLUDE_LEN:
                raise ValidationError({"exclude_patterns":
                                       f"Pattern longer than {self.MAX_EXCLUDE_LEN} characters."})
            try:
                re.compile(pattern)
                cost = regex_cost(pattern, EXCLUDE_WINDOW)
            except (re.error, OverflowError, RecursionError) as exc:
                raise ValidationError({"exclude_patterns":
                                       f"{pattern!r} is not a valid regex: {exc}"})
            if cost > EXCLUDE_WORK:
                raise ValidationError({"exclude_patterns":
                                       f"{pattern!r} could take too long on some lines. Use fewer "
                                       "open-ended repeats (a pattern need not match the whole "
                                       "line), and no repeat inside another."})

    def matches(self, host) -> bool:
        """Is this rule aimed at *host*? (ignores enabled — callers filter)

        The rule's own site bounds it whichever scope it carries: a site
        admin's ship-everything rule steers their site's hosts, and nobody
        else's (Spec 7). A global rule steers the instance.
        """
        owner = scoping.owning_site_id(self)
        if owner is not None and scoping.site_id_of(host) != owner:
            return False
        if self.scope == self.Scope.ALL:
            return True
        if self.scope == self.Scope.HOST:
            return self.target_host_id == host.pk

        if self.scope == self.Scope.TAGS:
            wanted = {str(t).lower() for t in (self.target_tags or [])}
            return bool(wanted & {str(t).lower() for t in (host.tags or [])})
        if self.scope == self.Scope.SITE:
            return owner is not None  # the containment above weighed the sites
        return False


class LogRetention(models.Model):
    """How long kept log entries survive. Singleton (pk=1), like TransportAck.

    One number for the whole instance on purpose: per-site retention needs a
    per-site quota story first, and a fleet-wide "30 days" is what operators
    actually ask a store like this for. Pruned nightly by
    ``logs.prune_old_log_entries``.
    """

    days = models.PositiveIntegerField(default=14, validators=[
        MinValueValidator(1), MaxValueValidator(365)])
    updated_at = models.DateTimeField(auto_now=True)

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def __str__(self):
        return f"keep logs for {self.days} days"


class LogAnalysis(models.Model):
    """One AI analysis someone asked for (logs.5), kept as it was shown.

    The row belongs to the asker alone — the scope records what was fed in
    and the result records what came back, so "what did it say about those
    lines?" is answerable after the lines themselves are pruned. Drafts
    inside ``result`` are text only: creating them was never this row's job.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: Null for a scheduled review's run (logs.6): nobody asked for it.
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.CASCADE, related_name="log_analyses")
    #: The scheduled review whose run this is. They go together: nobody could
    #: open a run of a review that is gone.
    review = models.ForeignKey("logs.LogReview", null=True, blank=True,
                               on_delete=models.CASCADE, related_name="runs")
    created_at = models.DateTimeField(auto_now_add=True)
    #: Nullable so deleting a provider never eats someone's history.
    provider = models.ForeignKey("aisuggest.AiProvider", null=True, blank=True,
                                 on_delete=models.SET_NULL,
                                 related_name="log_analyses")
    provider_name = models.CharField(max_length=100)
    #: What was analysed: ``{"ids": [...]}`` or ``{"filter": {...}}``, plus
    #: the optional ``question``. Never a copy of the lines themselves.
    scope = models.JSONField(default=dict)
    #: What the endpoint returned: the analysis, the drafts it refused, and the
    #: host and time of each cited line.
    result = models.JSONField(default=dict)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"log analysis by {self.review or self.user} on {self.created_at:%Y-%m-%d %H:%M}"


class LogReview(models.Model):
    """A scheduled AI reading of the log store (logs.6).

    Reviews belong to the whole install: each reads every site's lines, so only
    an administrator of the install makes one or reads its runs. A review raises
    alerts. It never runs a task, and a draft in its result still needs a human."""

    class Severity(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=200)
    enabled = models.BooleanField(default=True)
    #: The search API's filters (``reviews.SCOPE_FILTERS``).
    scope = models.JSONField(default=dict, blank=True)
    provider = models.ForeignKey("aisuggest.AiProvider", null=True, blank=True,
                                 on_delete=models.SET_NULL, related_name="log_reviews")
    #: A crontab in the server's time zone, as an automation's schedule is.
    cron_minute = models.CharField(max_length=64, default="0")
    cron_hour = models.CharField(max_length=64, default="2")
    cron_dom = models.CharField(max_length=64, default="*")
    cron_month = models.CharField(max_length=64, default="*")
    cron_dow = models.CharField(max_length=64, default="*")
    min_finding_severity = models.CharField(max_length=10, choices=Severity.choices,
                                            default=Severity.MEDIUM)
    #: The most lines one run reads, shared between the hosts; it says how many
    #: it left out.
    max_lines = models.PositiveIntegerField(
        default=2000, validators=[MinValueValidator(1), MaxValueValidator(10000)])
    focus = models.CharField(max_length=1000, blank=True, default="")
    #: Set on save and by each run; due is simply "this has passed".
    next_run_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    #: Set while a run is under way, so there is never a second one beside it.
    running_since = models.DateTimeField(null=True, blank=True)
    #: Lines that reached the server up to this moment have been read. Arrival
    #: and not the line's own time: lines come in late and clocks are wrong.
    read_to = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=500, blank=True, default="")
    consecutive_failures = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def clean(self):
        from apps.automations.community_yaml import _CRON_RE

        fields = ("cron_minute", "cron_hour", "cron_dom", "cron_month", "cron_dow")
        errors = {f: ["Not a valid cron field."] for f in fields
                  if not _CRON_RE.match(getattr(self, f) or "")}
        if not errors:
            try:
                self.next_after(timezone.now())
            except Exception:  # noqa: BLE001 - celery raises several kinds
                errors = {"cron_minute": ["This schedule never comes round."]}
        if errors:
            raise ValidationError(errors)

    def next_after(self, moment):
        """The first scheduled instant after *moment*."""
        from django_celery_beat.tzcrontab import TzAwareCrontab

        from apps.instance.config import server_zone

        schedule = TzAwareCrontab(
            minute=self.cron_minute, hour=self.cron_hour, day_of_month=self.cron_dom,
            month_of_year=self.cron_month, day_of_week=self.cron_dow, tz=server_zone())
        base, delta, _now = schedule.remaining_delta(moment)
        return base + delta
