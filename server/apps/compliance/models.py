"""CIS benchmark scans: what a host was checked against, and what it said.

The agent runs the benchmark (`cis_scan`) — OpenSCAP with the distro's SCAP
Security Guide content on Linux, the checks shipped in the agent package on
Windows and macOS — and reports a flat rule list. This app is the server's
half: it stores that report, applies the documented exceptions an operator
grants, and turns the rest into one score per host.

The score deliberately ignores rules the tool could not evaluate
(``notchecked`` / ``error`` / ``notapplicable``): a scan that could not read a
file is not evidence that the host is broken, and counting it as a failure
would push an operator to "fix" something that is not wrong.

An exception is a reporting line, not a delete button — same rule as a
vulnerability exception in ``apps.vulns``: it carries a written reason and an
expiry, and once it expires the rule counts against the score again.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import ClassVar

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.utils.timezone import now

from apps.hosts.models import Host, TagRowSyncMixin
from vigil.scoping import SiteScopedManager

#: The five results the agent reports. Anything else OpenSCAP can emit —
#: ``unknown``, ``notresolved``, ``halted`` — is a rule that was never assessed,
#: and is stored as-is rather than coerced into one of these.
RESULTS = ("pass", "fail", "notapplicable", "notchecked", "error")

SEVERITIES = ("high", "medium", "low", "info", "unknown")

#: What a scan's counts JSONField holds, in this order, for the UI's chips.
COUNT_KEYS = ("pass", "fail", "notapplicable", "notchecked", "error")


def empty_counts() -> dict:
    return {name: 0 for name in COUNT_KEYS}


class BenchmarkProfile(models.Model):
    """A benchmark a host can be scanned against.

    ``profile_id`` is the string the scan is actually dispatched with: an XCCDF
    idref on Linux, a shipped content file's profile name on Windows and macOS.
    The three CIS Level 1 rows are seeded by a data migration rather than a
    per-install UI: choosing a benchmark is a release decision, not a setting.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, unique=True)
    #: ``linux`` / ``windows`` / ``macos`` — matched against the host's own OS
    #: string when choosing what to scan a host with.
    os = models.CharField(max_length=20)
    profile_id = models.CharField(max_length=255, blank=True, default="")
    #: The feature an agent must advertise for this profile: a host that says
    #: nothing about `cis_macos` is told "needs agent 2027.1", not given a task
    #: it would reject.
    feature = models.CharField(max_length=40, blank=True, default="")
    #: The substring of the agent's reported benchmark that names its platform
    #: (`WINDOWS_L1`, `MACOS_L1`, `RHEL-9`). Used only to file a finished scan
    #: under a profile when the host's own OS row is not filled in yet.
    match = models.CharField(max_length=60, blank=True, default="")
    #: The weekly schedule's default for hosts this profile covers.
    #: A tag's setting overrides it; see ``apps.compliance.schedule``.
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("os", "name")

    def __str__(self):
        return self.name

    @property
    def profile_or_default(self) -> str:
        """The profile id to send, or ``""`` for the agent's own default."""
        return self.profile_id


class ComplianceScan(models.Model):
    """One benchmark run on one host, and the score it produced.

    Rows are created at ingest, never by the UI: a scan that has not reported
    is not a fact about a host yet. That is why there is no state machine here
    — the Task row owns "in flight", and this table only ever holds results.
    """

    objects = SiteScopedManager(path="host__", app="compliance")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(
        Host, on_delete=models.CASCADE, related_name="compliance_scans"
    )
    profile = models.ForeignKey(
        BenchmarkProfile,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="scans",
    )
    #: The benchmark the agent actually evaluated, as it reported it — an SSG
    #: datastream idref, or the shipped content's. Kept because the profile row
    #: can be renamed or re-pointed while old scans must stay readable.
    profile_ref = models.CharField(max_length=255, blank=True, default="")
    started_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True, blank=True)
    #: passed / (passed + failed) over the rules that are not excepted; None
    #: when the scan assessed nothing (a profile with every rule unavailable).
    score = models.FloatField(null=True, blank=True)
    counts = models.JSONField(default=empty_counts, blank=True)
    #: How many failing rules an active exception covered at this scan. The
    #: headline is friendlier by exactly this much and the UI has to say so.
    excepted_count = models.PositiveIntegerField(default=0)
    #: What the agent left out of its report because of the transport ceiling.
    #: A partial scan reads differently from a complete one.
    omitted_rules = models.PositiveIntegerField(default=0)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="compliance_scans_requested",
    )
    # Set when a schedule dispatched it rather than a person.
    requested_via_schedule = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-finished_at", "-started_at")
        indexes: ClassVar = [
            models.Index(fields=["host", "-finished_at"]),
            models.Index(fields=["-finished_at"]),
        ]

    def __str__(self):
        return f"ComplianceScan {self.host_id} {self.profile_ref or '?'}"


class ComplianceResult(models.Model):
    """One rule's outcome in one scan.

    Written once, never updated: the next scan is a new row set under a new
    scan, which is what keeps a trend ("this rule failed in March too")
    answerable at all.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan = models.ForeignKey(
        ComplianceScan, on_delete=models.CASCADE, related_name="results"
    )
    #: The full XCCDF idref (``xccdf_org.ssgproject.content_rule_…``) on Linux,
    #: or the shipped content's rule id elsewhere. This is the string an
    #: operator types into an exception, so it is stored verbatim.
    rule_id = models.CharField(max_length=255)
    title = models.CharField(max_length=255, blank=True, default="")
    severity = models.CharField(
        max_length=10, choices=[(s, s) for s in SEVERITIES], default="unknown"
    )
    result = models.CharField(max_length=20, choices=[(r, r) for r in RESULTS])

    class Meta:
        ordering = ("rule_id",)
        constraints: ClassVar = [
            models.UniqueConstraint(
                fields=["scan", "rule_id"], name="compliance_rule_once_per_scan"
            ),
        ]
        indexes: ClassVar = [
            models.Index(fields=["scan", "result"]),
            # The failed-rules-by-severity list on host detail.
            models.Index(fields=["result", "severity"]),
        ]

    def __str__(self):
        return f"{self.rule_id}: {self.result}"


class ComplianceExceptionQuerySet(models.QuerySet):
    def active(self, at=None):
        """Exceptions still in force at *at* (default: now)."""
        return self.filter(expires_at__gt=at or now())


class ComplianceException(TagRowSyncMixin, models.Model):
    """A decision not to hold a rule against a host's score.

    Scoped by host *or* tag — ``scope`` is exactly what an operator means by
    "this is fine on all our build boxes" — and always dated: there is no
    permanent exception, because a risk accepted forever is one nobody will
    re-examine. An expired row stays in the table as history and stops
    applying; the rule counts again from that moment.
    """

    #: An exception's site is its host's, so scoping lives in the read that reports
    #: it (:func:`apps.compliance.views._list_exceptions`, which filters every row to
    #: hosts the caller may see) rather than in a site-path manager: the one thing a
    #: writer needs is to find a row by id across sites and refuse it deliberately,
    #: which a manager that answers "absent" cannot express. Nothing here is global
    #: — a tag-scoped row names tags, not every site's hosts.
    objects = ComplianceExceptionQuerySet.as_manager()

    #: What an exception covers by default: nothing extra to configure, since a
    #: Linux XCCDF rule id means nothing on a Windows host.
    ANY_OS = "any"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule_id = models.CharField(max_length=255)
    os = models.CharField(max_length=20, blank=True, default=ANY_OS)
    #: ``policies`` is a *writing* category here: an exception moves the score of
    #: every host it covers, so granting one needs the Policies edit authority.
    #: Who may *see* one is decided by the host it names (or, for a tag-scoped
    #: row, by being able to read compliance at all) — see ``apps.compliance.views``.
    host = models.ForeignKey(
        Host,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="compliance_exceptions",
    )
    #: Row-backed mirror of ``tags`` — see Host.tag_rows.
    tags = models.JSONField(default=list, blank=True)
    tag_rows = models.ManyToManyField(
        "hosts.Tag", blank=True, related_name="compliance_exceptions"
    )
    tag_sync_fields: ClassVar = [("tags", "tag_rows")]
    reason = models.TextField()
    expires_at = models.DateTimeField()
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="compliance_exceptions",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    #: An exception is granted for weeks, not days: a benchmark rule whose fix
    #: needs a maintenance window is not covered by a fortnight's grace.
    MAX_DAYS = 730

    class Meta:
        ordering = ("-expires_at",)
        constraints: ClassVar = [
            # One active exception per (rule, host): two rows covering the same
            # rule would report it once and be re-granted twice.
            models.UniqueConstraint(
                fields=["rule_id", "host"],
                condition=models.Q(host__isnull=False),
                name="one_host_exception_per_rule",
            ),
        ]

    def clean(self):
        if not (self.reason or "").strip():
            raise ValidationError({"reason": "A reason is required."})
        if self.host_id is None and not (self.tags or []):
            raise ValidationError(
                {"host": "An exception covers a host or a tag — pick at least one."}
            )
        if self.expires_at is not None:
            horizon = now() + timedelta(days=self.MAX_DAYS)
            if self.expires_at <= now():
                raise ValidationError(
                    {"expires_at": "The expiry must be in the future."}
                )
            if self.expires_at > horizon:
                raise ValidationError(
                    {"expires_at": f"Exceptions expire within {self.MAX_DAYS} days."}
                )

    def __str__(self):
        return f"{self.rule_id} until {self.expires_at:%Y-%m-%d}"

    @property
    def is_active(self) -> bool:
        return self.expires_at > now()


# ── scoring and exceptions ──────────────────────────────────────────────────


def active_exceptions(host, at=None):
    """The exception rows covering *host* right now, keyed by rule id.

    A host-scoped row and a tag-scoped one for the same rule are the same
    exception twice; the later expiry wins, because that is the one someone
    most recently agreed to.

    Tag matching is row-based (``tag_rows``, kept in step with the ``tags``
    strings on save) rather than string-based, which is how every other tag
    target in Vigil matches — a policy's ``target_tags`` goes through
    ``tag_rows__key`` too. A host whose OS the scan did not report still gets an
    ``os: "any"`` exception: the exception is about the rule, and the row that
    named one platform should not silently apply to another.
    """
    at = at or now()
    chosen: dict[str, ComplianceException] = {}
    candidates = list(
        ComplianceException.objects.active(at)
        .filter(models.Q(host_id=host.pk)
                | models.Q(tag_rows__in=host.tag_rows.all()))
        .distinct()
    )
    for exc in candidates:
        if exc.host_id is not None and exc.os not in (ComplianceException.ANY_OS,
                                                     host_os(host)):
            continue
        current = chosen.get(exc.rule_id)
        if current is None or exc.expires_at > current.expires_at:
            chosen[exc.rule_id] = exc
    return chosen


def excepted_pairs(hosts, rule_ids, at=None) -> set[tuple[str, str]]:
    """Every ``(rule id, host id)`` an exception covers now: ``active_exceptions``
    for many hosts, read once. *hosts* need their ``tag_rows`` prefetched."""
    rows = list(ComplianceException.objects.active(at or now()).filter(rule_id__in=rule_ids)
                .prefetch_related("tag_rows"))
    by_id = {host.pk: host for host in hosts}
    out = set()
    for exc in rows:
        if exc.host_id is not None:
            host = by_id.get(exc.host_id)
            if host is not None and exc.os in (ComplianceException.ANY_OS, host_os(host)):
                out.add((exc.rule_id, str(host.pk)))
            continue
        wanted = {tag.pk for tag in exc.tag_rows.all()}
        out.update((exc.rule_id, str(host.pk)) for host in hosts
                   if wanted.intersection(tag.pk for tag in host.tag_rows.all()))
    return out


def score_results(entries, exceptions=None):
    """``(score, counts, excepted_count)`` for one scan's rules.

    *entries* are ``{"rule_id", "severity", "result"}`` mappings; *exceptions*
    maps rule id to the exception covering it. Only pass and fail move the
    score; an excepted failing rule is neither counted nor hidden from the
    result rows. Returns a None score when nothing was assessed — a host whose
    scan checked nothing has no compliance position to report.
    """
    exceptions = exceptions or {}
    counts = empty_counts()
    excepted = 0
    for entry in entries:
        result = entry.get("result")
        if result not in COUNT_KEYS:
            continue
        rule_id = entry.get("rule_id") or ""
        if result == "fail" and rule_id in exceptions:
            excepted += 1
            continue
        counts[result] += 1
    passed, failed = counts["pass"], counts["fail"]
    if not (passed + failed):
        return None, counts, excepted
    return round(passed / (passed + failed), 4), counts, excepted


#: The agent reports these results in its own words; the OS is what it says it
#: runs, which for a Windows host begins "Windows".
OS_WINDOWS = "windows"
OS_MACOS = "macos"
OS_LINUX = "linux"


def host_os(host) -> str:
    """The compliance OS key for a host: ``windows`` / ``macos`` / ``linux``.

    From the check-in's own ``platform.system()`` string, not from a package or
    a guess at the kernel — a wrong OS would pick the wrong benchmark profile.
    Anything unrecognised stays ``linux`` only when the host says Linux; every
    other unknown is ``""``, because choosing a benchmark for a host whose OS we
    do not know is a guess someone should make deliberately.
    """
    text = (getattr(host, "os", "") or "").strip().lower()
    if text.startswith("windows"):
        return OS_WINDOWS
    if text.startswith(("darwin", "macos", "mac os")):
        return OS_MACOS
    if text.startswith("linux"):
        return OS_LINUX
    return ""
