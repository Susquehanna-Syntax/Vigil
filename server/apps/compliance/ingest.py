"""Turn a `cis_scan` task result into ComplianceScan rows, and score them.

The agent's report is the only input: one JSON object whose ``rules`` are
``{"rule_id", "title", "severity", "result"}``, whether oscap produced it on
Linux or the shipped content did on Windows and macOS. Everything here treats
that report as untrusted input — the same posture as the Trivy ingest: bound
what arrives, refuse what does not look like a scan, and never let a bad
payload reach the task-result endpoint.

Refusing is a real outcome, not a silent one. A report with no rules at all is
not "a perfectly compliant host" — it is a scan that assessed nothing — so it
is refused rather than stored as a 100 % score.
"""

from __future__ import annotations

import json
import logging

from django.db import transaction
from django.utils.timezone import now

from .models import (
    COUNT_KEYS,
    RESULTS,
    SEVERITIES,
    BenchmarkProfile,
    ComplianceResult,
    ComplianceScan,
    active_exceptions,
    host_os,
    score_results,
)

logger = logging.getLogger("vigil.compliance")

#: What the action's report carries in ``kind``.
REPORT_KIND = "cis_scan"

#: Rules one scan may store. The agent caps its own report at 2 000; this is
#: the server's own ceiling, so a compromised agent cannot grow the table by
#: repeating a rule id a million times under different spellings.
MAX_RULES = 2000

#: Field lengths, kept in step with models.py rather than re-derived from it.
RULE_ID_MAX = 255
TITLE_MAX = 255

#: The action name the report is detected by, on a single-step task or a step.
ACTION = "cis_scan"


class ScanReportError(Exception):
    """The task output is not a CIS scan this server can store."""


def extract_report(raw_output: str) -> dict:
    """The ``cis_scan`` report object inside a task's output.

    A single-step task's output is the JSON alone; a multi-step ``_script``
    run's is the runtime transcript (``[OK] step: {"kind": "cis_scan", …}``),
    so the object is searched for rather than assumed — the same lesson the
    Trivy ingest learned (#18: an unterminated fragment arrived and nothing was
    ingested, with no way to tell that from a clean host).
    """
    text = (raw_output or "").strip()
    if not text:
        raise ScanReportError("the scan produced no output at all")
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            candidate, end = decoder.raw_decode(text, start)
        except ValueError:
            start = text.find("{", start + 1)
            continue
        if isinstance(candidate, dict) and candidate.get("kind") == REPORT_KIND:
            return candidate
        start = text.find("{", end if end > start else start + 1)
    raise ScanReportError("no cis_scan report object in the task output")


def clean_rules(report: dict) -> list[dict]:
    """The report's rules, bounded and reduced to the four stored fields.

    Anything the score cannot use is dropped here rather than stored and
    ignored later: a rule with no id cannot be excepted, so it cannot be acted
    on at all, and keeping it would let one row hold two meanings of "fail".
    """
    raw = report.get("rules")
    if not isinstance(raw, list):
        raise ScanReportError("the report carries no rule list")
    out: list[dict] = []
    seen: set[str] = set()
    for entry in raw[:MAX_RULES]:
        if not isinstance(entry, dict):
            continue
        rule_id = str(entry.get("rule_id") or "").strip()[:RULE_ID_MAX]
        result = str(entry.get("result") or "").strip().lower()
        if not rule_id or result not in RESULTS or rule_id in seen:
            continue
        seen.add(rule_id)
        severity = str(entry.get("severity") or "").strip().lower()
        out.append({
            "rule_id": rule_id,
            "title": str(entry.get("title") or "").strip()[:TITLE_MAX],
            "severity": severity if severity in SEVERITIES else "unknown",
            "result": result,
        })
    return out


def profile_for(report: dict, host) -> BenchmarkProfile | None:
    """The profile row this report belongs to.

    Matched by what the *scan* says it evaluated — a benchmark id names its own
    platform, and trusting it over an empty or stale ``host.os`` is what keeps a
    Windows scan scored against Windows rules. Returns None when nothing
    matches: an unfiled scan still stores its rules, and cis.2d shows those as
    "no profile" rather than inventing a benchmark for them.
    """
    names = " ".join([
        str(report.get("benchmark_id") or ""),
        str(report.get("profile") or ""),
        str(report.get("datastream") or ""),
    ]).lower()
    os_key = host_os(host)
    if os_key:
        found = BenchmarkProfile.objects.filter(os=os_key).first()
        if found is not None:
            return found
    for profile in BenchmarkProfile.objects.exclude(match=""):
        if profile.match.lower() in names:
            return profile
    return None


def rescore(scan: ComplianceScan, *, at=None) -> ComplianceScan:
    """Recompute and save *scan*'s score from its stored results and exceptions.

    Called at ingest and by nothing else in this phase: an exception granted
    afterwards does not rewrite history — the next scan reflects it. That is
    deliberate; a compliance score someone can change after the fact is not
    evidence of anything.
    """
    entries = list(scan.results.values("rule_id", "severity", "result"))
    exceptions = active_exceptions(scan.host, at=at)
    score, counts, excepted = score_results(entries, exceptions)
    scan.score = score
    scan.counts = counts
    scan.excepted_count = excepted
    scan.save(update_fields=["score", "counts", "excepted_count"])
    return scan


@transaction.atomic
def ingest_report(host, raw_output: str, *, started_at=None, requested_by=None,
                  via_schedule=False) -> ComplianceScan:
    """Store one `cis_scan` task result as a scan with its rules and score.

    Raises :class:`ScanReportError` for anything unusable *before* writing a
    row, so a malformed report cannot leave a half-stored scan behind.
    """
    report = extract_report(raw_output)
    rules = clean_rules(report)
    if not rules:
        raise ScanReportError(
            "the scan reported no usable rules, so it says nothing about this host")

    started = _timestamp(report.get("started_at")) or started_at or now()
    finished = _timestamp(report.get("finished_at")) or now()
    if finished < started:
        # A clock that went backwards (an agent whose NTP caught up mid-scan)
        # would otherwise store a negative-duration scan forever.
        finished = max(finished, started)

    profile = profile_for(report, host)
    scan = ComplianceScan.objects.create(
        host=host,
        profile=profile,
        profile_ref=str(report.get("benchmark_id") or report.get("profile") or "")[:255],
        started_at=started,
        finished_at=finished,
        omitted_rules=_count(report.get("omitted")),
        requested_by=requested_by,
        requested_via_schedule=bool(via_schedule),
    )
    ComplianceResult.objects.bulk_create(
        ComplianceResult(scan=scan, **rule) for rule in rules
    )
    rescore(scan, at=finished)
    return scan


def _timestamp(value):
    """An agent-reported ISO timestamp as an aware datetime, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    from django.utils.dateparse import parse_datetime

    parsed = parse_datetime(value.strip())
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        from django.utils.timezone import utc

        parsed = parsed.replace(tzinfo=utc)
    return parsed


def _count(value) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, number)


def counts_summary(scan: ComplianceScan) -> dict:
    """The scan's counts in the fixed key order, for the API and UI."""
    stored = scan.counts or {}
    return {key: int(stored.get(key, 0)) for key in COUNT_KEYS}
