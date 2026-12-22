"""Scheduled AI log reviews (logs.6).

A run reads the lines that have arrived since the run before, with the logs.5
engine, keeps the answer as a ``LogAnalysis``, and raises at most one alert
when a finding reaches the review's bar. It runs no task: a draft in the answer
waits for a human, as everywhere else.
"""
import logging
from datetime import timedelta

from django.db.models import F, Q, Window
from django.db.models.functions import RowNumber
from django.http import QueryDict
from django.utils import timezone

from apps.aisuggest.providers import ProviderError
from apps.alerts.models import Alert
from apps.alerts.notifications import dispatch_alert_notification
from vigil import hooks, scoping

from . import ai
from .models import LogAnalysis, LogEntry, LogReview, clean_text

logger = logging.getLogger(__name__)

#: What a review may narrow by: the search filters that still mean something
#: next month. A run sets its own time window.
SCOPE_FILTERS = ("host", "site", "tag", "source", "stream", "severity", "q")
#: A first run reads this far back, not the whole store.
FIRST_WINDOW = timedelta(hours=24)
#: Lines younger than this wait for the next run: a batch still being written
#: would otherwise slip behind ``read_to`` and never be read.
SETTLE = timedelta(minutes=1)
#: One question to the model holds about 60,000 characters of log, so a run
#: asks as often as its lines need, but never more than this.
MAX_PARTS = 10
#: A run still marked as running after this died with its worker.
RUN_STALE = timedelta(hours=2)
#: The same finding on the same hosts does not page again within this.
REPEAT_WINDOW = timedelta(hours=24)
FAILURES_BEFORE_ALERT = 3
KEEP_RUNS = 100

_RANK = {"info": 0, "warning": 1, "error": 2, "critical": 3}
_BAR = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_ALERT_SEVERITY = {"info": "info", "warning": "warning", "error": "warning",
                   "critical": "critical"}
_OPEN = (Alert.State.FIRING, Alert.State.ACKNOWLEDGED)


# --- scope ----------------------------------------------------------------------


def _params(scope) -> QueryDict:
    params = QueryDict("", mutable=True)
    for key in SCOPE_FILTERS:
        value = scope.get(key)
        for item in (value if isinstance(value, list) else [value]):
            if item not in (None, ""):
                params.appendlist(key, clean_text(str(item))[:500])
    return params


def _lines(scope):
    """``(queryset, error)``: every line the scope names, on any site. Vigil's own
    audit lines are never among them: an alert is read more widely than they are."""
    from .views import _filtered_entries

    qs, refused = _filtered_entries(
        None, _params(scope), LogEntry.objects.exclude(source=LogEntry.Source.VIGIL))
    return (None, str(refused.data.get("detail") or refused.data.get("error") or "bad filter")
            ) if refused is not None else (qs, None)


def clean_scope(scope):
    """``(scope, error)`` for what the editor sent. Refused now rather than at
    two in the morning."""
    if not isinstance(scope, dict):
        return None, "Must be an object of search filters."
    unknown = sorted(str(key) for key in scope if key not in SCOPE_FILTERS)
    if unknown:
        return None, f"Unknown filter {unknown[0][:40]!r}."
    kept = {key: values if key in ("host", "source") else values[-1]
            for key, values in _params(scope).lists()}
    if LogEntry.Source.VIGIL in kept.get("source", []):
        return None, "A review cannot read Vigil's own log."
    _qs, error = _lines(kept)
    return (None, error) if error else (kept, None)


# --- when -----------------------------------------------------------------------


def claim_due(at=None) -> list:
    """The ids of the reviews due now, each moved on to its next time first, so a
    second beat, or a run longer than a minute, cannot start one twice."""
    at = at or timezone.now()
    claimed = []
    for review in LogReview.objects.filter(enabled=True, next_run_at__lte=at):
        if LogReview.objects.filter(pk=review.pk, next_run_at=review.next_run_at).update(
                next_run_at=review.next_after(at)):
            claimed.append(review.pk)
    return claimed


def is_running(review, at=None) -> bool:
    at = at or timezone.now()
    return review.running_since is not None and review.running_since > at - RUN_STALE


# --- a run ----------------------------------------------------------------------


def run_review(review_id, at=None):
    """Run one review and return its ``LogAnalysis``, or None when there was
    nothing to read, it failed, or it was already running."""
    at = at or timezone.now()
    free = Q(running_since__isnull=True) | Q(running_since__lte=at - RUN_STALE)
    if not LogReview.objects.filter(free, pk=review_id).update(running_since=at):
        return None
    review = LogReview.objects.select_related("provider").get(pk=review_id)
    try:
        run = _read_and_tell(review, at)
    except Exception as exc:  # noqa: BLE001 - every failure is counted and shown
        if not isinstance(exc, (ProviderError, ai.AnalysisError)):
            logger.exception("log review %s failed", review.pk)
        _failed(review, at, exc)
        return None
    finally:
        LogReview.objects.filter(pk=review_id).update(running_since=None, last_run_at=at)
    LogReview.objects.filter(pk=review_id).update(
        read_to=at - SETTLE, last_error="", consecutive_failures=0)
    _clear_failure_alerts(review)
    return run


def _read_and_tell(review, at):
    if review.provider is None or not (review.provider.enabled and review.provider.configured):
        raise ProviderError("Its AI model was removed, switched off or is not set up.")
    qs, error = _lines(review.scope)
    if error:
        raise ProviderError(error)
    qs = qs.filter(received_at__lte=at - SETTLE,
                   received_at__gt=review.read_to or at - FIRST_WINDOW)
    total = qs.count()
    entries = _share(qs, review.max_lines)
    if not entries:
        return None
    answer = _ask(review, entries)
    unread = answer.pop("unread")
    run = LogAnalysis.objects.create(
        review=review, provider=review.provider, provider_name=review.provider.name,
        scope={"filter": review.scope, **({"question": review.focus} if review.focus else {})},
        result={**answer, "lines_read": len(entries) - unread,
                "skipped_lines": total - len(entries) + unread, "alert_id": None})
    _tell(review, run, entries, at)
    old = list(review.runs.order_by("-created_at").values_list("pk", flat=True)[KEEP_RUNS:])
    LogAnalysis.objects.filter(pk__in=old).delete()
    return run


def _share(qs, limit) -> list:
    """At most *limit* lines, and no more than the model will be asked about,
    oldest first. The hosts take turns, each with its newest line, so a host that
    floods its log cannot crowd the others out of the run."""
    turns = qs.select_related("host").annotate(turn=Window(
        RowNumber(), partition_by=F("host_id"),
        order_by=[F("received_at").desc(), F("ts").desc(), F("id").desc()],
    )).order_by("turn", "-received_at", "-id")[:limit]
    # A part stops at the line that does not fit, and no line is longer than
    # ai.MAX_LINE_CHARS, so every part is at least this full: all of *kept* is read.
    room, kept = ai.MAX_CHARS * MAX_PARTS * 0.8, []
    for entry in turns:
        room -= len(ai._prompt_line(entry)) + 9
        if kept and room < 0:
            break
        kept.append(entry)
    return sorted(kept, key=lambda entry: (entry.ts, entry.id))


def _ask(review, entries) -> dict:
    """The model's answer about all of *entries*, newest part first, put back
    together as one analysis."""
    parts, rest = [], entries
    while rest and len(parts) < MAX_PARTS:
        part = ai.run_analysis(review.provider, rest, review.focus)
        parts.append(part)
        rest = rest[:part["dropped_lines"]]
    findings: dict[tuple, dict] = {}
    for part in parts:
        for finding in part["analysis"]["findings"]:
            same = findings.setdefault(
                (_title(finding), finding["severity"]), {**finding, "evidence": []})
            same["evidence"] += [ref for ref in finding["evidence"]
                                 if ref not in same["evidence"]]

    def first(get):
        return next((value for part in parts if (value := get(part))), None)

    return {
        "analysis": {
            "summary": "\n\n".join(part["analysis"]["summary"] for part in reversed(parts)),
            "findings": sorted(findings.values(), key=lambda f: -_RANK[f["severity"]])[:100],
            "alert_rule": first(lambda p: p["analysis"]["alert_rule"]),
            "task_yaml": first(lambda p: p["analysis"]["task_yaml"])},
        # kind=kind keeps this round's kind, not the last one's.
        "rejected": {kind: first(lambda p, kind=kind: p["rejected"][kind])
                     for kind in ("task", "rule")},
        "lines": {ref: line for part in parts for ref, line in part["lines"].items()},
        "dropped_lines": 0,
        "elapsed_ms": sum(part["elapsed_ms"] for part in parts),
        "unread": len(rest)}


# --- alerts ---------------------------------------------------------------------


def _title(finding) -> str:
    return " ".join(finding["title"].split()).casefold()


def _tell(review, run, entries, at) -> None:
    """One alert for the run's findings at or above the bar. A finding that paged
    within the window, where that alert is still open, pages again only when it
    has got worse. The earlier alert is left as it is: it may be another site's."""
    hosts = {str(entry.pk): entry.host for entry in entries if entry.host_id}
    meeting = []
    for finding in run.result["analysis"]["findings"]:
        rank = _RANK[finding["severity"]]
        if rank >= _BAR[review.min_finding_severity]:
            cited = {h.pk: h for ref in finding["evidence"] if (h := hosts.get(ref))}
            key = [_title(finding), *sorted(str(pk) for pk in cited)]
            meeting.append((finding, list(cited.values()), key, rank))
    if not meeting:
        return

    earlier = [(tuple(key), rank, past.result["alert_id"])
               for past in review.runs.filter(created_at__gte=at - REPEAT_WINDOW * 2)
               .exclude(pk=run.pk)
               for key, rank in past.result.get("alerted", [])]
    still = {str(pk) for pk in Alert.objects.filter(
        pk__in={alert_id for _key, _rank, alert_id in earlier}, state__in=_OPEN,
        fired_at__gte=at - REPEAT_WINDOW).values_list("pk", flat=True)}

    def paged(key, rank):
        return next((alert_id for k, r, alert_id in earlier
                     if k == tuple(key) and r >= rank and alert_id in still), None)

    fresh = [m for m in meeting if not paged(m[2], m[3])]
    if not fresh:
        run.result["alert_id"] = paged(meeting[0][2], meeting[0][3])
        run.save(update_fields=["result"])
        return
    finding, cited, _key, _rank = fresh[0]
    host = cited[0] if cited else next((e.host for e in reversed(entries) if e.host_id), None)
    if host is None:
        return
    one_site = len({scoping.site_id_of(h) for h in {h.pk: h for h in hosts.values()}.values()}) == 1
    alert = Alert.objects.create(
        host=host, severity=_ALERT_SEVERITY[finding["severity"]],
        message=_message(review, finding, len(fresh), one_site),
        source_key=f"logreview:{review.pk}")
    run.result.update(alert_id=str(alert.pk), alerted=[[m[2], m[3]] for m in fresh])
    run.save(update_fields=["result"])
    dispatch_alert_notification(alert, "firing")
    hooks.emit("log_review_finding", alert=alert, review=review)


def _message(review, finding, count, one_site) -> str:
    """An alert is read by everyone who may see its host. The model's own words
    are quoted only when every line it was given came from one site: whatever a
    finding cites, its title could repeat something from any of them."""
    title = " ".join(finding["title"].split())[:300] if one_site else "a problem was found"
    more = f" (and {count - 1} more)" if count > 1 and one_site else ""
    return f"AI log review \"{review.name}\": {title}{more}. Open Logs, Reviews to read it."


def _failure_alerts(review):
    return Alert.objects.filter(source_key=f"logreview-fail:{review.pk}", state__in=_OPEN)


def _failed(review, at, exc) -> None:
    """Keep the reason on the review. The third failure in a row raises one alert;
    an alert needs a host, so it goes to one the review reads."""
    failures = review.consecutive_failures + 1
    LogReview.objects.filter(pk=review.pk).update(
        consecutive_failures=failures, last_error=clean_text(str(exc) or type(exc).__name__)[:500])
    if failures < FAILURES_BEFORE_ALERT or _failure_alerts(review).exists():
        return
    qs, error = _lines(review.scope)
    newest = None if error else qs.filter(host__isnull=False).select_related("host").order_by(
        "-ts").first()
    if newest is None:
        return
    alert = Alert.objects.create(
        host=newest.host, severity="info", source_key=f"logreview-fail:{review.pk}",
        message=f"AI log review failed: \"{review.name}\" has failed {failures} times in a row. "
                "Open Logs, Reviews for the reason.")
    dispatch_alert_notification(alert, "firing")


def _clear_failure_alerts(review) -> None:
    for alert in _failure_alerts(review):
        alert.state = Alert.State.RESOLVED
        alert.resolved_at = timezone.now()
        alert.save(update_fields=["state", "resolved_at"])
        dispatch_alert_notification(alert, "resolved")
