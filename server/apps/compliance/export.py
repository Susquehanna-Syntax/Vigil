"""The Compliance page's "Export": CSV rows and the printable summary.

Both renderings answer the same question — where does this fleet stand against
its benchmarks, and what has someone excused — so they read exactly the data
the page reads (:mod:`apps.compliance.scans`), through the same per-host scope.
One site's export never contains another site's hosts, and a Viewer may take
both: an export moves nothing, it only re-presents findings an operator can
already see on screen.

CSV is one row per host in this caller's fleet that has a finished scan. The
percentages are the stored score times 100 — never recomputed here — so the
file and the page cannot drift apart because two places divided differently.
"""

from __future__ import annotations

import csv
import io

#: Column order of :func:`hosts_csv`. Header names are stable words rather than
#: pretty ones: an operator opens this in a spreadsheet and filters on them.
COLUMNS = [
    "host", "os", "site", "profile", "score_percent", "passed", "failed",
    "notapplicable", "notchecked", "error", "excepted", "omitted_rules",
    "scanned_at", "top_failed_rule", "top_failed_severity",
]


def _pct(score) -> str:
    return "" if score is None else f"{round(score * 100, 1):g}"


def hosts_csv(rows) -> str:
    """The per-host rows as CSV text.

    *rows* comes from :func:`apps.compliance.scans.score_rows`, so the worst
    host is the first line of the file too.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(COLUMNS)
    for row in rows:
        counts = row["counts"]
        top = row["top_rules"][0] if row["top_rules"] else None
        writer.writerow([
            row["hostname"], row["os"], row["site"], row["profile"],
            _pct(row["score"]), row["passed"], row["failed"],
            int(counts.get("notapplicable", 0)), int(counts.get("notchecked", 0)),
            int(counts.get("error", 0)), row["excepted_count"],
            row["omitted_rules"], row["scanned_at"] or "",
            (top or {}).get("rule_id", ""), (top or {}).get("severity", ""),
        ])
    return buf.getvalue()


def exceptions_csv(rows) -> str:
    """The exception rows as CSV, one per line, rule then scope then expiry."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["rule_id", "os", "host", "tags", "reason", "expires_at",
                     "granted_by"])
    for row in rows:
        writer.writerow([
            row["rule_id"], row["os"], row["hostname"],
            " ".join(row["tags"]), row["reason"], row["expires_at"] or "",
            row["created_by"] or "",
        ])
    return buf.getvalue()
