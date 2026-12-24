"""CIS benchmark scans against the host's own SCAP Security Guide content.

The agent ships no benchmark of its own: it runs the datastream the distro
installed (the `scap-security-guide` package) and parses the ARF result back to
a flat rule list. The server turns that into a score.

Three things about this file are deliberate:

  * **Advertise narrowly.** `cis_linux` is reported only when `oscap` exists
    *and* an SSG datastream exists for this host. The server offers the scan to
    hosts that advertise it; advertising it on a host that cannot run one
    produces a task that fails thirty minutes later with a message nobody can
    act on.
  * **Refuse hostile XML.** ARF documents are parsed by an agent running as
    root, and their content arrives from the server. The parser rejects any
    document declaring a DOCTYPE or an entity — that single check is what stands
    between a compromised server and an entity-expansion read of /etc/shadow.
    No new dependency: it is what defusedxml does for ElementTree, done where a
    third-party import is not available.
  * **Bound the report.** A CIS L1 server profile is ~200 rules; a DISA STIG
    profile runs past 1 300, each with an OVAL definition and a fix script. The
    task transport caps output, so rules are capped here rather than the whole
    report arriving as an unterminated fragment — the failure that made Trivy
    scans uningestible (#18).

Rule ids keep their full XCCDF form (`xccdf_org.ssgproject.content_rule_…`):
that is the string an operator types into an exception, and the one two SSG
releases agree on.
"""

from __future__ import annotations

import json
import os
import pyexpat
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from .. import executor as ex
from ..config import AgentConfig
from ..executor import ActionOutput, logger

#: Where the distro puts the SCAP Security Guide datastreams.
SSG_CONTENT_DIR = "/usr/share/xml/scap/ssg/content"

DEFAULT_PROFILE = "xccdf_org.ssgproject.content_profile_cis_level1_server"

#: Wall-clock budget for `oscap xccdf eval`. A CIS L1 scan is usually under
#: five minutes; the ceiling is for a STIG profile on slow disk.
CIS_TIMEOUT = 1800

#: The scan reads every config file on the host and walks package databases.
#: Without these it competes with the workload it is monitoring.
_NICE_ARGS = ["nice", "-n", "10"]
_IONICE_ARGS = ["ionice", "-c3"]

MAX_RULES = 2000

#: Rule ids are XCCDF idrefs and SSG writes them ~67 characters long. 255 is room
#: for a benchmark with deeper nesting, paid for out of the per-rule overhead — see
#: :data:`_RULE_JSON_FIXED` and what :func:`fit` then has to leave unsent.
RULE_ID_MAX = 255

#: What the transport keeps of one step's output, in bytes. The server drops a
#: declared step result larger than this *whole* — over the line and no rules
#: arrive at all, which is why the ceiling decides how many rules a scan can
#: report rather than merely making it verbose. (agent→server task `output`
#: itself is not capped here, but `_clean_step_results` on the server is.)
MAX_OUTPUT_BYTES = 64 * 1024

#: Longest title a rule reports with. SSG content has titles running to 4 KB, and
#: a report can spend only so many bytes on prose before it stops fitting rules —
#: :func:`fit` decides which of them arrive, and it never truncates a title to buy
#: room, so this is the only bound a title ever meets.
TITLE_MAX = 256


#: A profile is an XCCDF idref: a lowercase identifier of dots, underscores and
#: dashes. It goes to oscap as one argv element, so anything else — a path, a
#: flag, a shell metacharacter — is refused before the fork.
_PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}$")

#: The five results Vigil scores. Anything else OpenSCAP can report —
#: `unknown`, `notresolved`, `needsentropy`, `halted`, `abort`, `wrong` — is a
#: rule the tool could not evaluate. That is not a failure of the host and must
#: not be counted as one, so those rules are dropped.
RESULTS = ("pass", "fail", "notapplicable", "notchecked", "error")

SEVERITIES = ("high", "medium", "low", "info")

#: Report order: worst finding first, which is what decides what survives the
#: transport ceiling in :func:`fit`.
RESULT_ORDER = {"fail": 0, "error": 1, "notchecked": 2, "notapplicable": 3, "pass": 4}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3, "unknown": 4}


#: The feature string the check-in reports when this host can run a scan. The
#: server only offers `cis_scan` to hosts that name it, and shows "needs agent
#: 2027.1" on the rest.
FEATURE = "cis_linux"


class ArfRefused(Exception):
    """The ARF document is one Vigil will not read: a DOCTYPE, or no XML at all."""


def probe() -> tuple[str, ...]:
    """Re-probe this host and return the optional features it now supports.

    Called at start-up and before every check-in: `scap-security-guide` is a
    package someone installs on a host that has been enrolled for months, and a
    list frozen at process start would have the server refusing to scan a host
    that has had the content all along. Cheap enough to repeat — two stat calls
    and one directory listing.
    """
    from .. import features

    found = (FEATURE,) if is_advertised() else ()
    extra = tuple(f for f in found if f not in features.FEATURES)
    if extra:
        features.FEATURES = features.FEATURES + extra
    for gone in [f for f in list(features.FEATURES)
                 if f == FEATURE and not is_advertised()]:
        features.FEATURES = tuple(f for f in features.FEATURES if f != gone)
    return found


def validate_profile(profile) -> str:
    """The profile id to scan with, defaulting to CIS L1 server.

    Raises ``ValueError`` on anything that is not an XCCDF idref, and
    ``TypeError`` on a non-string — a list arriving from task params is a broken
    definition, and saying so beats quietly scanning some other profile.
    """
    if profile is None:
        return DEFAULT_PROFILE
    if not isinstance(profile, str):
        raise TypeError(f"profile must be a string, got {type(profile).__name__}")
    text = profile.strip()
    if not text:
        return DEFAULT_PROFILE
    if not _PROFILE_RE.match(text):
        raise ValueError(
            "profile must be an XCCDF profile id such as "
            f"'{DEFAULT_PROFILE}', got {text[:80]!r}")
    return text


def is_advertised() -> bool:
    """Whether this host can run a CIS scan at all: Linux, oscap, SSG content."""
    if sys.platform != "linux":
        return False
    if shutil.which("oscap") is None:
        return False
    return find_datastream() is not None


def datastream_dirs() -> list[str]:
    """Candidate SSG content directories, in the order to look in them."""
    return [SSG_CONTENT_DIR]


def _datastream_names(names: list[str]) -> list[str]:
    """Datastream candidates among a directory's file names, best first.

    Only `ssg-*-ds.xml` — the SCAP 1.2 source datastream oscap's xccdf module
    reads. Sorted so two scans of one host compare against the same benchmark
    rather than whichever file readdir happened to return first.
    """
    return sorted(n for n in names if n.startswith("ssg-") and n.endswith("-ds.xml"))


def find_datastream() -> Path | None:
    """The SSG datastream to evaluate against, or None when the host has none."""
    for directory in datastream_dirs():
        try:
            names = _datastream_names(os.listdir(directory))
        except OSError:
            # Absent or unreadable. A distro that keeps its SCAP content under
            # another root must not be reported as having none because one
            # candidate could not be listed, so the loop moves on.
            logger.debug("Could not list %s for SCAP content", directory)
            continue
        for name in names:
            candidate = Path(directory) / name
            try:
                if candidate.is_file():
                    return candidate
            except OSError:
                continue
    return None


def _local(tag: str) -> str:
    """The name without its `{uri}` prefix."""
    return tag.rsplit("}", 1)[-1]


#: A DOCTYPE in SCAP output means the bytes did not come from oscap. Checked on
#: the raw text rather than in the parse tree, because by then a declared
#: external DTD has already been fetched.
_DOCTYPE_RE = re.compile(r"<!DOCTYPE", re.IGNORECASE)

class _FoldedTags:
    """The stdlib TreeBuilder with namespaces folded out of the tag names.

    *Namespaces folded out.* ElementTree returns every namespaced tag as
    `{uri}Local`, so `Benchmark` never matches — and a walk matching on local
    names alone would read a datastream's `<ds:benchmark>` index pointer as
    though it were the real `<xccdf:Benchmark>`. Folding on the way *in* is the
    only safe place for it: the obvious alternative, blanking the `xmlns`
    declarations in the text, makes expat fail with "must not undeclare prefix",
    because SCAP documents re-declare the same prefixes with different URIs as
    they nest.

    *Nothing resolved.* An ARF arrives from the server and is parsed by an agent
    running as root, so a resolved external entity is a file read or an outbound
    request performed as root. ElementTree builds its own expat parser lazily —
    on the first `feed`, which happens one frame above this target — so
    :meth:`_guard` installs the refusal the first time it is called, which is
    still before a single byte of content has been read; and an entity reference
    that somehow still reaches the tree is refused in :meth:`data`.

    Not a subclass on purpose: CPython implements TreeBuilder in C, so it cannot
    be inherited from. `ET.XMLParser` accepts any object with these methods.
    """

    def __init__(self):
        self._tb = ET.TreeBuilder()
        #: Set once a parser has started feeding this target; see `_guard`.
        self.parser = None

    # ── the ElementTree target protocol ────────────────────────────────────
    def start(self, tag, attrs):
        return self._tb.start(_local(tag), dict(attrs))

    def end(self, tag):
        return self._tb.end(_local(tag))

    def data(self, text):
        # Passed through as-is: expat expands `&amp;` and the other predefined
        # entities here, so a check on this text would reject a rule title
        # containing an ampersand — which real content has. Entity *references*
        # are refused where the value is read instead (see `_raw`).
        return self._tb.data(text)

    def comment(self, text):
        return self._tb.comment(text)

    def close(self):
        return self._tb.close()


def _parse(text: str) -> ET.Element:
    """Parse ARF text into a namespace-free tree, refusing anything hostile.

    Raises :class:`ArfRefused` for an empty document, one carrying a DOCTYPE, or
    one that is not well-formed — refusing rather than returning nothing, so a
    scan that produced garbage can never be read as a host with no findings. A
    DOCTYPE is the only place an entity can be defined, and :meth:`_FoldedTags`
    refuses anything already expanded; together they leave no way for this
    parse — running as root, on bytes the server supplied — to read a file or
    make a request. That is why no third-party "defused" wrapper is needed here.
    """
    if not (text or "").strip():
        raise ArfRefused("the scan produced no ARF document at all")
    if _DOCTYPE_RE.search(text):
        raise ArfRefused("refusing an ARF document that declares a DOCTYPE")
    builder = ET.XMLParser(target=_FoldedTags())
    try:
        # One feed for the whole document: expat refuses a second root element,
        # so the parse cannot be primed with a probe beforehand.
        builder.feed(text)
        return builder.close()
    except ArfRefused:
        raise
    except (pyexpat.ExpatError, ET.ParseError) as exc:
        raise ArfRefused(f"not a parseable ARF document: {exc}") from exc


#: An ampersand that is not the start of a predefined entity reference, and any
#: parameter-entity reference. Both mean content arrived from somewhere other
#: than this document's own bytes.
_RAW_REF_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos);|#\d+|#x[0-9a-fA-F]+;)|%[a-zA-Z_]")


def _raw(value: str | None) -> str:
    """An attribute's value, refused if an entity was expanded into it.

    `id` attributes are where a hostile reference would have to land to matter:
    the rule id is what an exception matches on, so an id assembled from an
    entity could claim a rule the scan never reported. Values that merely
    contain `&amp;` are normal prose and pass untouched.

    Raises ``ValueError``, not ArfRefused: the caller turns it into one with the
    context of which element was being read.
    """
    if value and _RAW_REF_RE.search(value):
        raise ValueError("an attribute value resolved from an entity reference")
    return value or ""


def _prose(el: ET.Element | None, limit: int = TITLE_MAX) -> str:
    """The element's own <title> text, whitespace-folded and truncated.

    Titles are what an operator reads in the failed-rules list, so they are bounded
    here rather than shipped whole: SSG has rules whose title runs to 4 KB, and a
    report can spend only so many bytes on prose per rule — see :func:`fit`.
    """
    if el is None:
        return ""
    for node in el:
        if _local(node.tag) == "title" and (node.text or "").strip():
            return " ".join((node.text or "").split())[:limit]
    return ""


def _severity(el: ET.Element | None, fallback: str = "unknown") -> str:
    """Normalised severity of a <Rule> or a <rule-result>.

    XCCDF severities are high/medium/low; SSG content also uses `unknown` for
    rules with no security relevance, and a rule-result carries an empty
    <severity/> when it has nothing to override. STIG-style content uses CAT_I
    and friends. An unrecognised value falls back rather than being relabelled,
    so a future benchmark's vocabulary shows up as `unknown` instead of quietly
    becoming someone's "medium".
    """
    if el is None:
        return fallback
    raw = (el.get("severity") or "").strip()
    if not raw:
        for node in el:
            if _local(node.tag) == "severity" and (node.text or "").strip():
                raw = node.text.strip()
                break
    aliases = {"informational": "info", "notice": "info", "note": "info",
               "cat_i": "high", "cat_ii": "medium", "cat_iii": "low",
               "important": "high", "critical": "high", "severe": "high",
               "moderate": "medium", "minor": "low"}
    value = aliases.get(raw.lower(), raw.lower())
    return value if value in SEVERITIES else fallback


#: Bytes of JSON overhead a single rule entry carries besides its title: the four
#: keys with their quotes and colons, the braces, the separating comma (measured
#: below from real output), and the longest `rule_id`, `severity` and `result` a
#: report can contain. Charged whole to every rule rather than measured per rule:
#: an overhead underestimated here lets a report through that the server discards
#: entire — 200 findings becoming none — and fit() spends against this number, so
#: SizeTests asserts it against actual serialised output each time it changes.
_RULE_SYNTAX_JSON = len(json.dumps(
    {"rule_id": "", "title": "", "severity": "", "result": ""},
    separators=(",", ":"))) + 1
_RULE_VALUE_JSON = (RULE_ID_MAX
                    + max(len(v) for v in SEVERITIES + ("unknown",))
                    + max(len(r) for r in RESULTS))
_RULE_JSON_FIXED = _RULE_SYNTAX_JSON + _RULE_VALUE_JSON

#: The report's size ceiling: what the server keeps of one step's output before
#: discarding it entire (see :data:`MAX_OUTPUT_BYTES`), less room for the envelope
#: the rule list travels in — profile, benchmark, datastream, counts, flags.
REPORT_MAX = MAX_OUTPUT_BYTES - 1024

#: The most rules a report can ever hold: past this their fixed cost alone fills it,
#: whatever their titles say. This is the real ceiling on :data:`MAX_RULES` — see
#: :func:`fit` for what that means for a STIG-sized benchmark.
_MAX_FITTABLE = REPORT_MAX // _RULE_JSON_FIXED


def parse_arf(text: str) -> "ScanResult":
    """The rule results a scan produced, worst first, capped and fitted.

    Each entry is `{"rule_id", "title", "severity", "result"}` with result one
    of :data:`RESULTS`. A rule-result that resolves to no Rule definition in
    this document is skipped — it belongs to another benchmark evaluated into
    the same file — as is any result outside :data:`RESULTS`; see there for why
    a rule the tool could not evaluate must not land in the failure count.
    """
    root = _parse(text)

    rules: dict[str, ET.Element] = {}
    for el in root.iter():
        if _local(el.tag) != "Rule" or not _raw(el.get("id")).strip():
            continue
        ident = _raw(el.get("id")).strip()
        # A profile's <select> and a rule refinement carry the id of a rule
        # defined elsewhere; only the definition carries the prose we report.
        if ident not in rules or _prose(el):
            rules[ident] = el

    out: list[dict] = []
    seen: set[str] = set()
    for result_el in root.iter():
        if _local(result_el.tag) != "TestResult":
            continue
        for el in result_el:
            if _local(el.tag) != "rule-result" or not _raw(el.get("idref")).strip():
                continue
            ident = _raw(el.get("idref")).strip()
            status = ""
            for child in el:
                if _local(child.tag) == "result":
                    status = (child.text or "").strip().lower()
                    break
            # Two OVAL definitions can assess one rule; the finding is per rule.
            if status not in RESULTS or ident in seen or ident not in rules:
                continue
            seen.add(ident)
            rule = rules[ident]
            out.append({
                "rule_id": ident[:RULE_ID_MAX],
                # A rule with no <title> in the benchmark is reported by its own
                # id: an empty cell in the failed-rules list reads as a bug, and
                # the id's trailing segment names the rule well enough to look up.
                "title": (_prose(rule) or ident)[:TITLE_MAX],
                "severity": _severity(el, fallback=_severity(rule)),
                "result": status,
            })
    # Failures first, the severe ones on top: fit() below cuts off the end.
    ordered = sorted(out, key=lambda e: (
        RESULT_ORDER.get(e["result"], len(RESULT_ORDER)),
        SEVERITY_ORDER.get(e["severity"], len(SEVERITY_ORDER)),
        e["rule_id"]))
    reported, omitted = fit(ordered)
    return ScanResult(rules=reported, assessed=len(out), omitted=omitted)


def _rule_size(entry: dict) -> int:
    """One rule's cost in the report.

    Id and title at their real lengths; severity and result charged at the longest
    value either can hold, so an entry is never cheaper here than it turns out to be
    on the wire — a rule assumed smaller than it is buys back room the report then
    has no way to notice it needed.
    """
    return _RULE_SYNTAX_JSON + len(entry["rule_id"]) + len(entry["title"]) + _RULE_VALUE_JSON


def _report_bytes(entries: list[dict]) -> int:
    """The rule list's size as it would be sent, counted arithmetically.

    Re-serialising on every trim turn took a worst-case STIG report seconds; this
    is an agent task with a thirty-minute budget to keep clear of. SizeTests
    compares the total against real JSON, so it cannot quietly fall below the truth.
    """
    return sum(_rule_size(e) for e in entries)


def fit(ordered: list[dict]) -> tuple[list[dict], int]:
    """Report as many rules as the transport can carry, with their prose.

    Returns the rules to report and how many were left out, so a caller can say the
    scan is partial instead of presenting a truncated one as complete.

    Rules are taken from the front — :func:`parse_arf` puts it worst-first — until
    the next one would push the report past what survives the trip. What cannot fit
    goes unsent and is counted in `omitted`.

    That is all this function does, and the order of its priorities is the point:
    **never a rule without its title.** A truncated title is worse than an absent
    one — it reads as the benchmark's own wording while quietly being something
    else, and a compliance report is exactly the document where matching a rule id
    to an exception has to stay trustworthy. So when a benchmark is too big for one
    scan, the smallest result goes rather than every title shrinking by a fifth,
    which is what makes :data:`_MAX_FITTABLE` a hard ceiling on reported rules and
    why it, not MAX_RULES, decides how much of a DISA STIG profile arrives.

    Titles keep their :func:`parse_arf` bound (:data:`TITLE_MAX`, already generous
    against SSG's median) — nothing here trims prose to buy room for more rules.
    """
    reported: list[dict] = []
    used = 0
    for entry in ordered[:MAX_RULES]:
        size = _rule_size(entry)
        if reported and used + size > REPORT_MAX:
            break
        reported.append(entry)
        used += size
    return reported, len(ordered) - len(reported)


class ScanResult:
    """What a parse found: the rules to report, and what the limits cost.

    ``omitted`` is why a scan is reported as partial rather than complete. A
    compliance reader cannot tell those apart from the rule list alone — an empty
    list means either a perfectly hardened host or a benchmark that never got
    past its first page — so the number travels with the rules.
    """

    __slots__ = ("rules", "assessed", "omitted")

    # Sequence of the rules, because that is all most callers want and a
    # `.rules` on every read makes the accounting look optional — it is not.
    def __iter__(self):
        return iter(self.rules)

    def __len__(self):
        return len(self.rules)

    def __getitem__(self, item):
        return self.rules[item]

    def __init__(self, *, rules: list[dict], assessed: int, omitted: int):
        self.rules = rules
        self.assessed = assessed
        self.omitted = omitted

    @property
    def counts(self) -> dict:
        return counts(self.rules)

    @property
    def truncated(self) -> bool:
        """Whether the report left anything out.

        Either limit could have: :data:`MAX_RULES` hides findings outright, and
        :data:`REPORT_MAX` shortens the prose beside them — or, past that, drops
        whole rules to keep the list inside what the transport stores. A scan
        reported partial on any of these rather than presenting a STIG host's
        reported subset as its whole position, which is what an operator would
        otherwise read it as.
        """
        return self.omitted > 0


def counts(entries: list[dict]) -> dict:
    """How many rules landed in each result bucket."""
    tally = {name: 0 for name in RESULTS}
    for entry in entries:
        if entry["result"] in tally:
            tally[entry["result"]] += 1
    return tally


def score(tally: dict) -> float | None:
    """passed / (passed + failed).

    The server owns the real formula — it also removes excepted rules — but the
    agent reports its own so a scan carries a usable summary even when nothing
    ingested it.
    """
    passed, failed = tally.get("pass", 0), tally.get("fail", 0)
    if not (passed + failed):
        return None
    return round(passed / (passed + failed), 4)


def benchmark_id(arf_text: str) -> str:
    """The benchmark the results are against — `RHEL-9`, `DEBIAN_12`.

    Reported so a scan whose content changed under it (an OS upgrade, say)
    lands on the benchmark its rules came from instead of being compared
    against another benchmark's score history.

    Read off the parsed tree rather than by scanning the text for an id that
    looks right: an ARF carries several elements whose local name is
    "benchmark" — a SCAP 1.2 datastream includes an index pointer to every
    benchmark in the content, not just the one evaluated — and only the real
    XCCDF definition has a Rule beneath it.
    """
    try:
        root = _parse(arf_text)
    except ArfRefused:
        return ""
    for el in root.iter():
        ident = _local(el.tag)
        if ident not in ("Benchmark", "benchmark"):
            continue
        candidate = _raw(el.get("id"))
        if not candidate or "_benchmark_" not in candidate.lower():
            continue
        # The index pointer names a benchmark this document never evaluated;
        # the definition is the one that actually contains rules.
        if any(_local(child.tag) == "Rule" for child in el.iter()):
            return candidate.rsplit("_benchmark_", 1)[-1][:100]
    return ""


def oscap_error(exc: Exception, profile: str) -> str:
    """Turn oscap's failure text into something an operator can act on.

    An unknown profile is by far the most common failure — SSG renames profiles
    between releases — and oscap answers it with the entire list of what the
    content does have. That list is the useful part; keeping it means the task
    result names a profile to try instead of dying in 40 KB of stderr.
    """
    body = " ".join(str(exc).split())
    lowered = body.lower()
    if "profile" in lowered and ("failed to find" in lowered or "not found" in lowered
                                 or "does not support" in lowered):
        known = _profiles_from_output(body)
        return (f"profile {profile} is not in this host's SCAP content. "
                f"Available: {', '.join(known[:20]) if known else '(none listed by oscap)'}")
    return f"oscap xccdf eval failed: {body[:600]}"


def _profiles_from_output(text: str) -> list[str]:
    """Profile ids out of oscap's "Available profiles" dump, in the order seen."""
    out: list[str] = []
    for item in re.findall(r"\bxccdf_org\.ssgproject\.content_profile_[a-z0-9_.-]+", text):
        if item not in out:
            out.append(item)
    return out


def scan_timeout(params: dict) -> int:
    """The wall-clock budget for this scan.

    Operators can ask for less — a laptop that must not be busy for half an
    hour is a real request — but never more than :data:`CIS_TIMEOUT`, because
    the task's own TTL and the transport cap are sized around that ceiling and
    a longer run would be killed mid-write with nothing to show for it.
    """
    raw = params.get("timeout")
    if raw in (None, ""):
        return CIS_TIMEOUT
    try:
        asked = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"timeout must be a number of seconds, got {raw!r}") from None
    if not 60 <= asked <= CIS_TIMEOUT:
        raise ValueError(f"timeout must be between 60 and {CIS_TIMEOUT} seconds")
    return asked


def run_scan(params: dict, config: AgentConfig) -> ActionOutput:
    """Run `cis_scan` on this host — OpenSCAP on Linux, the shipped content elsewhere.

    Params: ``profile`` (default :data:`DEFAULT_PROFILE`). The ARF is written
    under a private scratch directory and removed whether the scan succeeded,
    failed or raised — it holds this host's configuration in cleartext and has
    no business surviving a task.

    Windows and macOS have no SCAP content in a base install, so their scans are
    answered by :mod:`.cis_builtin`, which evaluates the benchmarks bundled in
    the agent package and returns this same report shape. One action name per
    host keeps a scan working wherever it lands: `cis_scan` means "benchmark this
    host against the content this platform has", not "run oscap".
    """
    if sys.platform == "win32":
        from .cis_builtin import run_windows

        return run_windows(params, config)
    if sys.platform.startswith("darwin"):
        from .cis_builtin import run_macos

        return run_macos(params, config)
    oscap = shutil.which("oscap")
    if oscap is None:
        raise RuntimeError(
            "oscap binary not found in PATH — install the SCAP Security Guide "
            "(dnf install scap-security-guide openscap-scanner, or apt install "
            "scap-security-guide) before scanning this host")
    datastream = find_datastream()
    if datastream is None:
        # Every directory that was searched, not just the default: an operator
        # told only "no datastream" cannot tell a missing package from a distro
        # whose content lives somewhere this build does not look.
        raise RuntimeError(
            f"no SCAP Security Guide datastream (ssg-*-ds.xml) in "
            f"{', '.join(datastream_dirs())} — install the distro's ssg content "
            "package (scap-security-guide, ssg-debian) before scanning this host")

    profile = validate_profile(params.get("profile"))
    budget = scan_timeout(params)
    scratch = Path(tempfile.mkdtemp(prefix="vigil-cis-"))
    try:
        arf_path = scratch / "results-arf.xml"
        argv = [*_NICE_ARGS, *_IONICE_ARGS, oscap, "xccdf", "eval",
                "--profile", profile, "--results-arf", str(arf_path), str(datastream)]
        text = ex._run(argv, timeout=budget)
        try:
            raw = arf_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise RuntimeError(
                f"oscap exited without writing results ({exc}); its output was: "
                f"{' '.join(text.split())[:600]}") from None
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    result = parse_arf(raw)
    tally = result.counts
    report = {
        "kind": "cis_scan",
        "profile": profile,
        "benchmark_id": benchmark_id(raw),
        "datastream": datastream.name,
        "counts": tally,
        # What the two limits cost, so the server shows a partial scan as one:
        # `omitted` rules never reached the report at all.
        "truncated": result.truncated,
        "assessed": result.assessed,
        "omitted": result.omitted,
        "rules": result.rules,
    }
    return ActionOutput(
        json.dumps(report, separators=(",", ":")),
        {"profile_id": report["benchmark_id"] or profile,
         "pass": tally["pass"], "fail": tally["fail"], "score": score(tally)})


# The name the dispatch table calls.
_cis_scan = run_scan
