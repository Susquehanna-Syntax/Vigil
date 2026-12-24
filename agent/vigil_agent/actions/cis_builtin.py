"""The built-in CIS Level 1 content for Windows and macOS, evaluated by the agent.

Linux has OpenSCAP; Windows and macOS do not have benchmark content in a base
install, so the checks themselves ship inside the agent package as JSON (see
``vigil_agent/cis/windows_l1.json`` and ``macos_l1.json``) and are evaluated
here. The report this produces is *the same shape* cis.1 defined for an oscap
scan — `{"kind", "profile", "benchmark_id", "counts", "rules", …}` — so the
server scores one benchmark without knowing how its rules were read.

Five things about this file are deliberate:

  * **Commands come from the shipped content, never from task params.** There is
    no template to fill and nothing a task can name: `run_profile` takes no
    command, no registry path and no profile. `load_content` refuses any shipped
    check that would turn into one (a non-list argv, an over-long argv), so the
    invariant lives next to the data rather than in whoever wrote the JSON.
  * **A rule Vigil could not evaluate is not a failure.** When a source cannot
    be read at all — no registry on the platform, `sc.exe` absent, a tool that
    is not installed — its checks report `notapplicable`, which cis.1's scoring
    already leaves out of the denominator. A *missing* value in a source that
    did read is different: that is a finding, and the check's own expectation
    (`absent`, or `absent_is_pass`) decides what it means.
  * **One probe per source.** A scan reads the registry keys it names once each,
    exports the local security policy once into a private temp file that never
    outlives the scan, gets the whole service table in one call and the whole
    audit policy in another — a benchmark of 70 rules must not fork 70 processes.
  * **Sizes carry over.** The report travels in the same task output as an oscap
    one and meets the same ceiling, so it borrows cis.1's fitter rather than
    keeping a second budget nobody would remember to update.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..config import AgentConfig
from ..executor import ActionOutput, logger
from . import cis

#: The content directory inside the agent package. Shipped with the code: a
#: Windows host is not going to be told to install anything to be checked.
CONTENT_DIR = Path(__file__).resolve().parent.parent / "cis"

#: One check's wall-clock budget. `secedit /export` and `auditpol /get` are
#: sub-second on a healthy host; the ceiling is for a domain controller under
#: load, where the same export takes minutes.
COMMAND_TIMEOUT = 120

WINDOWS_FEATURE = "cis_windows"
MACOS_FEATURE = "cis_macos"

#: The kinds the shipped content may use. `defaults` reads macOS preferences;
#: `secedit`, `auditpol` and `service` are Windows-only. `command_output_regex`
#: is cross-platform and carries each profile's one-off tools.
KINDS = (
    "registry",
    "secedit",
    "auditpol",
    "service",
    "defaults",
    "command_output_regex",
)

_OPS = (
    "absent",
    "present",
    "equals",
    "equals_any",
    "int_gte",
    "int_lte",
    "int_between",
    "regex",
    "regex_not",
    "includes",
    "includes_any",
)

#: How many argv elements one command check may carry. The shipped content runs
#: to six (a PowerShell one-liner is one element); anything longer reads like a
#: pipeline somebody typed by hand.
_MAX_ARGV = 12


class ContentError(Exception):
    """The shipped check content is something this runner cannot evaluate."""


# ── content loading ─────────────────────────────────────────────────────────


def content_path(platform: str) -> Path | None:
    """The shipped content file for a platform key ("windows"/"macos")."""
    name = {"windows": "windows_l1.json", "macos": "macos_l1.json"}.get(platform)
    return CONTENT_DIR / name if name else None


def load_content(path: Path) -> dict:
    """Read and validate a check-content file.

    Raises :class:`ContentError` rather than returning a partial profile: a scan
    that quietly reported 12 of 70 rules would be read as a clean host.
    """
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ContentError(f"check content {path.name} is not installed") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ContentError(f"check content {path.name} cannot be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ContentError(
            f"check content {path.name} is not valid JSON: {exc}"
        ) from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("checks"), list):
        raise ContentError(f"check content {path.name} has no checks list")
    for key in ("profile", "benchmark_id"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ContentError(f"check content {path.name} is missing its {key}")

    seen: set[str] = set()
    for i, check in enumerate(raw["checks"]):
        label = check.get("rule_id") if isinstance(check, dict) else f"check {i}"
        _validate_check(check, label, seen)
        seen.add(str(check["rule_id"]))
    return raw


def _validate_check(check, label, seen: set) -> None:
    """One check's shape, its op, and the fixed-command rule."""
    if not isinstance(check, dict):
        raise ContentError(f"{label}: a check is an object")
    for key in ("rule_id", "title", "severity", "kind", "params", "expected"):
        if key not in check:
            raise ContentError(f"{label}: missing {key}")
    if not isinstance(check["rule_id"], str) or not check["rule_id"].strip():
        raise ContentError(f"{label}: rule_id must be a non-empty string")
    if check["rule_id"] in seen:
        # Two rules on one id would score as one and keep only one exception's
        # worth of cover, silently.
        raise ContentError(f"{check['rule_id']}: rule_id is used twice")
    if not isinstance(check["title"], str) or not check["title"].strip():
        raise ContentError(f"{check['rule_id']}: title must be a non-empty string")
    if check["severity"] not in cis.SEVERITIES:
        raise ContentError(
            f"{check['rule_id']}: unknown severity {check['severity']!r}"
        )
    if check["kind"] not in KINDS:
        raise ContentError(f"{check['rule_id']}: unknown kind {check['kind']!r}")
    if not isinstance(check["params"], dict):
        raise ContentError(f"{check['rule_id']}: params must be an object")
    expected = check["expected"]
    if not isinstance(expected, dict) or expected.get("op") not in _OPS:
        raise ContentError(f"{check['rule_id']}: expected.op is not one of {_OPS}")

    params = check["params"]
    if check["kind"] == "command_output_regex":
        argv = params.get("argv")
        if not isinstance(argv, list) or not argv:
            raise ContentError(
                f"{check['rule_id']}: command_output_regex needs an argv list"
            )
        if len(argv) > _MAX_ARGV:
            raise ContentError(
                f"{check['rule_id']}: argv is too long to be a fixed command"
            )
        for part in argv:
            if not isinstance(part, str):
                raise ContentError(f"{check['rule_id']}: argv must be strings")
    elif check["kind"] == "registry":
        if (
            not isinstance(params.get("path"), str)
            or not params.get("path", "").strip()
        ):
            raise ContentError(f"{check['rule_id']}: registry needs a path")
        if not isinstance(params.get("value"), str):
            raise ContentError(f"{check['rule_id']}: registry needs a value name")
    elif check["kind"] in ("secedit", "auditpol", "service", "defaults"):
        wanted = {
            "secedit": "name",
            "auditpol": "subcategory",
            "service": "name",
            "defaults": "key",
        }[check["kind"]]
        if not isinstance(params.get(wanted), str) or not params[wanted].strip():
            raise ContentError(f"{check['rule_id']}: {check['kind']} needs a {wanted}")


def content_checks(platform: str, path: Path | None = None) -> dict:
    """The validated content for "windows" or "macos"."""
    resolved = path or content_path(platform)
    if resolved is None:
        raise ContentError(f"no built-in CIS content for platform {platform!r}")
    return load_content(resolved)


# ── expectation evaluation ──────────────────────────────────────────────────


class Missing:
    """No value where one was expected. One instance, :data:`MISSING`."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<missing>"


#: The observed-value sentinel for "the source had no such entry", as distinct
#: from the empty string a registry value or `defaults read` can really hold.
MISSING = Missing()


class CommandError:
    """A shipped command that is installed but timed out or could not run.

    Not :data:`MISSING`: an absent tool says nothing about the host, but one
    that failed to answer must not be read as compliant. One instance,
    :data:`COMMAND_ERROR`; only command checks ever see it.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "COMMAND_ERROR"


COMMAND_ERROR = CommandError()


def _as_int(text):
    """The integer a value reads as, or None. Registry numbers arrive in hex."""
    s = str(text).strip().strip('"')
    if not s:
        return None
    # Hex only with its 0x prefix (registry DWORDs); everything else is decimal,
    # so "010" is ten and a word such as "face" is not a number at all.
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        return None


def evaluate(expected: dict, value) -> str:
    """``pass``/``fail`` for one expectation against an observed value.

    ``value`` is the observed text, or :data:`MISSING` when the source had no
    such entry. An op applied to something it cannot read (a "yes" where a
    number was expected) fails: a benchmark must not hand out a pass because a
    host's configuration is unparseable.
    """
    op = expected["op"]
    if op == "absent":
        return "pass" if value is MISSING else "fail"
    if op == "present":
        return "pass" if value is not MISSING and str(value).strip() else "fail"

    if value is MISSING:
        # Only `absent`/`present` can be met by a missing entry directly. Every
        # other op needs the value that isn't there — unless the check said a
        # host whose edition lacks the policy passes, which is what
        # `absent_is_pass` means and why the shipped content leans on it.
        return "pass" if expected.get("absent_is_pass") else "fail"

    text = str(value).strip()
    if op == "equals":
        return _equals(text == str(expected["value"]).strip())
    if op == "equals_any":
        # `startup_ok` is this expectation's second half, riding on the same
        # service read: the observed text then carries the start type after the
        # state, and a rule that asks both is met by neither half alone.
        accepted = expected["value"]
        if isinstance(accepted, str):
            # One accepted value, not a string to iterate character by character.
            accepted = [accepted]
        # Only a service read with a startup half carries "state,start".
        state = text.split(",", 1)[0].strip() if expected.get(STARTUP_KEY) else text
        return _equals(
            state.lower() in [str(v).strip().lower() for v in accepted]
            and _startup_wanted(expected, text)
        )

    number = _as_int(text)
    if op == "int_gte":
        return (
            "pass"
            if number is not None and number >= int(expected["value"])
            else "fail"
        )
    if op == "int_lte":
        return (
            "pass"
            if number is not None and number <= int(expected["value"])
            else "fail"
        )
    if op == "int_between":
        inside = number is not None and int(expected["min"]) <= number <= int(
            expected["max"]
        )
        return "pass" if inside else "fail"

    if op in ("regex", "regex_not"):
        try:
            matched = re.search(str(expected["pattern"]), text) is not None
        except re.error:
            # An unparseable shipped pattern fails rather than passing.
            return "fail"
        if op == "regex":
            return "pass" if matched else "fail"
        return "pass" if not matched else "fail"

    if op in ("includes", "includes_any"):
        wanted = expected["value"]
        if isinstance(wanted, str):
            wanted = [wanted]
        wanted = [str(w).lower() for w in wanted]
        # `auditpol` writes a subcategory's settings as a delimited list under
        # `/format:list`; only whole fields are its answer. Whole *words* would
        # let the name of a subcategory satisfy the setting audited for it, which
        # is how "Success" ends up in half the subcategory names on a host.
        found = {part.strip().lower() for part in re.split(r"[,;]", text) if part.strip()}
        if op == "includes":
            return "pass" if all(w in found for w in wanted) else "fail"
        return "pass" if any(w in found for w in wanted) else "fail"

    return "fail"


#: One service check's startup-type half, written beside the state it shares an
#: `sc` read with. Not an op: no check's `expected.op` is ever this, so it lives
#: outside :data:`_OPS` and only a service expectation may carry it.
STARTUP_KEY = "startup_ok"


def _equals(passed: bool) -> str:
    """An expectation's own verdict, before any second half rides on it."""
    return "pass" if passed else "fail"


def _startup_wanted(expected: dict, observed: str) -> bool:
    """Whether a ``startup_ok`` list accepts the start type beside the state.

    The observed text is one service's `sc` read with the start type behind the
    state, so a check asking both is met by neither half alone. Asking it of a
    host that cannot say — no start type in the block — matches nothing: an
    unknown startup type buys no more compliance than an unknown state would.
    """
    wanted = expected.get(STARTUP_KEY)
    if not wanted:
        return True
    parts = [p.strip().lower() for p in observed.split(",")]
    if len(parts) < 2 or not parts[1]:
        return False
    return parts[1] in [str(w).strip().lower() for w in wanted]


# ── probes: one read of each source the content asks about ──────────────────


class Sources:
    """The host facts a scan reads, each fetched at most once.

    A Windows scan would otherwise run `secedit /export` fifteen times and dump
    the whole service table once per rule; those are the slow calls in it. The
    exported policy is removed by :meth:`cleanup` whether or not the scan found
    anything — it holds this host's account policy in cleartext.
    """

    def __init__(self, workdir: Path | None = None):
        self._registry: dict[str, str] | None = None
        self._secedit: dict[str, str] | None = None
        self._auditpol: dict[str, str] | None = None
        self._services: dict[str, tuple[str, str]] | None = None
        self._commands: dict[tuple, object] = {}
        self._defaults: dict[str, object] = {}
        #: Where `secedit /export` writes; removed by :meth:`cleanup`.
        self.workdir = workdir
        #: The checks this scan reads on behalf of, so sources that need to know
        #: what to fetch (the registry) ask rather than guess.
        self.checks: list[dict] = []

    def cleanup(self) -> None:
        if self.workdir is not None:
            shutil.rmtree(self.workdir, ignore_errors=True)
            self.workdir = None

    # -- Windows registry ----------------------------------------------------
    def registry(self, path: str, value: str):
        if self._registry is None:
            self._registry = read_registry(self.checks)
        return self._registry.get(registry_key(path, value), MISSING)

    # -- exported local security policy --------------------------------------
    def secedit(self, name: str):
        if self._secedit is None:
            self._secedit = parse_inf(read_secedit(self))
        return self._secedit.get(name.strip().lower(), MISSING)

    # -- advanced audit policy ------------------------------------------------
    def auditpol(self, subcategory: str):
        if self._auditpol is None:
            text = run_command(["auditpol.exe", "/get", "/category:*"], absent_ok=True)
            self._auditpol = parse_auditpol(text) if text is not MISSING else {}
        return self._auditpol.get(subcategory.strip().lower(), MISSING)

    # -- service control manager ----------------------------------------------
    def service_table(self):
        """The whole `sc` service table, or None when it could not be read.

        The distinction a missing service hinges on: an empty map means no dump
        arrived and nothing about this host was learned, while a populated one
        means these are the services this edition installed.
        """
        if self._services is None:
            text = run_command(SC_DUMP_ARGV, absent_ok=True)
            self._services = parse_sc_states(text) if text is not MISSING else None
        return self._services

    def service(self, name: str):
        """``(state, startup)`` for a service, or ``MISSING`` when it has none."""
        services = self.service_table()
        if services is None:
            return MISSING
        return services.get(name.strip().lower(), MISSING)

    # -- macOS preferences ----------------------------------------------------
    def defaults(self, params: dict):
        """One `defaults read` answer, cached per domain and key.

        argv is built from the same strings the content carries, in the order
        `defaults(1)` wants them; nothing is interpolated from a task.
        """
        domain = str(params.get("domain") or "")
        key = params["key"]
        cache_key = f"{domain}|{key}"
        if cache_key in self._defaults:
            return self._defaults[cache_key]

        argv = defaults_argv(params)
        value = run_command(argv, absent_ok=True)
        self._defaults[cache_key] = value
        return value

    # -- fixed commands -------------------------------------------------------
    def command(self, argv: list[str], params: dict):
        key = tuple(argv)
        if key not in self._commands:
            self._commands[key] = run_command(
                argv,
                absent_ok=bool(params.get("absent_ok")),
                ok_exit=tuple(params.get("ok_exit") or (0,)),
                errors_fail=True,
            )
        return self._commands[key]


def registry_key(path: str, value: str) -> str:
    """The cache key one registry value is stored under."""
    return f"{path.strip().rstrip(chr(92)).upper()}\\{value}"


#: Registry roots the shipped content may read. Anything else — a HKU profile a
#: scan has no business opening — is not fetched at all.
REG_ROOTS = {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}


def registry_paths(checks: list[dict]) -> set[tuple[str, str]]:
    """The `(root, subkey)` pairs the content asks about, roots validated."""
    paths: set[tuple[str, str]] = set()
    for check in checks:
        if check["kind"] != "registry":
            continue
        root, sep, rest = check["params"]["path"].partition(chr(92))
        if not sep or not rest.strip():
            continue
        if root.upper() in REG_ROOTS:
            paths.add((root.upper(), rest.rstrip(chr(92))))
    return paths


def reg_data_as_text(data) -> str:
    """A registry value's data as the text an op compares against.

    Same rules the registry hunt uses, so a check and a hunt on one host read a
    REG_MULTI_SZ the same way: bytes as hex, multi-strings space-joined.
    """
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.hex()
    if isinstance(data, (list, tuple)):
        return " ".join(str(d) for d in data)
    return str(data)


def read_registry(checks: list[dict], winreg_module=None) -> dict[str, str]:
    """Every value under the keys *checks* names, keyed by `ROOT\\PATH\\VALUE`.

    Only the keys named are opened — walking a hive as root to answer forty
    lookups is slower than forty opens of keys we know we need — and a key that
    will not open contributes nothing rather than failing the scan: an edition
    without that policy path is normal, and each check decides on its own what a
    missing value means.
    """
    if winreg_module is None:
        try:
            import winreg as winreg_module  # type: ignore[no-redef]
        except ImportError:
            logger.info(
                "cis_scan: no registry on this platform; "
                "registry checks are notapplicable"
            )
            return {}
    out: dict[str, str] = {}
    for root, path in sorted(registry_paths(checks)):
        try:
            handle = winreg_module.OpenKey(
                getattr(winreg_module, REG_ROOTS[root]), path, 0, winreg_module.KEY_READ
            )
        except OSError:
            continue
        try:
            index = 0
            while True:
                try:
                    name, data, _vtype = winreg_module.EnumValue(handle, index)
                except OSError:
                    break  # no more values
                index += 1
                out[f"{root}\\{path.upper()}\\{name}"] = reg_data_as_text(data)
        finally:
            winreg_module.CloseKey(handle)
    return out


#: `[System Access]` and friends are the section headers an inf export writes.
_INF_SECTION_RE = re.compile(r"^\s*\[[^\]]+\]\s*$")


def parse_inf(text: str) -> dict[str, str]:
    """The `name -> value` pairs an inf-format export carries, keys lowercased.

    A Windows local policy export is an old-fashioned ini file: bracketed
    sections, `Name = value`, semicolon comments. Values stay text so the ops
    compare on what a host wrote rather than on an inference about it.
    """
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith((";", "#")) or _INF_SECTION_RE.match(line):
            continue
        name, sep, value = line.partition("=")
        if not sep:
            continue
        out[name.strip().lower()] = value.strip()
    return out


def read_secedit(sources: Sources) -> str:
    """Export the local security policy to a temp file and read it back.

    `secedit` leaves its output file behind, so it goes somewhere private of our
    own that :meth:`Sources.cleanup` removes however the scan ended.
    """
    if sources.workdir is None:
        sources.workdir = Path(tempfile.mkdtemp(prefix="vigil-cis-"))
    target = sources.workdir / "secedit.inf"
    text = run_command(
        ["secedit.exe", "/export", "/cfg", str(target), "/quiet"], absent_ok=True
    )
    if text is MISSING:
        logger.info(
            "cis_scan: secedit is unavailable; policy-export checks are notapplicable"
        )
        return ""
    try:
        return target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        # The export reported success and wrote nothing (a locked or pruned
        # path). The checks read that as "the policy name isn't there".
        logger.info("cis_scan: secedit exported nothing (%s)", exc)
        return ""


#: auditpol prints its settings in English under localised headers, and these
#: words appear nowhere else in its output. Anchored: a subcategory called
#: "Auditing Options" must not be read as a setting.
_AUDIT_TERMS = re.compile(r"(?i)\b(Success and Failure|No Auditing|Success|Failure)\b")

#: A `/format:list` pair: `Subcategory = Success and Failure`, one per line. The
#: `=` exists only in that mode, so a table row can never match it.
_AUDIT_LIST_PAIR = re.compile(r"^\s*(.+?)\s*=\s*(.+?)\s*$")

#: Column headers auditpol writes above the table, which are not subcategories.
_AUDIT_HEADERS = re.compile(
    r"(?i)^(Policy Type|Subcategory\s+Setting|Success Auditing|"
    r"Failure Auditing|Auditing Options)$"
)


def parse_auditpol(text: str) -> dict[str, str]:
    """`auditpol /get …` — subcategory name to its audit settings, keys lowercased.

    Two forms are handled because two matter. `/format:list`, which this scan
    asks for, is one unambiguous `name = settings` pair per line. The default
    table writes name and settings into columns whose gap localisation squeezes,
    so there the English settings terms are what locate a row's answer: precise
    enough for the subcategories a benchmark names, and used only on hosts where
    the list mode is unavailable.

    Keys are lowercased because subcategory names stay English on a localised
    Windows while their spacing does not.
    """
    out: dict[str, str] = {}
    body = text or ""
    if "=" in body:
        for line in body.splitlines():
            pair = _AUDIT_LIST_PAIR.match(line)
            if pair:
                out[pair.group(1).strip().lower()] = pair.group(2).strip()
        if out:
            return out

    pending = ""
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or _AUDIT_HEADERS.match(stripped) or set(stripped) <= {"-"}:
            continue
        terms = ", ".join(_AUDIT_TERMS.findall(stripped))
        name = _AUDIT_TERMS.split(stripped)[0].strip()
        if terms and name:
            # One row carrying both halves: `Logon    Success and Failure`.
            out[name.lower()] = terms
            pending = name.lower()
        elif terms and pending:
            # Settings wrapped onto their own line beneath the last named row.
            out[pending] = terms
        else:
            out.setdefault(name.lower(), "")
            pending = name.lower()
    return out


#: `sc` writes its labels in the host's language and the tokens inside their
#: values in English, so a row is read by which token it carries rather than by
#: the wording beside it. States and start types keep separate tables because
#: their tokens are disjoint — `DISABLED` is never a state, `STOP_PENDING` never
#: a start type — which is what makes this unambiguous without labels at all.
SC_STATE_TOKENS = {
    "RUNNING": "running",
    "STOP_PENDING": "stopping",
    "START_PENDING": "starting",
}
SC_START_TOKENS = {
    "BOOT_START": "boot",
    "SYSTEM_START": "system",
    "AUTO_START": "auto",
    "DEMAND_START": "manual",
    "DISABLED": "disabled",
}

#: The one line of a block that names its service. `SERVICE_NAME` is among the
#: tokens Windows leaves in English, and it is the only place a name appears.
SC_SERVICE_NAME = re.compile(r"SERVICE_NAME\s*:\s*(\S+)")

#: The whole service table, asked for in one call. The bare `sc query` form is
#: deliberately not used: it lists only what is *running*, so a stopped service
#: would be indistinguishable from one this edition never installed — precisely
#: the wrong answer for "must be stopped" checks.
SC_DUMP_ARGV = ["sc.exe", "queryex", "type=", "service", "state=", "all"]

#: The two labels that say which half of a block's tuple a value belongs to.
#: Untranslated on a localised host — `sc`'s field names are among the strings it
#: leaves in English — so they place values before the token tables have to guess.
SC_LABEL_STATE = re.compile(r"\bSTATE\b")
SC_LABEL_START = re.compile(r"\bSTART_TYPE\b")


def sc_field(line: str) -> tuple[str, str]:
    """Split one `sc` output line into its label and value halves."""
    label, sep, value = line.partition(":")
    if not sep:
        return "", ""
    return label.strip(), value.strip()


def _sc_token(value: str, table: dict[str, str]) -> str | None:
    """The entry of *table* named by one field's value, matched on whole tokens."""
    for token, normalised in table.items():
        if re.search(rf"\b{token}\b", value or ""):
            return normalised
    return None


def _sc_state(value: str, table: dict[str, str]) -> str | None:
    """A service state out of one field's value.

    `STOPPED` is matched outside *table* because it is deliberately absent from
    it: `STOP_PENDING` is the transitional state and shares its stem, so a
    substring read would call a service that is going down a stopped one.
    """
    if re.search(r"\bSTOPPED\b", value or ""):
        return "stopped"
    return _sc_token(value, table)


def parse_sc_block(block: str) -> tuple[str, str, str]:
    """``(name, state, startup)`` out of one `sc` service block.

    A state Windows reports in a token these tables do not know keeps no answer
    rather than inventing one: an unrecognised value must never satisfy a check.
    ``("absent", "absent", "")`` comes back for a block naming no service, which
    is what `sc` prints for a service this edition has not installed.
    """
    name = ""
    state = "absent"
    start = ""
    for line in (block or "").splitlines():
        found = SC_SERVICE_NAME.search(line)
        if found:
            name = found.group(1)
            continue
        label, value = sc_field(line)
        if not value:
            continue
        # `sc` writes its labels in the host's language, so a recognised label
        # decides which half of the tuple a value belongs to. Localised labels
        # match neither table; the state and start tokens are then disjoint
        # enough on their own, apart from the numeric column both would read —
        # which is why an unlabelled value tries the state table first.
        wanted_state = SC_LABEL_STATE.match(label) is not None
        wanted_start = SC_LABEL_START.match(label) is not None
        if wanted_state or (not wanted_start and state == "absent"):
            read = _sc_state(value, SC_STATE_TOKENS)
            if read is not None:
                state = read
        elif wanted_start or not wanted_state:
            read = _sc_token(value, SC_START_TOKENS)
            if read is not None and not start:
                start = read
    if not name:
        return "absent", "absent", ""
    return name, state, start


def parse_sc_query(block: str) -> tuple[str, str]:
    """``(state, startup)`` for the one service a single `sc query` block shows.

    The whole-table dump narrowed to one service — the form an operator pastes
    into a bug report — is the same read, so it shares :func:`parse_sc_block`.
    """
    _name, state, start = parse_sc_block(block)
    return state, start


def parse_sc_states(text: str) -> dict[str, tuple[str, str]]:
    """Every service block in one `sc queryex type= service state= all` dump.

    Blocks are blank-line separated; the banner lines `sc` writes around them
    (`[SC] EnumQueryServicesStatus…`) name no service and drop out by themselves.
    """
    services: dict[str, tuple[str, str]] = {}
    for block in re.split(r"\n\s*\n", text or ""):
        name, state, start = parse_sc_block(block)
        if name != "absent":
            services[name.lower()] = (state, start)
    return services


def defaults_argv(params: dict) -> list[str]:
    """The `defaults` argv for one macOS check's domain and key."""
    domain = str(params.get("domain") or "")
    if not domain:
        raise ContentError("a defaults check needs a domain")
    argv = ["defaults", "read", domain]
    user = params.get("user")
    if user is not None and str(user) != "root":
        # A per-user preference: read it as that user rather than reading root's.
        argv = ["sudo", "-u", str(user), *argv]
    argv.append(str(params["key"]))
    return argv


def run_command(
    argv: list[str], absent_ok: bool = False, ok_exit: tuple[int, ...] = (0,),
    errors_fail: bool = False,
):
    """Run one shipped command and return its output text, or :data:`MISSING`.

    Never a shell, never a template: *argv* is exactly what the content said. A
    tool that is not installed is an unknown rather than a failure — see the
    module docstring — and so is a nonzero exit for a command whose answer *is*
    its exit code (`grep -c` reporting zero matches says so with exit 1).
    """
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            shell=False,
            check=False,
        )
    except FileNotFoundError:
        logger.info(
            "cis_scan: %s is not installed; its checks are notapplicable", argv[0]
        )
        return MISSING if absent_ok else ""
    except (OSError, subprocess.SubprocessError) as exc:
        logger.info("cis_scan: %s could not run (%s)", argv[0], exc)
        # A command check's tool is installed but did not answer (a timeout,
        # a permission error): that is a failed check, not an unknown.
        return COMMAND_ERROR if errors_fail else MISSING
    text = ((completed.stdout or "") + (completed.stderr or "")).strip()
    if completed.returncode not in ok_exit and not text:
        return MISSING if absent_ok else ""
    return text


# ── evaluation of one profile ───────────────────────────────────────────────


def observed(sources: Sources, check) -> object:
    """What the host says for one check: its value as text, or :data:`MISSING`."""
    kind = check["kind"]
    params = check["params"]
    if kind == "registry":
        return sources.registry(params["path"], params["value"])
    if kind == "secedit":
        return sources.secedit(params["name"])
    if kind == "auditpol":
        setting = sources.auditpol(params["subcategory"])
        if setting is MISSING:
            return MISSING
        # The table format auditpol prints by default spells both settings as
        # one phrase; `includes` compares whole fields, so split it into two.
        return "Success, Failure" if setting.strip().lower() == "success and failure" else setting
    if kind == "service":
        found = sources.service(params["name"])
        # A service the table does not list is MISSING, not a (state, start) pair.
        if found is MISSING:
            return MISSING
        state, start = found
        if state == "absent":
            return MISSING
        # A startup-type expectation travels with the same read: report both so
        # one check can require `running` *and* an automatic start.
        if "startup_ok" in check["expected"]:
            return f"{state},{start}" if start else state
        return state
    if kind == "defaults":
        return sources.defaults(params)
    if kind == "command_output_regex":
        return sources.command(list(params["argv"]), params)
    raise ContentError(f"unknown kind {kind!r}")


def evaluate_check(sources: Sources, check) -> str:
    """One check's result, or ``notapplicable`` when nothing could be read.

    A value that is missing *within* a source the scan did read is a finding and
    goes to :func:`evaluate`, where `absent`/`absent_is_pass` decide it. Only a
    whole unreadable source — no registry, no sc.exe, an uninstalled tool — is
    cis.1's `notapplicable`: the host didn't fail that rule, Vigil couldn't look.
    """
    value = observed(sources, check)
    if value is COMMAND_ERROR:
        return "fail"
    if value is not MISSING:
        return evaluate(check["expected"], value)
    if check["kind"] == "command_output_regex" and check["params"].get("absent_ok"):
        # The content said this tool may be absent: its absence says nothing
        # about the host, whatever the expectation.
        return "notapplicable"
    if check["kind"] == "command_output_regex" and not check["params"].get("absent_ok"):
        # The tool ran or was refused without saying "not installed": a command
        # the content requires but that produced nothing is an unmet expectation.
        return evaluate(check["expected"], "")
    if check["kind"] == "service" and _service_table_read(sources):
        # The table was read and this name is not in it. A rule that can be
        # met by the service not existing says so by listing `absent` among its
        # values; every other rule needs the service (WinDefend must run), so
        # its absence is a finding. `equals_any` compares state names and
        # would otherwise read the literal "absent" as one of them, so absence
        # never travels as text — that word belongs to the expectations alone.
        return "pass" if _asks_for_absence(check["expected"]) else "fail"
    if check["expected"]["op"] in ("absent", "present"):
        return evaluate(check["expected"], MISSING)
    if _source_available(sources, check):
        return evaluate(check["expected"], MISSING)
    return "notapplicable"


def _asks_for_absence(expected: dict) -> bool:
    """Whether this expectation is satisfied by the value simply not being there.

    Either it asks for absence outright, waives a missing value, or — the
    service case — lists `absent` among the states it will accept.
    """
    if expected["op"] == "absent" or expected.get("absent_is_pass"):
        return True
    value = expected.get("value")
    if expected["op"].endswith("_any") and isinstance(value, list):
        return any(str(v).strip().lower() == "absent" for v in value)
    return False


def _service_table_read(sources: Sources) -> bool:
    """Whether the service-control dump produced a table at all.

    `bool(sources._services)` would answer that, but it cannot tell an empty
    table from no table, and this decides between two different results — so it
    fetches through :meth:`Sources.service_table` rather than reading the cache.
    """
    return sources.service_table() is not None


def _source_available(sources: Sources, check) -> bool:
    """Whether the source a check reads produced *any* answer at all.

    `sc.exe` present but reporting no such service still means the service table
    was read — a service absent from it is a finding (`absent`-style checks and
    those naming `absent` among their values rely on it). An empty registry map
    or an empty policy export means nothing was readable, and then a hundred
    missing names would be one host-wide "we could not look".
    """
    kind = check["kind"]
    if kind == "registry":
        if sources._registry is None:
            sources._registry = read_registry(sources.checks)
        return bool(sources._registry)
    if kind == "secedit":
        if sources._secedit is None:
            sources._secedit = parse_inf(read_secedit(sources))
        return bool(sources._secedit)
    if kind == "auditpol":
        if sources._auditpol is None:
            text = run_command(["auditpol.exe", "/get", "/category:*"], absent_ok=True)
            sources._auditpol = parse_auditpol(text) if text is not MISSING else {}
        return bool(sources._auditpol)
    if kind == "service":
        return sources.service_table() is not None
    if kind == "defaults":
        # The preference domain is the source: a host that answers *something*
        # from it (a key, or "domain has no such key") was readable. `defaults`
        # exits 1 with no output for both an absent key and an absent domain, so
        # all a plain user can do is try; the shipped root-domain checks read
        # files that exist on every Mac.
        return True
    return True


def run_profile(platform: str, params: dict, config: AgentConfig) -> ActionOutput:
    """Evaluate the shipped CIS L1 content for *platform*, reporting like cis.1.

    Nothing about the scan is configurable from a task: taking a command, a
    registry path or a profile name from task params would let a compromised
    server run it here. Unknown keys — including an old task's ``profile`` and
    ``timeout`` — are ignored so a definition written for Linux still dispatches.
    """
    if platform == "windows":
        if sys.platform != "win32":
            raise RuntimeError("the Windows CIS scan runs on Windows hosts only")
    elif platform == "macos":
        if not sys.platform.startswith("darwin"):
            raise RuntimeError("the macOS CIS scan runs on macOS hosts only")
    else:
        raise ContentError(f"no built-in CIS content for platform {platform!r}")

    content = content_checks(platform)
    checks = content["checks"]
    scratch = (
        Path(tempfile.mkdtemp(prefix="vigil-cis-")) if platform == "windows" else None
    )
    sources = Sources(scratch)
    sources.checks = checks
    try:
        entries = [
            {
                "rule_id": check["rule_id"][: cis.RULE_ID_MAX],
                "title": check["title"][: cis.TITLE_MAX],
                "severity": check["severity"],
                "result": evaluate_check(sources, check),
            }
            for check in checks
        ]
    finally:
        sources.cleanup()

    # Failures first, the severe ones on top.
    ordered = sorted(
        entries,
        key=lambda e: (
            cis.RESULT_ORDER.get(e["result"], len(cis.RESULT_ORDER)),
            cis.SEVERITY_ORDER.get(e["severity"], len(cis.SEVERITY_ORDER)),
            e["rule_id"],
        ),
    )
    reported, omitted = cis.fit(ordered)
    tally = cis.counts(reported)
    report = {
        "kind": "cis_scan",
        "profile": content["profile"],
        "benchmark_id": content["benchmark_id"],
        # cis.1 put the distro datastream's name here. Same idea: what was this
        # evaluated against — the file that carries these rules.
        "datastream": content_path(platform).name,
        "counts": tally,
        "truncated": omitted > 0,
        "assessed": len(entries),
        "omitted": omitted,
        "rules": reported,
    }
    return ActionOutput(
        json.dumps(report, separators=(",", ":")),
        {
            "profile_id": report["benchmark_id"] or report["profile"],
            "pass": tally["pass"],
            "fail": tally["fail"],
            "score": cis.score(tally),
        },
    )


# ── features ────────────────────────────────────────────────────────────────


def is_advertised_windows() -> bool:
    """Windows hosts always can: the content ships in the package."""
    path = content_path("windows")
    return sys.platform == "win32" and path is not None and path.is_file()


def is_advertised_macos() -> bool:
    path = content_path("macos")
    return sys.platform.startswith("darwin") and path is not None and path.is_file()


def probe() -> tuple[str, ...]:
    """Add this platform's CIS feature to the check-in list, and drop a stale one.

    Mirrors :func:`cis.probe` for the Linux half: the feature says a scan of this
    shape could run here, so the server does not offer a Windows profile to a
    Debian host or keep advertising a capability this build no longer carries.
    """
    from .. import features

    found = tuple(
        name
        for name, ok in (
            (WINDOWS_FEATURE, is_advertised_windows()),
            (MACOS_FEATURE, is_advertised_macos()),
        )
        if ok
    )
    extra = tuple(f for f in found if f not in features.FEATURES)
    if extra:
        features.FEATURES = features.FEATURES + extra
    ours = (WINDOWS_FEATURE, MACOS_FEATURE)
    for gone in [f for f in list(features.FEATURES) if f in ours and f not in found]:
        features.FEATURES = tuple(f for f in features.FEATURES if f != gone)
    return found


def run_windows(params: dict, config: AgentConfig) -> ActionOutput:
    """The `cis_scan` action on a Windows host."""
    return run_profile("windows", params, config)


def run_macos(params: dict, config: AgentConfig) -> ActionOutput:
    """The `cis_scan` action on a macOS host."""
    return run_profile("macos", params, config)


# The names the dispatch table calls.
_cis_scan_windows = run_windows
_cis_scan_macos = run_macos
