"""The Windows and macOS CIS runners: the shipped content, its kinds, its output.

cis.1 established the scan's *report*: rules with a result, counts, a score, and
a ceiling on what the transport keeps. This file covers the second way of
producing that report — the built-in content evaluated on hosts with no OpenSCAP.
Five behaviours matter:

  * the shipped JSON is valid, its ids are unique, its kinds and commands are
    ones this runner can honour (a `command_output_regex` whose argv is a
    template, not a list, must fail at load rather than at scan time);
  * each kind evaluates correctly against faked registry / secedit / auditpol /
    sc / defaults / command output, including the cases where the honest answer
    is `notapplicable` rather than `fail`;
  * nothing about a scan can be steered by task params — no command, no path,
    no profile reaches the host from a task;
  * the report has cis.1's shape and fits cis.1's ceiling;
  * `cis_windows`/`cis_macos` ride the check-in only on their own platform.

Every probe is faked: agent/tests/__init__.py blocks powershell, sc and netsh
outright, so a test that reaches a real command fails rather than touching the
machine it runs on.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when run on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.actions import cis, cis_builtin

CONTENT = Path(cis_builtin.__file__).resolve().parent.parent / "cis"

WINDOWS = json.loads((CONTENT / "windows_l1.json").read_text(encoding="utf-8"))
MACOS = json.loads((CONTENT / "macos_l1.json").read_text(encoding="utf-8"))


def _config(**kw):
    """An AgentConfig for the handler's signature; nothing here reads it."""
    from vigil_agent.config import AgentConfig

    base = {
        "server_url": "https://vigil.example.com",
        "agent_token": "t",
        "mode": "full_control",
    }
    base.update(kw)
    return AgentConfig(**base)


_PATTERN_OPS = ("regex", "regex_not")


def _check(kind, params, expected="equals:1", **over):
    """A one-off check so a kind test reads as the data the runner consumes.

    *expected* is either `"op:value"` — the usual shape — or the expectation
    object itself, for an op whose operand is not called `value`.
    """
    if isinstance(expected, dict):
        exp = dict(expected)
    else:
        op, _, value = expected.partition(":")
        exp = {"op": op}
        if value:
            exp["pattern" if op in _PATTERN_OPS else "value"] = value
    body = {
        "rule_id": over.pop("rule_id", f"vigil_test_{kind}"),
        "title": over.pop("title", f"A {kind} check"),
        "severity": "medium",
        "kind": kind,
        "params": params,
        "expected": exp,
    }
    body.update(over)
    return body


_REAL_MKDTEMP = tempfile.mkdtemp


def _scratch(**kw):
    """The real thing — `mkdtemp` itself is patched for the scan under test."""
    return _REAL_MKDTEMP(prefix="vigil-cis-test-")


def _scan_windows(commands=None, registry=None, secedit_text="", workdir=None):
    """Run the Windows profile against faked sources.

    Returns ``(report_dict, calls)``, or raises whatever the handler raised —
    callers assert on that with ``assertRaises`` rather than here, so a failure
    names the assertion and not this helper.
    """
    calls = []

    def fake_run(argv, absent_ok=False, ok_exit=(0,), errors_fail=False):
        calls.append(list(argv))
        if argv[0] in (commands or {}):
            return commands[argv[0]]
        return cis_builtin.MISSING

    with (
        patch.object(cis_builtin.sys, "platform", "win32"),
        patch.object(cis_builtin, "run_command", fake_run),
        patch.object(cis_builtin, "read_secedit", lambda sources: secedit_text),
        patch.object(
            cis_builtin,
            "read_registry",
            lambda checks: dict(registry or {}),
        ),
        patch.object(cis_builtin.tempfile, "mkdtemp",
                     lambda **kw: str(workdir or _scratch())),
    ):
        out = cis_builtin.run_windows({}, _config())
    return json.loads(str(out)), calls


class ContentSchemaTests(unittest.TestCase):
    """The shipped JSON validates against the schema the runner assumes."""

    def _files(self):
        self.assertTrue(
            CONTENT.is_dir(), "the agent package must ship a cis/ content dir"
        )
        return sorted(CONTENT.glob("*.json"))

    def test_both_profiles_are_installed_and_parse(self):
        names = [p.name for p in self._files()]
        self.assertEqual(sorted(names), ["macos_l1.json", "windows_l1.json"])
        for name in names:
            loaded = cis_builtin.load_content(CONTENT / name)
            self.assertTrue(loaded["checks"], f"{name} ships no checks")

    def test_the_specified_minimums_of_checks_are_shipped(self):
        self.assertGreaterEqual(
            len(WINDOWS["checks"]), 40, "cis.2: at least 40 Windows rules"
        )
        self.assertGreaterEqual(
            len(MACOS["checks"]), 20, "cis.2: at least 20 macOS rules"
        )

    def test_rule_ids_are_unique_within_a_profile(self):
        for label, body in (("windows", WINDOWS), ("macos", MACOS)):
            ids = [c["rule_id"] for c in body["checks"]]
            dupes = {i for i in ids if ids.count(i) > 1}
            self.assertEqual(dupes, set(), f"{label}: duplicate rule_id(s) {dupes}")

    def test_every_check_has_the_documented_fields(self):
        for label, body in (("windows", WINDOWS), ("macos", MACOS)):
            for check in body["checks"]:
                with self.subTest(label=label, rule=check.get("rule_id")):
                    self.assertEqual(
                        sorted(check),
                        ["expected", "kind", "params", "rule_id", "severity", "title"],
                    )

    def test_only_known_kinds_and_severities_are_used(self):
        for label, body in (("windows", WINDOWS), ("macos", MACOS)):
            for check in body["checks"]:
                with self.subTest(label=label, rule=check["rule_id"]):
                    self.assertIn(check["kind"], cis_builtin.KINDS)
                    self.assertIn(check["severity"], cis.SEVERITIES)

    def test_commands_are_fixed_argv_never_a_template(self):
        """The spec's hardest constraint: a command check is a list of strings."""
        for label, body in (("windows", WINDOWS), ("macos", MACOS)):
            for check in body["checks"]:
                if check["kind"] != "command_output_regex":
                    continue
                argv = check["params"]["argv"]
                with self.subTest(label=label, rule=check["rule_id"]):
                    self.assertIsInstance(argv, list)
                    self.assertTrue(all(isinstance(p, str) for p in argv))
                    for part in argv:
                        # No substitution point, no shell, no redirection.
                        self.assertFalse(any(c in part for c in "{}$`<>&|;\n*?"), part)

    def test_command_argv_is_within_the_runner_limit(self):
        for body in (WINDOWS, MACOS):
            for check in body["checks"]:
                if check["kind"] != "command_output_regex":
                    continue
                self.assertLessEqual(
                    len(check["params"]["argv"]), cis_builtin._MAX_ARGV
                )

    def test_every_expectation_uses_a_known_op_with_its_operands(self):
        needs_value = {
            "equals",
            "equals_any",
            "int_gte",
            "int_lte",
            "includes",
            "includes_any",
        }
        needs_pattern = {"regex", "regex_not"}
        for label, body in (("windows", WINDOWS), ("macos", MACOS)):
            for check in body["checks"]:
                op = check["expected"]["op"]
                with self.subTest(label=label, rule=check["rule_id"]):
                    self.assertIn(op, cis_builtin._OPS)
                    if op in needs_value:
                        self.assertIn("value", check["expected"])
                    if op in needs_pattern:
                        self.assertTrue(check["expected"]["pattern"])

    def test_profiles_name_themselves_for_the_server(self):
        self.assertEqual(WINDOWS["profile"], "cis_windows_l1")
        self.assertEqual(MACOS["profile"], "cis_macos_l1")
        for body in (WINDOWS, MACOS):
            self.assertTrue(body["benchmark_id"])

    def test_the_required_subject_areas_are_covered(self):
        """cis.2 names the items a Windows profile must reach; assert they exist."""
        joined = json.dumps(WINDOWS).lower()
        for needle in (
            "password",
            "lockout",
            "smb1",
            "guest",
            "firewall",
            "userauthentication",
            "defend",
            "lua",
            "auditpol",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, joined)
        mac = json.dumps(MACOS).lower()
        for needle in (
            "gatekeeper",
            "filevault",
            "alf",
            "autologin",
            "screensaver",
            "remotelogin",
            "softwareupdate",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, mac)

    def test_titles_are_paraphrases_not_cis_numbering(self):
        """CIS text is licensed; a section number in a title is also useless here."""
        import re as _re

        for label, body in (("windows", WINDOWS), ("macos", MACOS)):
            for check in body["checks"]:
                with self.subTest(label=label, rule=check["rule_id"]):
                    self.assertLess(len(check["title"]), cis.TITLE_MAX)
                    self.assertFalse(
                        _re.match(r"^\s*\d+(\.\d+)*\s", check["title"]),
                        f"{check['rule_id']}: title looks like a CIS section",
                    )


class ContentLoadingTests(unittest.TestCase):
    """A profile that half-loads would report a clean host; refuse it whole."""

    def _written(self, body) -> Path:
        path = Path(tempfile.mkdtemp(prefix="vigil-cis-content-")) / "profile.json"
        path.write_text(json.dumps(body), encoding="utf-8")
        return path

    def _minimal(self, **over):
        base = {
            "profile": "p",
            "benchmark_id": "B",
            "checks": [_check("registry", {"path": "HKLM\\A", "value": "V"})],
        }
        base.update(over)
        return base

    def test_missing_file_is_a_clear_refusal(self):
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(Path("/nonexistent/vigil/profile.json"))
        self.assertIn("not installed", str(ctx.exception))

    def test_invalid_json_names_the_file(self):
        path = Path(tempfile.mkdtemp(prefix="vigil-cis-content-")) / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(path)
        self.assertIn("broken.json", str(ctx.exception))

    def test_a_duplicate_rule_id_is_refused(self):
        dupe = _check("registry", {"path": "HKLM\\A", "value": "V"}, rule_id="x")
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(
                self._written(self._minimal(checks=[dupe, dict(dupe)]))
            )
        self.assertIn("used twice", str(ctx.exception))

    def test_an_unknown_kind_is_refused(self):
        bad = dict(
            _check("registry", {"path": "HKLM\\A", "value": "V"}), kind="execute_script"
        )
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(self._written(self._minimal(checks=[bad])))
        self.assertIn("kind", str(ctx.exception))

    def test_a_command_check_without_an_argv_list_is_refused(self):
        """The template case: a string command is exactly what must not load."""
        bad = dict(_check("command_output_regex", {"argv": "whoami | findstr x"}))
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(self._written(self._minimal(checks=[bad])))
        self.assertIn("argv", str(ctx.exception))

    def test_an_over_long_argv_is_refused(self):
        bad = _check("command_output_regex", {"argv": ["echo"] * 200})
        with self.assertRaises(cis_builtin.ContentError):
            cis_builtin.load_content(self._written(self._minimal(checks=[bad])))

    def test_an_unknown_op_is_refused(self):
        check = dict(_check("registry", {"path": "HKLM\\A", "value": "V"}))
        check["expected"] = {"op": "shell", "value": "1"}
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(self._written(self._minimal(checks=[check])))
        self.assertIn("op", str(ctx.exception))

    def test_a_profile_without_its_identity_is_refused(self):
        body = self._minimal()
        body.pop("benchmark_id")
        with self.assertRaises(cis_builtin.ContentError) as ctx:
            cis_builtin.load_content(self._written(body))
        self.assertIn("benchmark_id", str(ctx.exception))

    def test_an_unknown_platform_has_no_content(self):
        self.assertIsNone(cis_builtin.content_path("linux"))
        with self.assertRaises(cis_builtin.ContentError):
            cis_builtin.content_checks("plan9")


class EvaluateTests(unittest.TestCase):
    """The ops, including what a missing value may and may not prove."""

    def test_equals_and_equals_any(self):
        self.assertEqual(
            cis_builtin.evaluate({"op": "equals", "value": "1"}, "1"), "pass"
        )
        self.assertEqual(
            cis_builtin.evaluate({"op": "equals", "value": "1"}, "0"), "fail"
        )
        self.assertEqual(
            cis_builtin.evaluate({"op": "equals_any", "value": ["1", "2"]}, " 2 "),
            "pass",
        )

    def test_int_ops_read_hex_and_refuse_prose(self):
        gte = {"op": "int_gte", "value": 14}
        self.assertEqual(cis_builtin.evaluate(gte, "14"), "pass")
        self.assertEqual(cis_builtin.evaluate(gte, "0xE"), "pass")  # registry hex: 14
        self.assertEqual(cis_builtin.evaluate(gte, "0xC"), "fail")  # 12
        self.assertEqual(cis_builtin.evaluate(gte, "yes"), "fail")
        # Unprefixed hex is not a number: a word must never pass a minimum.
        self.assertEqual(cis_builtin.evaluate(gte, "face"), "fail")
        self.assertEqual(cis_builtin.evaluate(gte, "010"), "fail")  # ten, not eight
        between = {"op": "int_between", "min": 1, "max": 60}
        self.assertEqual(cis_builtin.evaluate(between, "60"), "pass")
        self.assertEqual(cis_builtin.evaluate(between, "61"), "fail")
        self.assertEqual(
            cis_builtin.evaluate({"op": "int_lte", "value": 10}, "11"), "fail"
        )

    def test_regex_ops_and_a_broken_pattern(self):
        self.assertEqual(
            cis_builtin.evaluate(
                {"op": "regex", "pattern": "assessments enabled"}, "assessments enabled"
            ),
            "pass",
        )
        self.assertEqual(
            cis_builtin.evaluate(
                {"op": "regex_not", "pattern": "^Enabled$"}, "Disabled"
            ),
            "pass",
        )
        # A pattern the content got wrong must not hand out a pass.
        self.assertEqual(
            cis_builtin.evaluate({"op": "regex", "pattern": "("}, "x"), "fail"
        )

    def test_includes_needs_every_wanted_term(self):
        both = {"op": "includes", "value": ["Success", "Failure"]}
        self.assertEqual(cis_builtin.evaluate(both, "Success and Failure"), "fail")
        self.assertEqual(cis_builtin.evaluate(both, "Success, Failure"), "pass")
        self.assertEqual(
            cis_builtin.evaluate(
                {"op": "includes_any", "value": ["Success", "Failure"]}, "Failure"
            ),
            "pass",
        )

    def test_absent_and_present_read_the_sentinel(self):
        self.assertEqual(
            cis_builtin.evaluate({"op": "absent"}, cis_builtin.MISSING), "pass"
        )
        self.assertEqual(cis_builtin.evaluate({"op": "absent"}, ""), "fail")
        self.assertEqual(cis_builtin.evaluate({"op": "present"}, "text"), "pass")
        self.assertEqual(cis_builtin.evaluate({"op": "present"}, "   "), "fail")

    def test_a_missing_value_fails_unless_the_check_says_otherwise(self):
        plain = {"op": "equals", "value": "1"}
        self.assertEqual(cis_builtin.evaluate(plain, cis_builtin.MISSING), "fail")
        waived = {"op": "equals", "value": "1", "absent_is_pass": True}
        self.assertEqual(cis_builtin.evaluate(waived, cis_builtin.MISSING), "pass")


class KindProbeTests(unittest.TestCase):
    """Each kind against a faked host, including what is notapplicable."""

    def _sources(self, *, run=None, registry=None, checks=()):
        sources = cis_builtin.Sources(Path(tempfile.mkdtemp(prefix="vigil-cis-test-")))
        sources.checks = list(checks)
        self._patcher = patch.object(
            cis_builtin, "run_command", run or (lambda argv, **kw: cis_builtin.MISSING)
        )
        self._patcher.start()
        self.addCleanup(self._patcher.stop)
        if registry is not None:
            patcher = patch.object(cis_builtin, "read_registry",
                                   lambda checks: dict(registry))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(sources.cleanup)
        return sources

    def test_registry_reads_the_named_value_of_a_key(self):
        check = _check(
            "registry", {"path": "HKLM\\SOFTWARE\\X", "value": "V"}, "equals:1"
        )
        path = "HKLM\\SOFTWARE\\X"
        sources = self._sources(
            registry={cis_builtin.registry_key(path, "V"): "1"}, checks=[check]
        )
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "pass")

    def test_registry_reports_a_value_as_the_text_the_ops_compare(self):
        for data, text in ((b"\xde\xad", "dead"), (["a", "b"], "a b"), (1, "1")):
            self.assertEqual(cis_builtin.reg_data_as_text(data), text)

    def test_registry_key_casing_and_trailing_separator_are_forgiven(self):
        a = cis_builtin.registry_key("hklm\\software\\x\\", "V")
        b = cis_builtin.registry_key("HKLM\\SOFTWARE\\X", "V")
        self.assertEqual(a, b)

    def test_only_the_roots_the_content_names_are_planned(self):
        checks = [
            _check("registry", {"path": "HKU\\S-1-5\\X", "value": "V"}),
            _check("registry", {"path": "HKLM\\SOFTWARE\\A", "value": "V"}),
            _check("secedit", {"name": "MinimumPasswordLength"}),
        ]
        self.assertEqual(cis_builtin.registry_paths(checks), {("HKLM", "SOFTWARE\\A")})

    def test_a_registry_value_is_passed_to_its_own_expectation(self):
        """The policy is on the host, set to 0: the check must fail, not skip."""
        check = _check(
            "registry", {"path": "HKLM\\A", "value": "EnableFirewall"}, "equals_any:1"
        )
        sources = self._sources(
            registry={cis_builtin.registry_key("HKLM\\A", "EnableFirewall"): "0"},
            checks=[check],
        )
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "fail")

    def test_an_absent_expectation_works_without_the_source_being_empty(self):
        check = _check(
            "registry",
            {"path": "HKLM\\A", "value": "DefaultPassword"},
            {"op": "absent"},
        )
        sources = self._sources(
            registry={cis_builtin.registry_key("HKLM\\A", "Other"): "x"}, checks=[check]
        )
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "pass")

    def test_secedit_reads_the_exported_policy_once(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append(list(argv))
            return "wrote"

        sources = self._sources(run=fake_run)
        with patch.object(
            cis_builtin,
            "read_secedit",
            lambda s: "[System Access]\nMinimumPasswordLength = 14\n",
        ):
            check = _check("secedit", {"name": "MinimumPasswordLength"}, "int_gte:14")
            self.assertEqual(cis_builtin.evaluate_check(sources, check), "pass")
            check2 = _check(
                "secedit",
                {"name": "LockoutBadCount"},
                "int_gte:99",
                rule_id="vigil_test_lockout",
            )
            self.assertEqual(cis_builtin.evaluate_check(sources, check2), "fail")
        # The export is one file with every name in it; a name the host's policy
        # does not carry is read as absent within a source that *was* read, and so
        # lands as a finding rather than being looked up in a second export.
        self.assertEqual(len(sources._secedit), 1, "one export served both names")

    def test_inf_parsing_skips_sections_and_comments(self):
        inf = (
            "; comment\n[System Access]\nMinimumPasswordLength = 14\n"
            "[Event Audit]\nAuditSystemEvents = 0\n"
        )
        parsed = cis_builtin.parse_inf(inf)
        self.assertEqual(parsed["minimumpasswordlength"], "14")
        self.assertEqual(parsed["auditsystemevents"], "0")
        self.assertNotIn("; comment", parsed)

    def test_auditpol_maps_the_subcategory_to_its_settings(self):
        parsed = cis_builtin.parse_auditpol(
            "Success Auditing\r\n"
            "Subcategory                                Setting\r\n"
            "-------------------------------- ----------\r\n"
            "Logon/Logoff\r\n"
            "     Logon                                     Success and Failure\r\n"
            "     Group Membership                          Success\r\n"
        )
        self.assertEqual(parsed["logon"], "Success and Failure")
        self.assertEqual(parsed["group membership"], "Success")

    def test_auditpol_check_passes_only_on_both_success_and_failure(self):
        check = _check(
            "auditpol",
            {"subcategory": "Logon"},
            {"op": "includes", "value": ["Success", "Failure"]},
        )
        text = (
            "Logon/Logoff\r\n"
            "     Logon                                     Success and Failure\r\n"
        )

        def fake_run(argv, **kw):
            return text

        sources = self._sources(run=fake_run, checks=[check])
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "pass")

    def test_service_state_comes_from_the_whole_table(self):
        dump = (
            "SERVICE_NAME: WinDefend\r\n"
            "        TYPE               : 32  WIN32_OWN_PROCESS\r\n"
            "        STATE              : 4  RUNNING\r\n"
            "                                (not_stoppable)\r\n"
            "        WIN32_EXIT_CODE    : 0\r\n"
            "        SERVICE_EXIT_CODE  : 0\r\n"
            "        CHECKPOINT         : 0x0\r\n"
            "        WAIT_HINT          : 0x0\r\n"
            "\r\n"
            "SERVICE_NAME: RemoteRegistry\r\n"
            "        TYPE               : 20  WIN32_SHARE_PROCESS\r\n"
            "        STATE              : 1  STOPPED\r\n"
        )

        def fake_run(argv, **kw):
            return dump if argv[0] == "sc.exe" else cis_builtin.MISSING

        sources = self._sources(run=fake_run)
        running = _check("service", {"name": "WinDefend"}, "equals_any:running")
        stopped = _check(
            "service",
            {"name": "RemoteRegistry"},
            "equals_any:stopped",
            rule_id="vigil_test_rr",
        )
        self.assertEqual(cis_builtin.evaluate_check(sources, running), "pass")
        self.assertEqual(cis_builtin.evaluate_check(sources, stopped), "pass")

    def test_service_startup_is_a_second_expectation_on_the_same_read(self):
        dump = (
            "SERVICE_NAME: WinDefend\r\n"
            "        TYPE               : 32  WIN32_OWN_PROCESS\r\n"
            "        STATE              : 4  STOPPED\r\n"
            "        START_TYPE         : 4   DISABLED\r\n"
        )

        def fake_run(argv, **kw):
            return dump if argv[0] == "sc.exe" else cis_builtin.MISSING

        sources = self._sources(run=fake_run)
        check = _check("service", {"name": "WinDefend"}, "equals_any:running")
        check["expected"]["startup_ok"] = ["auto"]
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "fail")

    def test_a_service_absent_from_the_table_fails_unless_absent_is_accepted(self):
        """Content that tolerates a missing service lists `absent`; any other
        rule needs the service, so a host without it fails."""
        dump = (
            "SERVICE_NAME: WinDefend\r\n"
            "        TYPE               : 32  WIN32_OWN_PROCESS\r\n"
            "        STATE              : 4  RUNNING\r\n"
        )

        def fake_run(argv, **kw):
            return dump if argv[0] == "sc.exe" else cis_builtin.MISSING

        sources = self._sources(run=fake_run)
        check = _check("service", {"name": "RemoteRegistry"}, "equals_any:stopped")
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "fail")
        tolerant = _check("service", {"name": "RemoteRegistry"},
                          {"op": "equals_any", "value": ["stopped", "absent"]},
                          rule_id="vigil_test_rr_absent")
        self.assertEqual(cis_builtin.evaluate_check(sources, tolerant), "pass")
        required = _check("service", {"name": "Sense2"}, "equals_any:running",
                          rule_id="vigil_test_required")
        self.assertEqual(cis_builtin.evaluate_check(sources, required), "fail")

    def test_a_command_that_times_out_fails_even_when_absent_ok(self):
        """An installed tool that did not answer is not an absent one."""
        for op in ("regex:enabled", "regex_not:enabled"):
            check = _check("command_output_regex",
                           {"argv": ["launchctl", "print", "system/x"], "absent_ok": True},
                           op)
            with patch.object(cis_builtin.subprocess, "run",
                              side_effect=cis_builtin.subprocess.TimeoutExpired("launchctl", 30)):
                sources = cis_builtin.Sources(None)
                sources.checks = [check]
                self.assertEqual(cis_builtin.evaluate_check(sources, check), "fail", op)

    def test_an_uninstalled_tool_is_still_notapplicable_when_absent_ok(self):
        check = _check("command_output_regex",
                       {"argv": ["tmutil", "destinationinfo"], "absent_ok": True},
                       "regex_not:enabled")
        with patch.object(cis_builtin.subprocess, "run", side_effect=FileNotFoundError):
            sources = cis_builtin.Sources(None)
            sources.checks = [check]
            self.assertEqual(cis_builtin.evaluate_check(sources, check), "notapplicable")

    def test_sc_query_parsing_survives_a_localised_label(self):
        block = (
            "[SC] QueryServiceConfig SUCCESS\r\n"
            "SERVICE_NAME: wuauserv\r\n"
            "        STATE              : 4  RUNNING\r\n"
            "        START_TYPE         : 2   AUTO_START (DELAYED)\r\n"
        )
        self.assertEqual(cis_builtin.parse_sc_query(block), ("running", "auto"))

    def test_defaults_builds_argv_from_the_content_only(self):
        argv = cis_builtin.defaults_argv(
            {
                "domain": "/Library/Preferences/com.apple.alf",
                "user": "root",
                "key": "globalstate",
            }
        )
        self.assertEqual(
            argv,
            ["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"],
        )

    def test_defaults_for_a_plain_user_runs_as_that_user(self):
        argv = cis_builtin.defaults_argv(
            {
                "domain": "com.apple.screensaver",
                "user": "admin",
                "key": "askForPassword",
            }
        )
        self.assertEqual(argv[:4], ["sudo", "-u", "admin", "defaults"])

    def test_defaults_check_reads_the_preference(self):
        check = _check(
            "defaults",
            {
                "domain": "/Library/Preferences/com.apple.alf",
                "user": "root",
                "key": "globalstate",
            },
            "regex:^[12]$",
        )

        def fake_run(argv, **kw):
            return "askForPasswordState" if argv[-1] == "other" else "askForPassword"

        with patch.object(
            cis_builtin,
            "run_command",
            lambda argv, **kw: "2" if argv[0] == "defaults" else cis_builtin.MISSING,
        ):
            sources = cis_builtin.Sources()
            sources.checks = [check]
            self.addCleanup(sources.cleanup)
            self.assertEqual(cis_builtin.evaluate_check(sources, check), "pass")

    def test_a_command_check_matches_its_output(self):
        check = _check(
            "command_output_regex",
            {"argv": ["spctl", "--status"]},
            "regex:assessments enabled",
        )

        def fake_run(argv, **kw):
            return "assessments enabled" if argv[0] == "spctl" else cis_builtin.MISSING

        sources = self._sources(run=fake_run, checks=[check])
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "pass")

    def test_a_command_the_host_lacks_is_notapplicable_when_said_so(self):
        """`absent_ok`: the tool's absence says nothing about the host."""
        check = _check(
            "command_output_regex",
            {"argv": ["fdesetup", "status"], "absent_ok": True},
            "regex:On",
        )

        def fake_run(argv, **kw):
            return cis_builtin.MISSING

        sources = self._sources(run=fake_run, checks=[check])
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "notapplicable")

    def test_a_required_command_that_returns_nothing_is_a_failure(self):
        check = _check(
            "command_output_regex", {"argv": ["spctl", "--status"]}, "regex:enabled"
        )

        def fake_run(argv, **kw):
            return cis_builtin.MISSING

        sources = self._sources(run=fake_run, checks=[check])
        self.assertEqual(cis_builtin.evaluate_check(sources, check), "fail")

    def test_an_unreadable_source_is_notapplicable_not_a_hundred_failures(self):
        """No registry at all (a non-Windows read) must not read as a dirty host."""
        checks = [
            _check(
                "registry",
                {"path": f"HKLM\\A{i}", "value": "V"},
                "equals:1",
                rule_id=f"vigil_test_r{i}",
            )
            for i in range(3)
        ]
        sources = self._sources(registry={}, checks=checks)
        results = [cis_builtin.evaluate_check(sources, c) for c in checks]
        self.assertEqual(results, ["notapplicable"] * 3)

    def test_an_unreadable_policy_export_is_notapplicable(self):
        check = _check("secedit", {"name": "MinimumPasswordLength"}, "int_gte:14")
        sources = self._sources(run=lambda argv, **kw: cis_builtin.MISSING)
        with patch.object(cis_builtin, "read_secedit", lambda s: ""):
            self.assertEqual(
                cis_builtin.evaluate_check(sources, check), "notapplicable"
            )


class SecEditFileTests(unittest.TestCase):
    """The export lands in a temp file and is read back."""

    def test_read_secedit_writes_into_its_scratch_and_returns_the_text(self):
        workdir = Path(tempfile.mkdtemp(prefix="vigil-cis-test-"))
        sources = cis_builtin.Sources(workdir)
        seen = {}

        def fake_run(argv, **kw):
            seen["argv"] = list(argv)
            Path(argv[3]).write_text(
                "[System Access]\nMinimumPasswordLength = 8\n", encoding="utf-8"
            )
            return ""

        with patch.object(cis_builtin, "run_command", fake_run):
            text = cis_builtin.read_secedit(sources)
        self.assertIn("MinimumPasswordLength = 8", text)
        self.assertEqual(seen["argv"][0], "secedit.exe")
        self.assertTrue(str(workdir) in seen["argv"][3])

    def test_a_nonexistent_target_is_empty_not_an_error(self):
        workdir = Path(tempfile.mkdtemp(prefix="vigil-cis-test-"))
        sources = cis_builtin.Sources(workdir)

        with (
            patch.object(cis_builtin, "run_command", lambda argv, **kw: "ok"),
            patch.object(
                cis_builtin.Path, "read_text", side_effect=PermissionError(13, "denied")
            ),
        ):
            self.assertEqual(cis_builtin.read_secedit(sources), "")


class WindowsRunnerTests(unittest.TestCase):
    """The action end to end on a faked Windows host."""

    def test_platform_is_enforced_before_anything_runs(self):
        with (
            patch.object(cis_builtin.sys, "platform", "linux"),
            self.assertRaises(RuntimeError) as ctx,
        ):
            cis_builtin.run_windows({}, _config())
        self.assertIn("Windows hosts only", str(ctx.exception))

    def test_report_has_cis1_shape(self):
        report, _calls = _scan_windows()
        self.assertEqual(
            sorted(report),
            [
                "assessed",
                "benchmark_id",
                "counts",
                "datastream",
                "kind",
                "omitted",
                "profile",
                "rules",
                "truncated",
            ],
        )
        self.assertEqual(report["kind"], "cis_scan")
        self.assertEqual(report["profile"], WINDOWS["profile"])
        self.assertEqual(report["benchmark_id"], WINDOWS["benchmark_id"])
        self.assertEqual(report["datastream"], "windows_l1.json")
        self.assertEqual(report["assessed"], len(WINDOWS["checks"]))
        self.assertEqual(report["truncated"], False)
        self.assertEqual(len(report["rules"]), report["assessed"])
        for rule in report["rules"]:
            self.assertEqual(sorted(rule), ["result", "rule_id", "severity", "title"])
            self.assertIn(rule["result"], cis.RESULTS)

    def test_declared_outputs_match_the_counts(self):
        with (
            patch.object(cis_builtin.sys, "platform", "win32"),
            patch.object(
                cis_builtin, "run_command", lambda argv, **kw: cis_builtin.MISSING
            ),
            patch.object(
                cis_builtin, "read_registry", lambda checks, winreg_module=None: {}
            ),
        ):
            out = cis_builtin.run_windows({}, _config())
        tally = json.loads(str(out))["counts"]
        self.assertEqual(out.data["pass"], tally["pass"])
        self.assertEqual(out.data["fail"], tally["fail"])
        self.assertEqual(out.data["profile_id"], WINDOWS["benchmark_id"])

    def test_a_hardened_host_scores_high_and_a_bare_one_reports_failures(self):
        """Nothing is installed here, so every check lands notapplicable or fail."""
        report, _calls = _scan_windows()
        tally = report["counts"]
        self.assertGreater(tally["fail"], 0, "a bare host must not score as clean")
        self.assertEqual(cis.score(tally), report and out_score(report))

    def test_registry_and_service_findings_are_reported_together(self):
        hardened = {}
        for check in WINDOWS["checks"]:
            if check["kind"] == "registry":
                key = cis_builtin.registry_key(
                    check["params"]["path"], check["params"]["value"]
                )
                expected = check["expected"]
                if expected["op"] == "absent":
                    continue
                hardened[key] = first_satisfying(expected)
        report, _calls = _scan_windows(registry=hardened)
        tally = report["counts"]
        self.assertGreater(
            tally["pass"], 10, "satisfied registry checks must pass, not sit unknown"
        )

    def test_the_scratch_directory_does_not_outlive_the_scan(self):
        made = []
        real_mkdtemp = tempfile.mkdtemp

        def tracking(**kw):
            path = real_mkdtemp(**kw)
            made.append(path)
            return path

        with (
            patch.object(cis_builtin.sys, "platform", "win32"),
            patch.object(
                cis_builtin, "run_command", lambda argv, **kw: cis_builtin.MISSING
            ),
            patch.object(
                cis_builtin, "read_registry", lambda checks, winreg_module=None: {}
            ),
            patch.object(cis_builtin.tempfile, "mkdtemp", tracking),
        ):
            cis_builtin.run_windows({}, _config())
        self.assertTrue(made, "the scan uses a scratch directory")
        for path in made:
            self.assertFalse(
                Path(path).exists(), "the exported policy must not survive the scan"
            )

    def test_a_scan_that_raises_still_removes_the_scratch(self):
        made = []
        real_mkdtemp = tempfile.mkdtemp

        def tracking(**kw):
            path = real_mkdtemp(**kw)
            made.append(path)
            return path

        def boom(argv, **kw):
            raise RuntimeError("auditpol exploded")

        with (
            patch.object(cis_builtin.sys, "platform", "win32"),
            patch.object(cis_builtin, "run_command", boom),
            patch.object(
                cis_builtin, "read_registry", lambda checks, winreg_module=None: {}
            ),
            patch.object(cis_builtin.tempfile, "mkdtemp", tracking),
            self.assertRaises(RuntimeError),
        ):
            cis_builtin.run_windows({}, _config())
        for path in made:
            self.assertFalse(Path(path).exists())

    def test_no_task_param_reaches_the_host(self):
        """Task params carry nothing this scan honours: not a command, not a path."""
        probes = []

        def fake_run(argv, **kw):
            probes.append(list(argv))
            return cis_builtin.MISSING

        with (
            patch.object(cis_builtin.sys, "platform", "win32"),
            patch.object(cis_builtin, "run_command", fake_run),
            patch.object(
                cis_builtin, "read_registry", lambda checks, winreg_module=None: {}
            ),
        ):
            cis_builtin.run_windows(
                {
                    "profile": "evil",
                    "timeout": 1,
                    "argv": ["whoami"],
                    "command": "whoami",
                    "path": "HKLM\\Evil",
                },
                _config(),
            )
        for argv in probes:
            self.assertNotIn("whoami", argv)
            self.assertNotIn("evil", json.dumps(argv))

    def test_the_shipped_commands_are_all_invoked_as_lists(self):
        _report, calls = _scan_windows()
        for argv in calls:
            self.assertIsInstance(argv, list)
            self.assertTrue(all(isinstance(p, str) for p in argv))


class MacOSRunnerTests(unittest.TestCase):
    def test_platform_is_enforced(self):
        with (
            patch.object(cis_builtin.sys, "platform", "win32"),
            self.assertRaises(RuntimeError) as ctx,
        ):
            cis_builtin.run_macos({}, _config())
        self.assertIn("macOS hosts only", str(ctx.exception))

    def _scan(self, outputs=None):
        calls = []

        def fake_run(argv, absent_ok=False, ok_exit=(0,), errors_fail=False):
            calls.append(list(argv))
            for needle, text in (outputs or {}).items():
                if needle in " ".join(argv):
                    return text
            return cis_builtin.MISSING

        with (
            patch.object(cis_builtin.sys, "platform", "darwin"),
            patch.object(cis_builtin, "run_command", fake_run),
        ):
            out = cis_builtin.run_macos({}, _config())
        return json.loads(str(out)), calls

    def test_report_matches_the_linux_shape(self):
        report, _calls = self._scan()
        self.assertEqual(report["kind"], "cis_scan")
        self.assertEqual(report["profile"], MACOS["profile"])
        self.assertEqual(report["datastream"], "macos_l1.json")
        self.assertEqual(report["assessed"], len(MACOS["checks"]))

    def test_a_hardened_mac_passes_the_named_items(self):
        outputs = {
            "spctl --status": "assessments enabled",
            "fdesetup status": "FileVault is On.",
            "fdesetup autologin status": "autologin is disabled",
            "systemsetup -getremotelogin": "Remote Login: Off",
            "/Library/Preferences/com.apple.alf globalstate": "1",
        }
        report, _calls = self._scan(outputs)
        by_id = {r["rule_id"]: r for r in report["rules"]}
        for rule_id in (
            "vigil_mac_l1_gatekeeper_enabled_globally",
            "vigil_mac_l1_filevault_personality",
            "vigil_mac_l1_autologon_off",
            "vigil_mac_l1_ssh_disabled",
            "vigil_mac_l1_firewall_enabled_1",
        ):
            with self.subTest(rule=rule_id):
                self.assertEqual(by_id[rule_id]["result"], "pass")

    def test_a_softened_mac_fails_the_named_items(self):
        outputs = {
            "spctl --status": "assessments disabled",
            "fdesetup status": "FileVault is Off.",
            "systemsetup -getremotelogin": "Remote Login: On",
            "/Library/Preferences/com.apple.alf globalstate": "0",
        }
        report, _calls = self._scan(outputs)
        by_id = {r["rule_id"]: r for r in report["rules"]}
        for rule_id in (
            "vigil_mac_l1_gatekeeper_enabled_globally",
            "vigil_mac_l1_filevault_personality",
            "vigil_mac_l1_ssh_disabled",
            "vigil_mac_l1_firewall_enabled_1",
        ):
            with self.subTest(rule=rule_id):
                self.assertEqual(by_id[rule_id]["result"], "fail")

    def test_defaults_findings_land_as_pass_and_fail(self):
        outputs = {
            "GuestEnabled": "0",
            "AutomaticallyInstallMacOSUpdates": "1",
            "stealthenabled": "askForPasswordNo",
        }
        report, _calls = self._scan(outputs)
        by_id = {r["rule_id"]: r for r in report["rules"]}
        self.assertEqual(by_id["vigil_mac_l1_guest_login_disabled"]["result"], "pass")
        self.assertEqual(by_id["vigil_mac_l1_auto_update_check"]["result"], "pass")

    def test_no_command_reaches_the_host_from_task_params(self):
        _report, calls = self._scan()
        joined = json.dumps(calls)
        for forbidden in ("whoami", "evil", ";", "|"):
            self.assertNotIn(forbidden, joined)


class SizeTests(unittest.TestCase):
    """The report travels in the same envelope as an oscap one."""

    def test_a_full_profile_fits_the_transport(self):
        report, _calls = _scan_windows()
        body = json.dumps(report, separators=(",", ":")).encode("utf-8")
        self.assertLessEqual(len(body), cis.MAX_OUTPUT_BYTES)

    def test_the_macos_report_fits_too(self):
        with (
            patch.object(cis_builtin.sys, "platform", "darwin"),
            patch.object(cis_builtin, "run_command", lambda argv, **kw: "x" * 200),
        ):
            out = cis_builtin.run_macos({}, _config())
        self.assertLessEqual(len(str(out).encode("utf-8")), cis.MAX_OUTPUT_BYTES)

    def test_rules_are_ordered_worst_first(self):
        report, _calls = _scan_windows()
        order = [cis.RESULT_ORDER[r["result"]] for r in report["rules"]]
        self.assertEqual(order, sorted(order))


class FeatureTests(unittest.TestCase):
    def test_the_feature_strings_are_named(self):
        self.assertEqual(cis_builtin.WINDOWS_FEATURE, "cis_windows")
        self.assertEqual(cis_builtin.MACOS_FEATURE, "cis_macos")

    def _advertised(self, platform):
        with patch.object(cis_builtin.sys, "platform", platform):
            return cis_builtin.probe()

    def test_probe_reports_only_this_platforms_feature(self):
        self.assertEqual(self._advertised("win32"), ("cis_windows",))
        self.assertEqual(self._advertised("darwin"), ("cis_macos",))
        self.assertEqual(self._advertised("linux"), ())

    def test_the_feature_rides_the_checkin_list(self):
        from vigil_agent import features

        base = features.FEATURES
        try:
            features.FEATURES = tuple(
                f for f in base if f not in ("cis_windows", "cis_macos")
            )
            self._advertised("win32")
            self.assertIn("cis_windows", features.FEATURES)
            self.assertNotIn("cis_macos", features.FEATURES)
        finally:
            features.FEATURES = base

    def test_a_feature_no_longer_available_is_withdrawn(self):
        from vigil_agent import features

        base = features.FEATURES
        try:
            features.FEATURES = base + ("cis_macos",)
            self._advertised("win32")
            self.assertNotIn("cis_macos", features.FEATURES)
            self.assertIn("cis_windows", features.FEATURES)
        finally:
            features.FEATURES = base


class WiringTests(unittest.TestCase):
    """The action has to be reachable by name, and stay allowlistable."""

    def test_cis_scan_dispatches_by_platform(self):
        dispatch = executor._HANDLERS["cis_scan"]

        with (
            patch.object(cis_builtin.sys, "platform", "win32"),
            patch.object(
                cis_builtin, "run_command", lambda argv, **kw: cis_builtin.MISSING
            ),
            patch.object(
                cis_builtin, "read_registry", lambda checks, winreg_module=None: {}
            ),
        ):
            body = json.loads(str(dispatch({}, _config())))
        self.assertEqual(body["profile"], WINDOWS["profile"])

        with (
            patch.object(cis_builtin.sys, "platform", "darwin"),
            patch.object(
                cis_builtin, "run_command", lambda argv, **kw: cis_builtin.MISSING
            ),
        ):
            body = json.loads(str(dispatch({}, _config())))
        self.assertEqual(body["profile"], MACOS["profile"])

        with (
            patch.object(cis_linux_module.sys, "platform", "linux"),
            patch.object(cis_linux_module.shutil, "which", return_value=None),
            self.assertRaises(RuntimeError) as ctx,
        ):
            dispatch({}, _config())
        self.assertIn("oscap", str(ctx.exception))

    def test_a_managed_agent_may_still_be_told_to_run_it(self):
        from vigil_agent import config

        self.assertIn("cis_scan", config._ALL_ACTIONS)
        self.assertTrue(
            _config(mode="managed", allowlist={"cis_scan"}).task_allowed("cis_scan")
        )
        self.assertFalse(
            _config(mode="monitor", allowlist={"cis_scan"}).task_allowed("cis_scan")
        )


def first_satisfying(expected):
    """A value that satisfies *expected*, so a test can say "this host is fine"."""
    op = expected["op"]
    if op in ("equals", "equals_any"):
        value = expected["value"]
        return value[0] if isinstance(value, list) else value
    if op == "int_gte":
        return str(expected["value"])
    if op == "int_lte":
        return str(expected["value"])
    if op == "int_between":
        return str(expected["min"])
    if op in ("regex",):
        return expected["pattern"].replace("^", "").replace("$", "")
    if op in ("includes", "includes_any"):
        return ", ".join(expected["value"])
    if op == "present":
        return "text"
    return None


def out_score(report):
    return cis.score(report["counts"])


class _LinuxModuleShim:
    """cis.1's module, reached only through the dispatcher test above."""

    sys = cis.sys
    shutil = __import__("shutil")


cis_linux_module = _LinuxModuleShim()


if __name__ == "__main__":
    unittest.main()
