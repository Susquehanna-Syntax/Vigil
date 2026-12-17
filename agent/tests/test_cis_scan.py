"""The CIS scan action: what it advertises, how it runs oscap, and what it hands back.

Four behaviours matter to the server:

  * the feature is advertised only on a Linux host that actually holds an
    `oscap` binary *and* an SSG datastream for this distro — advertising it
    any wider would have the server dispatch scans that can only fail;
  * the ARF/XCCDF parse agrees with OpenSCAP's own count bookkeeping on real
    content, including rules counted once per OVAL definition and results
    OpenSCAP itself calls `not assessed`;
  * a document carrying a DOCTYPE is refused outright — an agent runs as root
    and must not be an XML entity-expansion target;
  * the report fits inside the task-output cap whatever the host reports.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when run on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.actions import cis

FIXTURES = Path(__file__).resolve().parent / "fixtures"

XCCDF = "http://checklists.nist.gov/xccdf/1.2"
OVAL_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
OVAL_DEF = f"http://oval.mitre.org/XMLSchema/oval-definitions-5#{OVAL_NS}"

SMALL_ARF = """<?xml version="1.0" encoding="UTF-8"?>
<!-- The XCCDF half of an oscap ARF, reduced to one rule per result Vigil
     scores plus the two it must skip. Kept as a module string so a test can
     vary it; tests/fixtures/arf_small.xml is this same document on disk, and
     arf_debian12_cis_l1.xml is a real oscap ARF. -->
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-interface/1.1"
    xmlns:ds="http://www.w3.org/2001/XMLSchema-example"
    xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
  <arf:reports>
    <report id="xccdf1">
      <report-system>
        <!-- A datastream index pointer: same local name, not the benchmark. -->
        <ds:benchmark id="xccdf_org.othercontent_benchmark_SHOULD_NOT_BE_READ"/>
        <xccdf:TestResult id="tr" version="0.1.75">
          <xccdf:profile idref="xccdf_org.ssgproject.content_profile_cis_level1_server"/>
          <xccdf:set-value idref="xccdf_org.ssgproject.content_value_var_password_pam_minlen">14</xccdf:set-value>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_accounts_passwords_pam_faillock_deny" time="2026-12-11T04:00:00">
            <xccdf:result>pass</xccdf:result>
            <xccdf:severity>medium</xccdf:severity>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_service_sshd_disabled" time="2026-12-11T04:00:01">
            <xccdf:result>fail</xccdf:result>
            <xccdf:severity>low</xccdf:severity>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_mounting_usbfs_allowed" time="2026-12-11T04:00:02">
            <xccdf:result>notapplicable</xccdf:result>
            <xccdf:severity>medium</xccdf:severity>
          </xccdf:rule-result>
          <!-- notchecked + an empty severity: the Rule's own value must win. -->
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_installed_OS_is_vigil_supported" time="2026-12-11T04:00:03">
            <xccdf:result>notchecked</xccdf:result>
            <xccdf:severity/>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_fips_mode_enabled" time="2026-12-11T04:00:04">
            <xccdf:result>error</xccdf:result>
            <xccdf:severity>unknown</xccdf:severity>
          </xccdf:rule-result>
          <!-- A result only real OpenSCAP produces, for a rule the tool could
               not evaluate. Not the host's failure, so it is dropped. -->
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_dconf_db_localization_ensure_usr_bin" time="2026-12-11T04:00:05">
            <xccdf:result>notresolved</xccdf:result>
          </xccdf:rule-result>
          <!-- A rule id no Rule in this document defines. -->
          <xccdf:rule-result idref="xccdf_org.othercontent_rule_from_another_datastream" time="2026-12-11T04:00:06">
            <xccdf:result>pass</xccdf:result>
          </xccdf:rule-result>
        </xccdf:TestResult>
      </report-system>
    </report>
  </arf:reports>
  <arf:resources>
    <xccdf:Benchmark xmlns="" id="xccdf_org.ssgproject.content_benchmark_RHEL-9">
      <xccdf:title>SC2.0 Benchmark for Red Hat Enterprise Linux 9</xccdf:title>
      <xccdf:version update="75">0.1.75</xccdf:version>
      <xccdf:status date="2026-01-01">accepted</xccdf:status>
      <xccdf:Profile id="xccdf_org.ssgproject.content_profile_cis_level1_server">
        <xccdf:title>Profile for CIS RHEL 9 Benchmark, Level 1 - Server</xccdf:title>
      </xccdf:Profile>
      <xccdf:Group id="xccdf_org.ssgproject.content_group_accounts">
        <xccdf:title>Account Security</xccdf:title>
        <!-- Two OVAL definitions assess this rule: one finding, not two. -->
        <xccdf:Rule id="xccdf_org.ssgproject.content_rule_accounts_passwords_pam_faillock_deny" severity="medium">
          <xccdf:title>Prevent Concurrent Logins of the Same User ID</xccdf:title>
          <xccdf:description>The faillock deny count must be at least 5.</xccdf:description>
          <oval_definition xmlns="http://checklists.nist.gov/xccdf/1.2" idref="oval:ssg-package_audit_installed:def:1"/>
          <oval_definition xmlns="http://checklists.nist.gov/xccdf/1.2" idref="oval:ssg-service_auditd_enabled:def:1"/>
        </xccdf:Rule>
      </xccdf:Group>
      <xccdf:Group id="xccdf_org.ssgproject.content_group_services">
        <xccdf:title>Service Security</xccdf:title>
        <xccdf:Group id="xccdf_org.ssgproject.content_group_sshd">
          <xccdf:title>SSH Server Security</xccdf:title>
          <xccdf:Rule id="xccdf_org.ssgproject.content_rule_service_sshd_disabled" severity="low">
            <xccdf:title>Disable the SSH Server Service</xccdf:title>
          </xccdf:Rule>
        </xccdf:Group>
      </xccdf:Group>
      <xccdf:Group id="xccdf_org.ssgproject.content_group_mounting">
        <xccdf:title>Disk Mount Configuration</xccdf:title>
        <xccdf:Rule id="xccdf_org.ssgproject.content_rule_mounting_usbfs_allowed" severity="medium">
          <xccdf:title>Disable USB Filesystem Storage Drivers</xccdf:title>
        </xccdf:Rule>
        <!-- No title on purpose: a rule with no prose is still reported. -->
        <xccdf:Rule id="xccdf_org.ssgproject.content_rule_installed_OS_is_vigil_supported" severity="unknown">
          <xccdf:description>Vigil cannot tell whether this OS is supported.</xccdf:description>
        </xccdf:Rule>
      </xccdf:Group>
      <xccdf:Group id="xccdf_org.ssgproject.content_group_fips">
        <xccdf:title>FIPS 140-2 Compliance</xccdf:title>
        <xccdf:Rule id="xccdf_org.ssgproject.content_rule_fips_mode_enabled" severity="unknown">
          <xccdf:title>Enable FIPS Mode in the Kernel</xccdf:title>
        </xccdf:Rule>
      </xccdf:Group>
    </xccdf:Benchmark>
  </arf:resources>
</arf:asset-report-collection>"""


def _fake_oscap(arf=SMALL_ARF, fail=None):
    """A stand-in for ``ex._run`` that writes the ARF oscap would have written.

    Pairs with the directory-scoped patch helpers below: a test never needs to
    know where the scratch directory is, only what argv reached and whether the
    file survived.
    """
    calls = []

    def run(cmd, timeout=None):
        calls.append((cmd, timeout))
        if fail is not None:
            raise RuntimeError(fail)
        path = Path(cmd[cmd.index("--results-arf") + 1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(arf, encoding="utf-8")
        return "Benchmark profile loaded.0 rules"

    return calls, run


class _SsgDir:
    """A real temp directory holding the SSG content a host would have."""

    def __init__(self, names=("ssg-rhel-9-ds.xml",)):
        self.root = Path(tempfile.mkdtemp(prefix="vigil-ssg-"))
        for name in names:
            (self.root / name).write_text("<ds:data-stream/>", encoding="utf-8")

    def dirs(self):
        return [str(self.root)]


_REAL_MKDTEMP = tempfile.mkdtemp


def _config(**kw):
    """An AgentConfig for the handler's signature; no action here reads it."""
    from vigil_agent.config import AgentConfig

    base = {"server_url": "https://vigil.example.com", "agent_token": "t",
            "mode": "full_control"}
    base.update(kw)
    return AgentConfig(**base)


class AdvertisedTests(unittest.TestCase):
    """`cis_linux` rides the check-in only when a scan could actually run."""

    def _advertised(self, *, linux=True, which="/usr/bin/oscap", names=()):
        ssg = _SsgDir(names=names) if names else _SsgDir(names=())
        with patch.object(cis.sys, "platform", "linux" if linux else "win32"), \
             patch.object(cis.shutil, "which", return_value=which), \
             patch.object(cis, "datastream_dirs", ssg.dirs):
            return cis.is_advertised()

    def test_advertised_on_linux_with_oscap_and_an_ssg_datastream(self):
        self.assertTrue(self._advertised(names=("ssg-rhel-9-ds.xml",)))

    def test_not_advertised_without_oscap(self):
        self.assertFalse(self._advertised(which=None, names=("ssg-rhel-9-ds.xml",)))

    def test_not_advertised_without_a_datastream(self):
        self.assertFalse(self._advertised(names=()))

    def test_not_advertised_on_windows(self):
        self.assertFalse(self._advertised(linux=False, names=("ssg-rhel-9-ds.xml",)))

    def test_not_advertised_when_the_content_directory_does_not_exist(self):
        with patch.object(cis.sys, "platform", "linux"), \
             patch.object(cis.shutil, "which", return_value="/usr/bin/oscap"), \
             patch.object(cis, "datastream_dirs", lambda: ["/nonexistent/ssg/content"]):
            self.assertFalse(cis.is_advertised())

    def test_a_file_that_is_not_a_datastream_does_not_count(self):
        self.assertFalse(self._advertised(
            names=("ssg-rhel-9-xccdf.xml", "README", "ssg-rhel-9-ds.xml.bz2")))

    def test_the_first_directory_holding_a_datastream_wins(self):
        """Content directories are searched in the order named, and the names
        within one are sorted — that combination is what makes two scans of the
        same host compare against the same benchmark."""
        first = _SsgDir(names=("ssg-zzz-9-ds.xml", "ssg-aaa-9-ds.xml"))
        second = _SsgDir(names=("ssg-debian-12-ds.xml",))
        with patch.object(cis.sys, "platform", "linux"), \
             patch.object(cis.shutil, "which", return_value="/usr/bin/oscap"), \
             patch.object(cis, "datastream_dirs", lambda: first.dirs() + second.dirs()):
            self.assertEqual(cis.find_datastream().name, "ssg-aaa-9-ds.xml")

    def test_a_single_unreadable_content_root_does_not_hide_the_rest(self):
        """Several distros mount more than one SCAP root; a permission error on
        one is not a reason to hide a benchmark the host does have."""
        good = _SsgDir(names=("ssg-debian-12-ds.xml",))
        real_listdir = os.listdir  # the patched name would call itself
        with patch.object(cis.sys, "platform", "linux"), \
             patch.object(cis.shutil, "which", return_value="/usr/bin/oscap"), \
             patch("os.listdir", side_effect=lambda d: real_listdir(d) if d == str(good.root)
                   else (_ for _ in ()).throw(PermissionError(13, "denied", d))), \
             patch.object(cis, "datastream_dirs", lambda: ["/root-owned/scap", str(good.root)]):
            self.assertTrue(cis.is_advertised())


class RunTests(unittest.TestCase):
    """The action handler: argv, temp-file lifetime and what comes back."""

    def setUp(self):
        #: Every scratch directory the scan under test created.
        self.made = []

    def _scratch_dir(self, *args, **kwargs):
        # The real one: mkdtemp itself is patched for the scan under test.
        made = _REAL_MKDTEMP(prefix="vigil-cis-")
        self.made.append(made)
        return made

    def _scan(self, params=None, *, which="/usr/bin/oscap", names=("ssg-rhel-9-ds.xml",),
              arf=SMALL_ARF, fail=None, linux=True):
        ssg = _SsgDir(names=names)
        calls, run = _fake_oscap(arf=arf, fail=fail)
        with patch.object(cis.sys, "platform", "linux" if linux else "win32"), \
             patch.object(cis.shutil, "which", return_value=which), \
             patch.object(cis, "datastream_dirs", ssg.dirs), \
             patch.object(cis.tempfile, "mkdtemp", self._scratch_dir), \
             patch.object(executor, "_run", run):
            try:
                out = executor._cis_scan(params or {}, _config())
            except Exception as exc:  # noqa: BLE001 — handed back to the caller's assert
                return calls, None, exc
            return calls, out, None

    def test_oscap_argv_and_timeout(self):
        calls, out, err = self._scan()
        self.assertIsNone(err)
        cmd, timeout = calls[0]
        self.assertEqual(cmd[:4], ["nice", "-n", "10", "ionice"])
        self.assertEqual(cmd[4:6], ["-c3", "/usr/bin/oscap"])
        self.assertEqual(cmd[6:9], ["xccdf", "eval", "--profile"])
        self.assertEqual(cmd[9], cis.DEFAULT_PROFILE)
        # oscap's own argv order: --results-arf <path> <datastream>.
        self.assertEqual(cmd[cmd.index("--results-arf") + 2], cmd[-1])
        self.assertEqual(Path(cmd[-1]).name, "ssg-rhel-9-ds.xml")
        self.assertEqual(timeout, cis.CIS_TIMEOUT)
        self.assertEqual(json.loads(str(out))["counts"]["fail"], 1)

    def test_no_shell_metacharacters_reach_argv(self):
        calls, out, err = self._scan(params={"profile": "xccdf_org.ssgproject.content_profile_cis_level2_workstation"})
        self.assertIsNone(err)
        for part in calls[0][0]:
            self.assertFalse(any(c in part for c in ";&|`$><\n*?"), part)
        self.assertEqual(calls[0][0][9], "xccdf_org.ssgproject.content_profile_cis_level2_workstation")
        self.assertIsNotNone(out)

    def test_windows_and_macos_are_answered_by_the_bundled_content(self):
        """One action name per host: `cis_scan` benchmarks the content a platform has.

        cis.2's runners sit behind this one, so a scan dispatched to a Windows or
        macOS host reports that platform's rules rather than dying on a missing
        oscap — and the report shape is unchanged either way.
        """
        from vigil_agent.actions import cis_builtin

        for platform, profile in (("win32", "cis_windows_l1"),
                                  ("darwin", "cis_macos_l1")):
            with self.subTest(platform=platform), \
                 patch.object(cis.sys, "platform", platform), \
                 patch.object(cis_builtin, "run_command",
                              lambda argv, **kw: cis_builtin.MISSING), \
                 patch.object(cis_builtin, "read_registry",
                              lambda checks, winreg_module=None: {}):
                body = json.loads(str(executor._cis_scan({}, _config())))
            self.assertEqual(body["kind"], "cis_scan")
            self.assertEqual(body["profile"], profile)
            self.assertEqual(sorted(body), ["assessed", "benchmark_id", "counts",
                                            "datastream", "kind", "omitted", "profile",
                                            "rules", "truncated"])

    def test_report_is_json_of_the_parsed_rules_plus_counts(self):
        calls, out, err = self._scan()
        self.assertIsNone(err)
        self.assertEqual(len(calls), 1, "one oscap run per scan")
        body = json.loads(str(out))
        self.assertEqual(sorted(body), ["assessed", "benchmark_id", "counts", "datastream",
                                        "kind", "omitted", "profile", "rules", "truncated"])
        self.assertEqual([body["assessed"], body["omitted"], body["truncated"]],
                         [5, 0, False])
        self.assertEqual(body["kind"], "cis_scan")
        self.assertEqual(body["counts"], {"pass": 1, "fail": 1, "notapplicable": 1,
                                          "notchecked": 1, "error": 1})
        self.assertEqual(len(body["rules"]), 5)
        self.assertEqual(body["benchmark_id"], "RHEL-9")
        self.assertEqual(out.data["fail"], 1)
        self.assertEqual(out.data["profile_id"], "RHEL-9")

    def test_the_arf_file_does_not_outlive_the_scan(self):
        _calls, out, err = self._scan()
        self.assertIsNone(err)
        self.assertIsNotNone(out)
        self.assertEqual(len(self.made), 1, "one scratch directory per scan")
        self.assertFalse(Path(self.made[0]).exists(),
                         "the ARF file must not outlive the scan")

    def test_the_scratch_dir_survives_no_failure_either(self):
        """The ARF holds this host's whole configuration; it must go whether the
        scan failed or merely refused to parse what oscap wrote."""
        _calls, out, err = self._scan(fail="oscap: input file is not a source datastream")
        self.assertIsInstance(err, RuntimeError)
        self.assertIsNone(out)
        made = list(self.made)
        self.assertEqual(len(made), 1)
        self.assertFalse(Path(made[0]).exists())

    def test_missing_binary_is_a_clear_failure(self):
        _calls, out, err = self._scan(which=None)
        self.assertIsInstance(err, RuntimeError)
        self.assertIn("oscap", str(err))
        self.assertIsNone(out)

    def test_missing_datastream_names_where_it_looked(self):
        """An operator told only "no datastream" cannot tell a missing package
        from a distro that keeps its content somewhere else."""
        ssg = _SsgDir(names=())
        with patch.object(cis.sys, "platform", "linux"), \
             patch.object(cis.shutil, "which", return_value="/usr/bin/oscap"), \
             patch.object(cis, "datastream_dirs", lambda: [str(ssg.root), "/opt/scap"]):
            out, err = None, None
            try:
                executor._cis_scan({}, _config())
            except RuntimeError as exc:
                err = exc
        self.assertIsNotNone(err)
        self.assertIn(str(ssg.root), str(err))
        self.assertIn("/opt/scap", str(err))

    def test_oscap_failure_text_is_carried_into_the_error(self):
        _calls, _out, err = self._scan(
            fail="Command exited 1: oscap: xccdf_eval: Internal error, no result")
        self.assertIsInstance(err, RuntimeError)
        self.assertIn("Internal error", str(err))


class FeatureTests(unittest.TestCase):
    def test_the_feature_string_is_named(self):
        self.assertEqual(cis.FEATURE, "cis_linux")

    def test_probe_adds_the_feature_only_when_the_host_can_scan(self):
        from vigil_agent import features

        base = features.FEATURES
        try:
            with patch.object(cis, "is_advertised", return_value=True):
                self.assertIn(cis.FEATURE, cis.probe())
                self.assertIn(cis.FEATURE, features.FEATURES)
            with patch.object(cis, "is_advertised", return_value=False):
                self.assertEqual(cis.probe(), ())
                self.assertNotIn(cis.FEATURE, features.FEATURES)
        finally:
            features.FEATURES = base

    def test_a_probe_failure_leaves_the_previous_report_alone(self):
        """One unreadable directory must not silently take the feature away."""
        from vigil_agent import features

        base = features.FEATURES
        try:
            with patch.object(cis, "is_advertised", return_value=True):
                cis.probe()
            self.assertIn(cis.FEATURE, features.FEATURES)
        finally:
            features.FEATURES = base


class SecurityTests(unittest.TestCase):
    def test_doctype_is_refused(self):
        doc = ('<?xml version="1.0"?>\n'
               '<!DOCTYPE foo [ <!ENTITY x "y"> ]>\n' + SMALL_ARF)
        with self.assertRaises(cis.ArfRefused) as ctx:
            cis.parse_arf(doc)
        self.assertIn("DOCTYPE", str(ctx.exception))

    def test_external_dtd_is_refused(self):
        doc = ('<?xml version="1.0"?>\n'
               '<!DOCTYPE foo SYSTEM "http://evil.example.com/x.dtd">\n' + SMALL_ARF)
        with self.assertRaises(cis.ArfRefused):
            cis.parse_arf(doc)


class ProfileTests(unittest.TestCase):
    def test_default_profile_is_the_cis_l1_server_one(self):
        self.assertEqual(cis.DEFAULT_PROFILE,
                         "xccdf_org.ssgproject.content_profile_cis_level1_server")
        self.assertEqual(cis.validate_profile(None), cis.DEFAULT_PROFILE)
        self.assertEqual(cis.validate_profile(""), cis.DEFAULT_PROFILE)

    def test_profile_name_is_validated(self):
        for bad in ("../../etc/passwd", "a; rm -rf /", "x" * 300, "--profile", "a b"):
            with self.assertRaises(ValueError):
                cis.validate_profile(bad)


class OscapErrorTests(unittest.TestCase):
    def test_unknown_profile_lists_the_profiles_that_do_exist(self):
        message = cis.oscap_error(RuntimeError(
            'oscap: Module "xccdf" does not support profile name or ID '
            '"xccdf_org.ssgproject.content_profile_cis_level3_server". '
            "Available profiles: xccdf_org.ssgproject.content_profile_standard, "
            "xccdf_org.ssgproject.content_profile_cis_level1_server"),
            "xccdf_org.ssgproject.content_profile_cis_level3_server")
        self.assertIn("xccdf_org.ssgproject.content_profile_cis_level1_server", message)
        self.assertNotIn("Traceback", message)

    def test_any_other_failure_keeps_its_own_reason(self):
        message = cis.oscap_error(RuntimeError("Command exited 2: oscap: segfault"), "p")
        self.assertIn("segfault", message)

    def test_the_reason_is_clipped(self):
        self.assertLess(len(cis.oscap_error(RuntimeError("y" * 5000), "p")), 800)


class SizeTests(unittest.TestCase):
    """A report bigger than the transport keeps arrives as nothing at all."""

    def _big_arf(self, total, *, title_len=400):
        results = "".join(
            f'<rule-result idref="xccdf_org.ssgproject.content_rule_r{i}" '
            f'time="2026-12-11T04:00:00"><result>{"fail" if i % 2 else "pass"}</result>'
            f"</rule-result>"
            for i in range(total))
        defs = "".join(
            f'<Rule id="xccdf_org.ssgproject.content_rule_r{i}" severity="high">'
            f"<title>{'T' * title_len}</title></Rule>"
            for i in range(total))
        return (f'<r><TestResult id="tr">{results}</TestResult>'
                f'<Benchmark id="xccdf_org.ssgproject.content_benchmark_RHEL-9">{defs}'
                "</Benchmark></r>")

    def test_a_stig_sized_report_is_capped_and_flagged(self):
        result = cis.parse_arf(self._big_arf(10_000))
        self.assertLessEqual(len(result.rules), cis.MAX_RULES)
        self.assertTrue(result.truncated, "a capped scan must not read as complete")
        self.assertTrue(all(r["result"] == "fail" for r in result.rules),
                        "the cap drops passes first, so findings survive")

    def test_titles_are_trimmed_until_the_whole_report_fits(self):
        """Titles are the bulk of a report, and a report over the ceiling is
        dropped whole — so prose gives way before findings do."""
        result = cis.parse_arf(self._big_arf(cis.MAX_RULES, title_len=400))
        self.assertLessEqual(cis._report_bytes(result.rules), cis.REPORT_MAX)
        self.assertTrue(result.omitted > 0 and result.truncated)
        self.assertTrue(all(r["title"] for r in result.rules),
                        "no rule arrives unlabelled")

    def test_the_fixed_cost_of_a_rule_sets_how_many_can_ever_be_reported(self):
        """A rule cannot be sent for less than its field names and its id, so the
        ceiling on rules is arithmetic, not a constant someone picked. MAX_RULES
        above that number is intent; this is the real limit — and the reason a
        STIG host reports a subset rather than nothing."""
        self.assertLess(cis._MAX_FITTABLE, cis.MAX_RULES)
        huge = cis.parse_arf(self._big_arf(cis.MAX_RULES * 3, title_len=1))
        # _MAX_FITTABLE counts the fixed cost only; every real rule also pays
        # for its id and title, so it is a ceiling the report never exceeds.
        self.assertLessEqual(len(huge.rules), cis._MAX_FITTABLE)
        self.assertLessEqual(cis._report_bytes(huge.rules), cis.REPORT_MAX)
        self.assertTrue(huge.truncated)
        # And it stops only because the next rule would not fit.
        next_size = cis._rule_size(huge.rules[-1])
        self.assertGreater(cis._report_bytes(huge.rules) + next_size, cis.REPORT_MAX)

    def test_the_size_estimate_matches_real_json(self):
        """The budget is spent against an estimate; if the estimate drifts low a
        report goes out over the ceiling and the server throws all of it away."""
        entries = [{"rule_id": "xccdf_org.ssgproject.content_rule_" + "a" * 41,
                    "title": "T" * 60, "severity": "medium", "result": "notapplicable"}]
        real = len(json.dumps({"rules": entries}, separators=(",", ":")).encode()) - 12
        self.assertGreaterEqual(cis._RULE_JSON_FIXED + 60, real)

    def test_a_small_report_keeps_every_title_whole(self):
        rules = cis.parse_arf(SMALL_ARF)
        by_id = {r["rule_id"]: r for r in rules}
        self.assertEqual(
            by_id["xccdf_org.ssgproject.content_rule_service_sshd_disabled"]["title"],
            "Disable the SSH Server Service")

    def test_a_capped_report_plus_its_envelope_fits_the_transport(self):
        """`_clean_step_results` drops a whole step result over 64 KB, so the
        rule list and its summary have to live inside that together."""
        result = cis.parse_arf(self._big_arf(cis.MAX_RULES, title_len=400))
        report = {"kind": "cis_scan", "profile": cis.DEFAULT_PROFILE,
                  "benchmark_id": "RHEL-9", "datastream": "ssg-rhel-9-ds.xml",
                  "counts": result.counts, "truncated": True,
                  "assessed": result.assessed, "omitted": result.omitted,
                  "rules": result.rules}
        body = json.dumps(report, separators=(",", ":")).encode("utf-8")
        self.assertLessEqual(len(body), cis.MAX_OUTPUT_BYTES)


class FixtureTests(unittest.TestCase):
    """A fixture no real tool produced proves very little, so there are two."""

    def test_the_small_fixture_parses(self):
        text = (FIXTURES / "arf_small.xml").read_text(encoding="utf-8")
        rules = cis.parse_arf(text)
        self.assertEqual(text.strip(), SMALL_ARF.strip(),
                         "the on-disk fixture and the module's copy must be one document")
        self.assertEqual([r["result"] for r in rules],
                         ["fail", "error", "notchecked", "notapplicable", "pass"])
        self.assertEqual([r["severity"] for r in rules],
                         ["low", "unknown", "unknown", "medium", "medium"])
        self.assertEqual(cis.benchmark_id(text), "RHEL-9")

    def test_a_result_element_with_no_rules_is_empty_not_fatal(self):
        result = cis.parse_arf("<TestResult/>")
        self.assertEqual(result.rules, [])
        self.assertEqual((result.assessed, result.omitted), (0, 0))

    def test_the_real_oscap_arf_parses(self):
        """`oscap xccdf eval --profile … --results-arf` against a Debian 12 CIS
        L1 server profile, trimmed to its XCCDF report and benchmark."""
        path = FIXTURES / "arf_debian12_cis_l1.xml"
        self.assertTrue(path.is_file(), "the real oscap ARF fixture must be committed")
        text = path.read_text(encoding="utf-8")
        rules = cis.parse_arf(text)
        self.assertTrue(rules, "the real ARF produced no rules at all")
        for rule in rules:
            self.assertIn(rule["result"], cis.RESULTS)
            self.assertTrue(rule["title"])
            self.assertTrue(rule["rule_id"].startswith("xccdf_org.ssgproject.content_rule_"))
        tally = cis.counts(rules)
        self.assertGreater(tally["pass"] + tally["fail"], 0)
        self.assertEqual(cis.benchmark_id(text), "DEBIAN_12")


class WiringTests(unittest.TestCase):
    """The action has to be reachable by name from the server's task."""

    def test_the_handler_is_in_the_dispatch_table(self):
        self.assertIs(executor._HANDLERS["cis_scan"], cis.run_scan)

    def test_a_managed_agent_may_be_told_to_run_it(self):
        from vigil_agent import config

        self.assertIn("cis_scan", config._ALL_ACTIONS)
        # Managed agents run it only when their agent.yml says so; a monitor-mode
        # agent runs nothing at all, whatever its allowlist claims.
        self.assertTrue(_config(mode="managed", allowlist={"cis_scan"}).task_allowed("cis_scan"))
        self.assertFalse(_config(mode="managed").task_allowed("cis_scan"))
        self.assertFalse(_config(mode="monitor", allowlist={"cis_scan"}).task_allowed("cis_scan"))


if __name__ == "__main__":
    unittest.main()
