"""Disk-encryption recovery-key escrow on the agent (esc.1a).

The action is the only place a recovery key exists in cleartext, so the tests
here pin three things at once:

  * the parsing — real ``ConvertTo-Json`` output is a bare object for one
    volume and an array for several, and both have to give the same shape;
  * the gate — nothing is collected unless this machine's own agent.yml says
    ``allow_recovery_escrow: true``, and full_control does not grant it;
  * the secrecy — a key in a result payload is fine, a key in a log record or
    an exception string is a disclosure.

Every subprocess call goes through the ``ex._run`` seam, so nothing here can
reach BitLocker, fdesetup or cryptsetup for real.
"""

from __future__ import annotations

import json
import logging
import plistlib
import sys
import tempfile
import unittest
from collections.abc import MutableMapping
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.actions import escrow
from vigil_agent.config import AgentConfig, load_config
from vigil_agent.executor import _HANDLERS

KEY_A = "123456-654321-112233-445566-778899-001122-334455-667788"
KEY_B = "998877-665544-332211-009988-776655-443322-110099-887766"

# Two volumes, as `Get-BitLockerVolume | Select MountPoint, ProtectionStatus,
# KeyProtector | ConvertTo-Json -Compress` prints them on a BitLocker host.
TWO_VOLUMES = [
    {
        "MountPoint": "C:",
        "ProtectionStatus": 1,
        "LockStatus": 1,
        "ConversionStatus": 1,
        "EncryptionMethod": "XTS-AES-128",
        "KeyProtector": [
            {"KeyProtectorId": "AAAB...", "RecoveryPassword": KEY_A,
             "KeyProtectorType": "RecoveryPassword"},
            {"KeyProtectorId": "TPM...", "KeyProtectorType": "TPM"},
        ],
    },
    {
        "MountPoint": "D:",
        "ProtectionStatus": 0,
        "KeyProtector": [
            {"KeyProtectorId": "DDDS...", "RecoveryPassword": KEY_B,
             "KeyProtectorType": "RecoveryPassword"},
        ],
    },
]

# One volume: ConvertTo-Json drops the array wrapper entirely.
BITLOCKER_ONE = json.dumps({
    "MountPoint": "C:",
    "ProtectionStatus": 1,
    "KeyProtector": {
        "KeyProtectorId": "AAAB...", "RecoveryPassword": KEY_A,
        "KeyProtectorType": "RecoveryPassword",
    },
})

# One volume whose KeyProtector list holds a single non-numeric protector:
# ConvertTo-Json prints that inner value as a bare string.
BITLOCKER_BARE_STRING = json.dumps({
    "MountPoint": "C:",
    "ProtectionStatus": 1,
    "KeyProtector": "Tpm",
})

# One protected OS volume whose only protector is the TPM: nothing to escrow,
# which is the case `add_if_missing` exists for.
OS_VOLUME_NO_RECOVERY = {
    "MountPoint": "C:",
    "VolumeType": "OperatingSystem",
    "ProtectionStatus": 1,
    "KeyProtector": [{"KeyProtectorId": "TPM...", "KeyProtectorType": "TPM"}],
}

FDESETUP_PLIST = ("""<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>ErrorDescription</key>
	<string></string>
	<key>RecoveryKey</key>
	<string>8K4B2P-L9M3QX-W5T7RC-2J6HNF-4D8SGQ-KP3LZ7</string>
</dict>
</plist>
""")


def _config(**kw):
    base = {"server_url": "https://vigil.example.com", "agent_token": "t" * 40,
            "mode": "full_control"}
    base.update(kw)
    return AgentConfig(**base)


def _platform(name):
    return SimpleNamespace(platform=name)


class _Runs:
    """Records every command-seam call and hands back canned output per program.

    ``set_responses`` gives one program a sequence of replies, consumed in
    order; the last entry keeps answering after that. That is how a test models
    the BitLocker re-read that follows an Add-BitLockerKeyProtector.
    """

    def __init__(self, responses=None, failures=None):
        self.calls = []
        # program -> queue of replies; `responses` seeds one reply each.
        self._replies: dict[str, list[str]] = {
            k: [v] for k, v in (responses or {}).items()
        }
        self.failures = dict(failures or {})
        # cryptsetup isLuks answers, by device: yes exits 0 and prints nothing,
        # so the fake only needs to know which devices are LUKS.
        self.luks: set[str] = set()

    @property
    def responses(self):
        """Lets a test say ``runs.responses["fdesetup"] = PLIST``."""
        return _ResponsesView(self._replies)

    def set_responses(self, program: str, replies: list[str]) -> None:
        self._replies[program] = list(replies)

    def reply_for(self, program: str) -> str:
        """The next canned reply for a program, consumed if there is a queue."""
        if program in self.failures:
            return ""
        pending = self._replies.get(program)
        if not pending:
            return ""
        return pending.pop(0) if len(pending) > 1 else pending[0]

    def __call__(self, cmd, timeout=120, extra_env=None):
        self.calls.append(list(cmd))
        program = Path(str(cmd[0])).name
        if program in self.failures:
            raise RuntimeError(self.failures[program])
        if program == "cryptsetup":
            # `isLuks` says yes by exiting 0 and printing nothing, and the
            # device is the last argument. No output either way — which is the
            # property this action's Linux half rests on.
            if str(cmd[-1]) not in self.luks:
                raise RuntimeError("Device is not a valid LUKS device")
            return ""
        return self.reply_for(program)

    def matching(self, *needle):
        return [c for c in self.calls if all(n in " ".join(c) for n in needle)]


class _ResponsesView(MutableMapping):
    """A dict view over the fake's per-program reply queues."""

    def __init__(self, replies: dict[str, list[str]]):
        self._replies = replies

    def __getitem__(self, program: str) -> str:
        pending = self._replies.get(program)
        return pending[0] if pending else ""

    def __setitem__(self, program: str, value: str) -> None:
        self._replies[program] = [value]

    def __delitem__(self, program: str) -> None:
        del self._replies[program]

    def __iter__(self):
        return iter(self._replies)

    def __len__(self):
        return len(self._replies)
class _Base(unittest.TestCase):
    platform = "linux"

    def setUp(self):
        self.runs = _Runs()
        for patcher in (
            patch.object(executor, "_run", self.runs),
            patch.object(escrow, "sys", _platform(self.platform)),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)


class RegistrationTests(unittest.TestCase):
    def test_action_is_dispatchable_and_advertised(self):
        from vigil_agent.config import (
            _ALL_ACTIONS,
            _NEVER_ALLOWLISTABLE,
            RECOVERY_ACTIONS,
        )
        from vigil_agent.features import FEATURES

        self.assertIs(_HANDLERS["recovery_keys_collect"], escrow.recovery_keys_collect)
        # Like the reprovision trio: a real action, never an allowlist entry.
        self.assertNotIn("recovery_keys_collect", _ALL_ACTIONS)
        self.assertIn("recovery_keys_collect", _NEVER_ALLOWLISTABLE)
        self.assertIn("recovery_keys_collect", RECOVERY_ACTIONS)
        self.assertIn("recovery_escrow", FEATURES)

    def test_checkin_advertises_the_flag(self):
        from vigil_agent import client

        sent = {}

        class _Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"status": "ok", "tasks": []}

        def fake_post(url, json=None, **kwargs):
            sent.clear()
            sent.update(json or {})
            return _Resp()

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(client.requests, "post", fake_post):
            client.checkin(_config(data_dir=Path(tmp), allow_recovery_escrow=True),
                           metrics=[])
        self.assertIs(sent["allow_recovery_escrow"], True)
        self.assertIn("recovery_escrow", sent["features"])


class ConfigGateTests(unittest.TestCase):
    def test_default_is_off(self):
        self.assertFalse(_config().allow_recovery_escrow)

    def test_flag_is_read_from_yaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.yml"
            path.write_text(
                "server_url: https://vigil.example.com\n"
                "agent_token: t\n"
                "mode: managed\n"
                "allow_recovery_escrow: true\n"
            )
            path.chmod(0o600)
            cfg = load_config(path)
        self.assertTrue(cfg.allow_recovery_escrow)

    def test_a_truthy_string_does_not_arm_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.yml"
            path.write_text(
                "server_url: https://vigil.example.com\n"
                "agent_token: t\n"
                'allow_recovery_escrow: "false"\n'
            )
            path.chmod(0o600)
            cfg = load_config(path)
        self.assertFalse(cfg.allow_recovery_escrow)

    def test_absent_from_yaml_means_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.yml"
            path.write_text(
                "server_url: https://vigil.example.com\n"
                "agent_token: t\n"
                "mode: full_control\n"
            )
            path.chmod(0o600)
            cfg = load_config(path)
        self.assertFalse(cfg.allow_recovery_escrow)

    def test_full_control_does_not_grant_it(self):
        """The action is not reachable by mode or allowlist — the flag, or nothing."""
        cfg = _config(allowlist={"recovery_keys_collect"})
        self.assertFalse(cfg.task_allowed("recovery_keys_collect"))

    def test_an_allowlist_entry_is_stripped_not_kept(self):
        """Listing it in allowlist: must not survive into the reported
        allowlist, or the server would show it as allowed by the list."""
        cfg = _config(allowlist={"recovery_keys_collect", "list_files"})
        self.assertNotIn("recovery_keys_collect", cfg.allowlist)

    def test_managed_mode_with_the_flag_allows_it(self):
        cfg = _config(mode="managed", allow_recovery_escrow=True)
        self.assertTrue(cfg.task_allowed("recovery_keys_collect"))

    def test_monitor_mode_refuses_even_with_the_flag(self):
        cfg = _config(mode="monitor", allow_recovery_escrow=True)
        self.assertFalse(cfg.task_allowed("recovery_keys_collect"))

    def test_execute_action_refuses_without_the_flag(self):
        with self.assertRaises(ValueError):
            executor.execute_action("recovery_keys_collect", {}, _config())


class WindowsTests(_Base):
    platform = "win32"

    def _collect(self, output=None, *, json_text=None, add_if_missing=None,
                 **params):
        self.runs.responses["powershell.exe"] = (
            output if json_text is None else json.dumps(json_text))
        if add_if_missing is not None:
            params["add_if_missing"] = add_if_missing
        return escrow.recovery_keys_collect(params, _config(allow_recovery_escrow=True))

    def test_a_list_of_volumes_is_parsed(self):
        out = json.loads(self._collect(json_text=TWO_VOLUMES))
        self.assertEqual(out["platform"], "windows")
        self.assertEqual([v["volume"] for v in out["volumes"]], ["C:", "D:"])
        self.assertTrue(out["volumes"][0]["protected"])
        self.assertFalse(out["volumes"][1]["protected"])
        self.assertEqual(out["volumes"][0]["protectors"], [{"id": "AAAB...", "key": KEY_A}])
        self.assertEqual(out["volumes"][1]["protectors"], [{"id": "DDDS...", "key": KEY_B}])

    def test_a_single_object_is_parsed(self):
        out = json.loads(self._collect(BITLOCKER_ONE))
        self.assertEqual([v["volume"] for v in out["volumes"]], ["C:"])
        self.assertEqual(out["volumes"][0]["protectors"], [{"id": "AAAB...", "key": KEY_A}])

    def test_a_bare_string_protector_is_not_taken_for_a_key(self):
        # A lone string is a protector type name ("Tpm"), never a password.
        out = json.loads(self._collect(BITLOCKER_BARE_STRING))
        self.assertEqual(out["volumes"][0]["protectors"], [])
        self.assertEqual(out["keys_collected"], 0)

    def test_tpm_only_protectors_yield_no_key(self):
        # add_if_missing is the task's order, not the agent's: without it this
        # is a read, and a read that found no recovery password says so.
        out = json.loads(self._collect(json_text=OS_VOLUME_NO_RECOVERY,
                                       add_if_missing=False))
        self.assertEqual(out["volumes"][0]["protectors"], [])
        self.assertEqual(out["action"], "collect")
        self.assertEqual(self.runs.matching("Add-BitLockerKeyProtector"), [])

    def test_add_if_missing_protects_the_os_volume_itself(self):
        """The flag is an order, not a permission: the agent adds the protector
        when the task asks for one and the OS volume has none."""
        out = json.loads(self._collect(json_text=OS_VOLUME_NO_RECOVERY,
                                       add_if_missing=True))
        added = self.runs.matching("Add-BitLockerKeyProtector")
        self.assertEqual(len(added), 1, "expected exactly one protector added")
        command = added[0][-1]
        self.assertIn("-MountPoint 'C:'", command)
        self.assertIn("-RecoveryPasswordProtector", command)
        self.assertEqual(out["volumes"][0]["added"], True)

    def test_without_the_order_nothing_is_added(self):
        """Adding key material is opt-in per task: absent, or a truthy string,
        is a read."""
        for value in (None, "true", 1):
            self.runs.calls.clear()
            self._collect(json_text=OS_VOLUME_NO_RECOVERY, add_if_missing=value)
            self.assertEqual(self.runs.matching("Add-BitLockerKeyProtector"), [], value)

    def test_status_reports_protectors_without_keys(self):
        out = json.loads(self._collect(BITLOCKER_ONE, action="status"))
        self.assertEqual(out["action"], "status")
        self.assertEqual(out["volumes"][0]["protectors"], [{"id": "AAAB..."}])
        self.assertEqual(out["keys_collected"], 0)
        self.assertNotIn(KEY_A, json.dumps(out))

    def test_status_never_adds_a_protector(self):
        self._collect(json_text=OS_VOLUME_NO_RECOVERY, action="status",
                      add_if_missing=True)
        self.assertEqual(self.runs.matching("Add-BitLockerKeyProtector"), [])

    def test_an_unexpected_mount_point_is_refused(self):
        with self.assertRaises(RuntimeError):
            self._collect(json_text=dict(OS_VOLUME_NO_RECOVERY,
                                         MountPoint="C:' ; calc ; '"),
                          add_if_missing=True)
        self.assertEqual(self.runs.matching("Add-BitLockerKeyProtector"), [])

    def test_an_unprotected_volume_gets_no_protector(self):
        """Adding a recovery password to an unencrypted drive would silently
        start encrypting it, which is not what the flag ordered."""
        out = json.loads(self._collect(json_text=dict(
            OS_VOLUME_NO_RECOVERY, ProtectionStatus=0)))
        self.assertEqual(out["volumes"][0]["protection"], "off")
        self.assertFalse(out["volumes"][0]["protected"])
        self.assertEqual(self.runs.matching("Add-BitLockerKeyProtector"), [])

    def test_a_data_volume_is_left_alone(self):
        out = json.loads(self._collect(json_text={
            "MountPoint": "E:", "VolumeType": "Data", "ProtectionStatus": 1,
            "KeyProtector": [{"KeyProtectorId": "X", "KeyProtectorType": "Password"}],
        }))
        self.assertEqual(out["volumes"][0]["protection"], "on")
        self.assertEqual(self.runs.matching("Add-BitLockerKeyProtector"), [])

    def test_the_added_protector_is_read_back_by_the_same_task(self):
        # The add changes key material, so the task reads once, adds, and reads
        # again; the first reply has no protector, the second one does.
        self.runs.set_responses("powershell.exe",
                                [json.dumps(OS_VOLUME_NO_RECOVERY), BITLOCKER_ONE])
        out = json.loads(escrow.recovery_keys_collect(
            {"add_if_missing": True}, _config(allow_recovery_escrow=True)))
        self.assertEqual(out["action"], "added")
        self.assertEqual(out["keys_collected"], 1)
        self.assertEqual(out["volumes"][0]["protectors"], [{"id": "AAAB...", "key": KEY_A}])

    def test_query_is_powershell_and_names_the_protection_columns(self):
        self._collect(BITLOCKER_ONE)
        query = self.runs.matching("Get-BitLockerVolume")[0]
        self.assertEqual(query[0], "powershell.exe")
        joined = " ".join(query)
        self.assertIn("KeyProtector", joined)
        self.assertIn("ConvertTo-Json", joined)

    def test_unparseable_output_is_an_error_not_a_crash(self):
        with self.assertRaises(RuntimeError):
            self._collect("<html>not json</html>")

    def test_empty_output_is_refused_rather_than_reported_as_no_volumes(self):
        # "Nothing is encrypted here" would be a lie the dashboard repeats.
        with self.assertRaises(RuntimeError) as ctx:
            self._collect("   ")
        self.assertIn("no volumes", str(ctx.exception))

    def test_a_failing_query_raises_once(self):
        self.runs.failures["powershell.exe"] = "The BitLocker feature is not available"
        with self.assertRaises(Exception) as ctx:
            escrow.recovery_keys_collect({}, _config(allow_recovery_escrow=True))
        self.assertEqual(len(self.runs.calls), 1)
        self.assertIn("BitLocker feature is not available", str(ctx.exception))
        self.assertNotIn(KEY_A, str(ctx.exception))


class MacTests(_Base):
    platform = "darwin"

    def setUp(self):
        super().setUp()
        # fdesetup is the one command this module cannot run through the
        # executor's seam: its credential arrives on stdin.
        self.fdesetup = _Fdesetup(self.runs)
        self.fdesetup.reply = FDESETUP_PLIST
        patcher = patch.object(escrow, "_result", side_effect=self.fdesetup.result)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _rotate(self, *, reply=None, exit_code=0, **params):
        """Rotate. ``reply`` is the canned fdesetup output for this call — what
        it would print on stdout; the credential fed on stdin is what no fake
        here ever sees."""
        if reply is not None:
            self.fdesetup.reply = reply
        self.fdesetup.exit_code = exit_code
        return escrow.recovery_keys_collect(
            {"admin_username": "localadmin", "admin_password": "hunter2"},
            _config(allow_recovery_escrow=True), **dict(params, action="rotate"))

    def test_the_new_key_is_reported_once_and_no_lingering_ones(self):
        out = json.loads(self._rotate())
        self.assertEqual(out["platform"], "macos")
        self.assertEqual(out["action"], "rotated")
        self.assertTrue(out["volumes"][0]["protected"])
        self.assertEqual(
            out["volumes"][0]["protectors"],
            [{"id": "personal",
              "key": "8K4B2P-L9M3QX-W5T7RC-2J6HNF-4D8SGQ-KP3LZ7"}])

    def test_the_command_names_no_credential(self):
        self._rotate()
        call = self.runs.matching("fdesetup")[0]
        self.assertEqual(call[:2], ["fdesetup", "changerecovery"])
        self.assertIn("-personal", call)
        self.assertIn("-inputplist", call)
        joined = " ".join(call)
        self.assertNotIn("hunter2", joined)
        self.assertNotIn("8K4B2P", joined)

    def test_the_admin_credentials_are_fed_on_stdin_as_a_plist(self):
        seen = {}

        def record(cmd, stdin_text, timeout=120):
            seen["argv"] = list(cmd)
            seen["stdin"] = stdin_text
            return CompletedProcess(list(cmd), 0, FDESETUP_PLIST, "")

        with patch.object(escrow, "_result", side_effect=record):
            self._rotate()
        self.assertEqual(seen["argv"][0], "fdesetup")
        self.assertEqual(plistlib.loads(seen["stdin"]),
                         {"Username": "localadmin", "Password": "hunter2"})

    def test_stderr_chatter_does_not_spoil_a_good_rotation(self):
        self.fdesetup.stderr = "fdesetup: note: this may take a moment\n"
        out = json.loads(self._rotate())
        self.assertEqual(out["action"], "rotated")
        self.assertEqual(out["keys_collected"], 1)

    def test_rotate_refuses_without_admin_credentials(self):
        with self.assertRaises(RuntimeError) as ctx:
            escrow.recovery_keys_collect({"admin_username": "localadmin"},
                                         _config(allow_recovery_escrow=True),
                                         action="rotate")
        self.assertIn("admin_password", str(ctx.exception))
        self.assertEqual(self.runs.calls, [])

    def test_an_error_plist_is_reported_without_a_key(self):
        with self.assertRaises(RuntimeError) as ctx:
            self._rotate(reply=(
                "<?xml version='1.0'?><plist><dict>"
                "<key>ErrorType</key><string>MissingEscrowKey</string>"
                "<key>ErrorDescription</key><string>Not a FileVault volume</string>"
                "</dict></plist>"))
        self.assertIn("Not a FileVault volume", str(ctx.exception))

    def test_a_refusal_in_prose_is_reported_briefly(self):
        # fdesetup refusing outright prints plain text and exits non-zero. That
        # is not safe to quote: the same tool prints a fresh recovery key on its
        # way out in other failure paths, so this reports the fact and the code,
        # not the sentence.
        with self.assertRaises(RuntimeError) as ctx:
            self._rotate(reply="This command requires root privileges.", exit_code=1)
        message = str(ctx.exception)
        self.assertIn("fdesetup", message)
        self.assertNotIn("root privileges", message)

    def test_a_failure_that_printed_a_key_is_never_quoted(self):
        # The dangerous shape: a tool that exits 1 having printed the new key.
        # Nothing about its output may reach the task result.
        leaked = "recovery key 8K4B2P-L9M3QX-W5T7RC-2J6HNF-4D8SGQ-KP3LZ7 discarded"
        with self.assertRaises(RuntimeError) as ctx:
            self._rotate(reply=leaked, exit_code=1)
        self.assertNotIn("8K4B2P", str(ctx.exception))

    def test_output_without_a_recovery_key_is_refused(self):
        with self.assertRaises(RuntimeError):
            self._rotate(reply=(
                "<?xml version='1.0'?><plist><dict>"
                "<key>ErrorDescription</key><string></string></dict></plist>"))

    def test_unparseable_output_is_an_error_not_a_crash(self):
        with self.assertRaises(RuntimeError) as ctx:
            self._rotate(reply="not a plist at all")
        self.assertIn("could not parse fdesetup output", str(ctx.exception))

    def test_a_key_in_unparseable_output_is_still_not_quoted(self):
        with self.assertRaises(RuntimeError) as ctx:
            self._rotate(reply=(
                "warning: previous key 123456-654321-112233-445566-778899-"
                "001122-334455-667788 rejected"))
        self.assertNotIn("123456-654321", str(ctx.exception))

    def test_status_is_still_reported_without_credentials(self):
        self.runs.responses["fdesetup"] = "FileVault is On."
        out = json.loads(escrow.recovery_keys_collect(
            {}, _config(allow_recovery_escrow=True), action="status"))
        self.assertEqual(out["action"], "status")
        self.assertTrue(out["volumes"][0]["protected"])
        self.assertEqual(out["volumes"][0]["protectors"], [])

    def test_status_on_an_unencrypted_mac_says_off(self):
        self.runs.responses["fdesetup"] = "FileVault is Off."
        out = json.loads(escrow.recovery_keys_collect(
            {}, _config(allow_recovery_escrow=True), action="status"))
        self.assertFalse(out["volumes"][0]["protected"])
        self.assertEqual(out["action"], "status")

    def test_a_bad_action_is_refused(self):
        with self.assertRaises(ValueError):
            escrow.recovery_keys_collect({}, _config(allow_recovery_escrow=True),
                                         action="delete")


class LinuxTests(_Base):
    platform = "linux"

    def setUp(self):
        super().setUp()
        # `lsblk --all --noheadings --paths --output NAME,TYPE`: a data
        # partition that turns out to hold a LUKS header, the opened container
        # above it, a plain root, and the whole disk underneath them.
        self.runs.responses["lsblk"] = (
            "/dev/sda disk\n"
            "/dev/sda2 part\n"
            "/dev/mapper/cryptroot crypt\n"
            "/dev/sdc1 part\n"
        )
        # cryptsetup isLuks: yes for /dev/sda2, no for everything else.
        self.runs.luks = {"/dev/sda2"}

    def _volumes(self) -> list[dict]:
        out = json.loads(escrow.recovery_keys_collect(
            {}, _config(allow_recovery_escrow=True)))
        return out["volumes"]

    def test_luks_status_without_any_key(self):
        volumes = self._volumes()
        self.assertEqual([v["volume"] for v in volumes],
                         ["/dev/sda2", "/dev/mapper/cryptroot"])
        self.assertTrue(volumes[0]["luks"])
        self.assertTrue(volumes[0]["protected"])
        self.assertFalse(volumes[0]["key_available"])
        self.assertEqual(volumes[0]["protectors"], [])

    def test_only_the_header_probe_runs_and_it_cannot_read_a_key(self):
        """The one cryptsetup call this action makes is `isLuks`, which prints
        nothing on success and a refusal on failure — never luksDump."""
        escrow.recovery_keys_collect({}, _config(allow_recovery_escrow=True))
        probes = self.runs.matching("cryptsetup")
        self.assertTrue(probes)
        for argv in probes:
            self.assertEqual(argv[:2], ["cryptsetup", "isLuks"])
            self.assertNotIn("luksDump", " ".join(argv))

    def test_a_partition_that_is_not_a_luks_header_is_not_reported(self):
        # /dev/sdc1 is an ordinary partition and /dev/sda is a whole disk:
        # neither is a volume anyone can escrow a key for.
        self.assertNotIn("/dev/sdc1", [v["volume"] for v in self._volumes()])
        self.assertNotIn("/dev/sda", [v["volume"] for v in self._volumes()])

    def test_a_host_with_no_block_devices_reports_an_empty_list(self):
        self.runs.responses["lsblk"] = ""
        self.assertEqual(self._volumes(), [])

    def test_lsblk_absent_is_reported_as_nothing_encrypted_not_a_crash(self):
        # The seam raises for a missing binary; a status report must not fail
        # the task over it — an old host with no lsblk still gets a real answer.
        self.runs.failures["lsblk"] = "No such file or directory"
        self.assertEqual(self._volumes(), [])

    def _lsblk_row(self, name: str) -> bool:
        """What escrow reports for one lsblk row that carries no TYPE column."""
        self.runs.responses["lsblk"] = name
        return any(v["volume"] == name for v in self._volumes())

    def test_a_short_lsblk_row_does_not_crash_the_collection(self):
        # Column padding differs across lsblk versions. A row that stops after
        # NAME has no type, so it is probed like any other device: /dev/sda2 is
        # LUKS on this host and still gets reported, the plain partition does
        # not — and neither one raises, which is half the point of a status task.
        self.assertTrue(self._lsblk_row("/dev/sda2"))
        self.assertFalse(self._lsblk_row("/dev/sdc1"))

    def test_cryptsetup_absent_leaves_the_containers_it_could_not_ask(self):
        # Without cryptsetup only lsblk's own `crypt` rows are provable. Saying
        # "these three are encrypted" about plain partitions would be the lie;
        # reporting just the opened container is the honest subset.
        self.runs.failures["cryptsetup"] = "No such file or directory"
        self.assertEqual([v["volume"] for v in self._volumes()],
                         ["/dev/mapper/cryptroot"])

    def test_no_key_ever_applies_on_linux_however_the_probe_answers(self):
        # Even a host where every partition reports itself LUKS yields no key:
        # a passphrase is not recoverable from a volume, only replaced.
        self.runs.luks = {"/dev/sda", "/dev/sda2", "/dev/sdc1"}
        volumes = self._volumes()
        self.assertTrue(volumes)
        for volume in volumes:
            self.assertFalse(volume["key_available"])
            self.assertEqual(volume["protectors"], [])


class _Fdesetup:
    """The canned answer for the one command escrow cannot run through the seam.

    ``fdesetup changerecovery`` takes its admin on stdin, so it does not go via
    the executor's ``_run`` that every other test fake intercepts; a Mac test
    sets ``reply`` and ``exit_code`` instead. Recording argv on the shared
    _Runs is what lets those tests still assert on the command line — the
    stdin payload is deliberately nowhere in it.
    """

    def __init__(self, runs: _Runs):
        self.runs = runs
        self.reply = ""
        self.stderr = ""
        self.exit_code = 0

    def result(self, cmd, stdin_text, timeout=120):
        self.runs.calls.append(list(cmd))
        return CompletedProcess(list(cmd), self.exit_code, self.reply, self.stderr)


class SecrecyTests(unittest.TestCase):
    """A key may appear in the result payload and nowhere else."""

    def setUp(self):
        self.records = []

        class _Capture(logging.Handler):
            def emit(inner, record):
                inner.records.append(record)

        self.handler = _Capture()
        for name in ("vigil.executor", "vigil.escrow"):
            log = logging.getLogger(name)
            log.addHandler(self.handler)
            self.addCleanup(lambda l=log: l.removeHandler(self.handler))

    def test_windows_keys_never_reach_a_log_record_or_the_command_line(self):
        runs = _Runs({"powershell.exe": json.dumps(TWO_VOLUMES)})
        with patch.object(executor, "_run", runs), \
                patch.object(escrow, "sys", _platform("win32")):
            out = escrow.recovery_keys_collect({}, _config(allow_recovery_escrow=True))
        # The command line itself is logged by the seam; prove the key is not in it.
        for record in self.records:
            text = record.getMessage()
            self.assertNotIn(KEY_A, text)
            self.assertNotIn(KEY_B, text)
        self.assertIn(KEY_A, out)
        for argv in runs.calls:
            joined = " ".join(argv)
            self.assertNotIn(KEY_A, joined)
            self.assertNotIn(KEY_B, joined)

    def test_mac_keys_and_admin_credentials_never_reach_a_log_record(self):
        runs = _Runs()
        fdesetup = _Fdesetup(runs)
        fdesetup.reply = FDESETUP_PLIST
        with patch.object(escrow, "_result", side_effect=fdesetup.result), \
                patch.object(escrow, "sys", _platform("darwin")):
            out = escrow.recovery_keys_collect(
                {"admin_username": "a", "admin_password": "correct horse battery"},
                _config(allow_recovery_escrow=True), action="rotate")
        self.assertIn("8K4B2P", out)
        for record in self.records:
            text = record.getMessage()
            self.assertNotIn("8K4B2P", text)
            self.assertNotIn("correct horse battery", text)

    def test_a_failing_tool_cannot_leak_the_key_in_its_error(self):
        # A tool that echoes what it was given on failure is exactly the leak:
        # this stderr names both a recovery key and the admin password.
        runs = _Runs()
        fdesetup = _Fdesetup(runs)
        fdesetup.reply = f"changerecovery aborted for {KEY_A} / hunter2plain"
        fdesetup.exit_code = 1
        with patch.object(escrow, "_result", side_effect=fdesetup.result), \
                patch.object(escrow, "sys", _platform("darwin")), \
                self.assertRaises(RuntimeError) as ctx:
            escrow.recovery_keys_collect(
                {"admin_username": "a", "admin_password": "hunter2plain"},
                _config(allow_recovery_escrow=True), action="rotate")
        message = str(ctx.exception)
        self.assertNotIn(KEY_A, message)
        self.assertNotIn("hunter2plain", message)

    def test_an_unrelated_error_is_not_mangled_by_the_redactor(self):
        runs = _Runs(failures={"powershell.exe": "Get-BitLockerVolume: access denied"})
        with patch.object(executor, "_run", runs), \
                patch.object(escrow, "sys", _platform("win32")), \
                self.assertRaises(Exception) as ctx:
            escrow.recovery_keys_collect({}, _config(allow_recovery_escrow=True))
        self.assertIn("access denied", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
