"""The security posture collector: AV, disk encryption, local admins.

Every probe is fed a fixture with subprocess.run patched (the module calls the
shared ``_common.subprocess`` binding, which is the real module object, so a
patch of ``subprocess.run`` reaches it). The rules under test: a failing probe
omits only its key, the caps hold, the BitLocker probe never selects a
recovery key, and the collector never raises.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
from vigil_agent.collector import security_posture


class Proc:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


def dispatcher(routes, calls):
    """A fake subprocess.run: match a fragment of the command, record every call."""
    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        joined = " ".join(cmd)
        for fragment, answer in routes.items():
            if fragment in joined:
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return Proc("", returncode=1)
    return run


DEFENDER = Proc(json.dumps({
    "AntivirusEnabled": True,
    "RealTimeProtectionEnabled": True,
    "AntivirusSignatureAge": 2,
    "AntivirusSignatureLastUpdated": "2026-12-12T09:30:00",
}))
AV_PRODUCTS = Proc(json.dumps([
    {"displayName": "Windows Defender", "productState": 266240},
    {"displayName": "Norton 360", "productState": 262144},
]))
BITLOCKER = Proc(json.dumps([
    {"MountPoint": "C:", "EncryptionMethod": "XTS-AES 256-bit", "ProtectionStatus": "On"},
    {"MountPoint": "D:", "EncryptionMethod": "AES 128", "ProtectionStatus": "Off"},
]))
LOCAL_ADMINS = Proc(json.dumps([
    {"Name": "CORP\\svc-backup"},
    {"Name": "alice"},
]))
LSBLK = Proc(json.dumps({"blockdevices": [
    {"name": "sda", "type": "disk", "mountpoint": None, "children": [
        {"name": "sda2", "type": "crypt", "mountpoint": None, "children": [
            {"name": "root", "type": "crypt", "mountpoint": "/"}]},
        {"name": "sda3", "type": "part", "mountpoint": "/boot"},
    ]},
    {"name": "vault", "type": "crypt", "mountpoint": None},
]}))
DSCL = Proc("GroupMembership: alice bob\n")


class WindowsProbesTests(unittest.TestCase):
    def _collect(self, routes):
        calls = []
        with patch.object(sys, "platform", "win32"), \
                patch("subprocess.run", side_effect=dispatcher(routes, calls)):
            return security_posture.collect_security_posture(), calls

    def test_defender_and_products(self):
        posture, _calls = self._collect({
            "Get-MpComputerStatus": DEFENDER,
            "SecurityCenter2": AV_PRODUCTS,
            "Get-BitLockerVolume": BITLOCKER,
            "Get-LocalGroupMember": LOCAL_ADMINS,
        })
        av = posture["av"]
        self.assertEqual(av["defender"]["signature_age_days"], 2)
        self.assertEqual(av["defender"]["signature_updated_at"], "2026-12-12T09:30:00")
        self.assertEqual([p["name"] for p in av["products"]],
                         ["Windows Defender", "Norton 360"])
        self.assertEqual(av["products"][0]["enabled"], True)
        self.assertEqual(av["products"][1]["enabled"], False)
        self.assertEqual(posture["encryption"]["volumes"], [
            {"mount": "C:", "method": "XTS-AES 256-bit", "protected": True},
            {"mount": "D:", "method": "AES 128", "protected": False},
        ])
        admins = posture["local_admins"]
        self.assertEqual(admins["group"], "Administrators")
        self.assertEqual(admins["members"], ["CORP\\svc-backup", "alice"])
        self.assertEqual(admins["count"], 2)

    def test_bitlocker_numbers_are_read_like_the_words(self):
        # Windows PowerShell writes enum values as numbers: 0 off, 1 on, 2 unknown.
        posture, calls = self._collect({"Get-BitLockerVolume": Proc(json.dumps([
            {"MountPoint": "C:", "EncryptionMethod": "XtsAes256", "ProtectionStatus": 1},
            {"MountPoint": "D:", "EncryptionMethod": "None", "ProtectionStatus": 0},
            {"MountPoint": "E:", "EncryptionMethod": "Aes128", "ProtectionStatus": 2}]))})
        self.assertEqual([v["protected"] for v in posture["encryption"]["volumes"]],
                         [True, False, None])
        self.assertEqual(posture["encryption"]["volumes"][1]["method"], "")
        # The method has no meaning as a number, so the probe asks for words.
        command = next(c[0][-1] for c in calls if "Get-BitLockerVolume" in c[0][-1])
        self.assertIn('"$($_.EncryptionMethod)"', command)

    def test_windows_server_has_no_security_center(self):
        # There is no product list to read there; Defender speaks for itself.
        posture, _ = self._collect({"Get-MpComputerStatus": DEFENDER})
        self.assertEqual(posture["av"]["products"],
                         [{"name": "Microsoft Defender Antivirus", "enabled": True}])

    def test_a_signature_age_that_means_never_is_unknown(self):
        for never in (65535, 4294967295):
            posture, _ = self._collect({"Get-MpComputerStatus": Proc(json.dumps(
                {"AntivirusEnabled": False, "AntivirusSignatureAge": never}))})
            self.assertIsNone(posture["av"]["defender"]["signature_age_days"], never)

    def test_bitlocker_probe_selects_only_the_three_fields(self):
        _posture, calls = self._collect({
            "Get-MpComputerStatus": DEFENDER,
            "SecurityCenter2": AV_PRODUCTS,
            "Get-BitLockerVolume": BITLOCKER,
            "Get-LocalGroupMember": LOCAL_ADMINS,
        })
        cmd, kwargs = next(c for c in calls if "Get-BitLockerVolume" in " ".join(c[0]))
        joined = " ".join(cmd)
        self.assertIn("MountPoint", joined)
        self.assertIn("EncryptionMethod", joined)
        self.assertIn("ProtectionStatus", joined)
        low = joined.lower()
        for forbidden in ("recoverypassword", "recoverykey", "recovery") :
            self.assertNotIn(forbidden, low)
        self.assertEqual(kwargs["shell"], False)
        self.assertEqual(kwargs["timeout"], 20)
        self.assertIsInstance(cmd, list)

    def test_local_admins_probe_uses_the_sid(self):
        _posture, calls = self._collect({
            "Get-MpComputerStatus": DEFENDER,
            "SecurityCenter2": AV_PRODUCTS,
            "Get-BitLockerVolume": BITLOCKER,
            "Get-LocalGroupMember": LOCAL_ADMINS,
        })
        cmd = next(c[0] for c in calls if "Get-LocalGroupMember" in " ".join(c[0]))
        self.assertIn("S-1-5-32-544", " ".join(cmd))

    def test_failing_probe_omits_only_its_key(self):
        # Defender's probe raises; everything else answers.
        posture, _calls = self._collect({
            "Get-MpComputerStatus": OSError("blocked by policy"),
            "SecurityCenter2": AV_PRODUCTS,
            "Get-BitLockerVolume": BITLOCKER,
            "Get-LocalGroupMember": LOCAL_ADMINS,
        })
        self.assertIn("av", posture)
        self.assertNotIn("defender", posture["av"])
        self.assertEqual(len(posture["av"]["products"]), 2)
        self.assertIn("encryption", posture)
        self.assertIn("local_admins", posture)

    def test_every_probe_failing_gives_no_keys(self):
        posture, _calls = self._collect({})
        self.assertEqual(posture, {})

    def test_caps(self):
        many_products = Proc(json.dumps(
            [{"displayName": f"av-{i}", "productState": 266240} for i in range(25)]))
        many_volumes = Proc(json.dumps(
            [{"MountPoint": f"{chr(65 + i)}:", "EncryptionMethod": "AES 128",
              "ProtectionStatus": "On"} for i in range(20)] +
            [{"MountPoint": f"V{i}", "EncryptionMethod": "AES 128",
              "ProtectionStatus": "Off"} for i in range(5)]))
        many_members = Proc(json.dumps(
            [{"Name": "x" * 200}] +
            [{"Name": f"user{i}"} for i in range(60)]))
        posture, _calls = self._collect({
            "Get-MpComputerStatus": DEFENDER,
            "SecurityCenter2": many_products,
            "Get-BitLockerVolume": many_volumes,
            "Get-LocalGroupMember": many_members,
        })
        self.assertEqual(len(posture["av"]["products"]), 20)
        self.assertEqual(len(posture["encryption"]["volumes"]), 20)
        self.assertEqual(len(posture["local_admins"]["members"]), 50)
        # The names are capped, the number is not: 50 would be a wrong answer.
        self.assertEqual(posture["local_admins"]["count"], 61)
        self.assertTrue(all(len(m) <= 120 for m in posture["local_admins"]["members"]))

    def test_garbage_output_omits_the_key(self):
        posture, _calls = self._collect({
            "Get-MpComputerStatus": Proc("not json at all"),
            "SecurityCenter2": Proc("not json at all"),
            "Get-BitLockerVolume": Proc("not json at all"),
            "Get-LocalGroupMember": Proc("not json at all"),
        })
        self.assertEqual(posture, {})

    def test_single_result_not_a_list(self):
        # ConvertTo-Json emits a bare object for exactly one result.
        posture, _calls = self._collect({
            "Get-MpComputerStatus": DEFENDER,
            "SecurityCenter2": Proc(json.dumps(
                {"displayName": "Windows Defender", "productState": 266240})),
            "Get-BitLockerVolume": Proc(json.dumps(
                {"MountPoint": "C:", "EncryptionMethod": "XTS-AES 256-bit",
                 "ProtectionStatus": "On"})),
            "Get-LocalGroupMember": Proc(json.dumps({"Name": "alice"})),
        })
        self.assertEqual([p["name"] for p in posture["av"]["products"]], ["Windows Defender"])
        self.assertEqual(len(posture["encryption"]["volumes"]), 1)
        self.assertEqual(posture["local_admins"]["members"], ["alice"])


class LinuxProbesTests(unittest.TestCase):
    def test_lsblk_and_etc_group(self):
        calls = []
        group = "root:x:0:\nsudo:x:27:alice,bob\nwheel:x:10:carol,alice\nnobody:x:65534:\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "group"
            path.write_text(group)
            routes = {"lsblk": LSBLK}
            with patch.object(sys, "platform", "linux"), \
                    patch.object(security_posture, "_ETC_GROUP", path), \
                    patch("subprocess.run", side_effect=dispatcher(routes, calls)):
                posture = security_posture.collect_security_posture()
        # av is Windows-only: other OSes omit the key entirely.
        self.assertNotIn("av", posture)
        volumes = posture["encryption"]["volumes"]
        self.assertEqual(volumes, [
            {"mount": "/", "method": "LUKS", "protected": True},
            {"mount": "/dev/vault", "method": "LUKS", "protected": None},
        ])
        self.assertEqual(posture["local_admins"]["members"], ["alice", "bob", "carol"])
        self.assertEqual(posture["local_admins"]["count"], 3)
        cmd, kwargs = next(c for c in calls if "lsblk" in c[0][0])
        self.assertEqual(cmd, ["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"])
        self.assertEqual(kwargs["shell"], False)
        self.assertEqual(kwargs["timeout"], 20)

    def _volumes(self, *devices):
        with patch.object(sys, "platform", "linux"), \
                patch("subprocess.run", return_value=Proc(json.dumps({"blockdevices": devices}))):
            return security_posture.collect_security_posture()["encryption"]["volumes"]

    def test_an_encrypted_install_with_lvm_is_protected(self):
        # What the Ubuntu, Debian and Fedora installers build: the mounts are on
        # volumes inside the container, not on the container itself.
        self.assertEqual(self._volumes({"name": "nvme0n1", "type": "disk", "children": [
            {"name": "nvme0n1p1", "type": "part", "mountpoint": "/boot"},
            {"name": "nvme0n1p3", "type": "part", "mountpoint": None, "children": [
                {"name": "dm_crypt-0", "type": "crypt", "mountpoint": None, "children": [
                    {"name": "vg-root", "type": "lvm", "mountpoint": "/"},
                    {"name": "vg-swap", "type": "lvm", "mountpoint": "[SWAP]"}]}]}]}),
            [{"mount": "/, [SWAP]", "method": "LUKS", "protected": True}])

    def test_a_plain_root_is_not_protected_whatever_else_is(self):
        # An encrypted data disk must not make the host read as encrypted.
        self.assertEqual(self._volumes(
            {"name": "sda", "type": "disk", "children": [
                {"name": "sda1", "type": "part", "mountpoint": "/"}]},
            {"name": "data", "type": "crypt", "mountpoint": "/data"}),
            [{"mount": "/", "method": "", "protected": False},
             {"mount": "/data", "method": "LUKS", "protected": True}])

    def test_failing_lsblk_omits_only_encryption(self):
        group = "sudo:x:27:alice\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "group"
            path.write_text(group)
            with patch.object(sys, "platform", "linux"), \
                    patch.object(security_posture, "_ETC_GROUP", path), \
                    patch("subprocess.run", side_effect=OSError("no lsblk")):
                posture = security_posture.collect_security_posture()
        self.assertNotIn("encryption", posture)
        self.assertIn("local_admins", posture)

    def test_unreadable_group_file_omits_local_admins(self):
        with patch.object(sys, "platform", "linux"), \
                patch.object(security_posture, "_ETC_GROUP", Path("/nonexistent/group")), \
                patch("subprocess.run", return_value=LSBLK):
            posture = security_posture.collect_security_posture()
        self.assertNotIn("local_admins", posture)
        self.assertIn("encryption", posture)

    def test_member_cap_from_group_file(self):
        members = ",".join(f"user{i}" for i in range(60))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "group"
            path.write_text(f"sudo:x:27:{members}\n")
            with patch.object(sys, "platform", "linux"), \
                    patch.object(security_posture, "_ETC_GROUP", path), \
                    patch("subprocess.run", return_value=LSBLK):
                posture = security_posture.collect_security_posture()
        self.assertEqual(len(posture["local_admins"]["members"]), 50)
        self.assertEqual(posture["local_admins"]["count"], 60)


class MacOSProbesTests(unittest.TestCase):
    def _collect(self, routes):
        calls = []
        with patch.object(sys, "platform", "darwin"), \
                patch("subprocess.run", side_effect=dispatcher(routes, calls)):
            return security_posture.collect_security_posture(), calls

    def test_fdesetup_on(self):
        posture, calls = self._collect({"fdesetup": Proc("FileVault is On."),
                                        "dscl": DSCL})
        self.assertEqual(posture["encryption"]["volumes"],
                         [{"mount": "/", "method": "FileVault", "protected": True}])
        self.assertEqual(posture["local_admins"]["group"], "admin")
        self.assertEqual(posture["local_admins"]["members"], ["alice", "bob"])
        self.assertEqual(posture["local_admins"]["count"], 2)
        cmd = next(c[0] for c in calls if "dscl" in c[0][0])
        self.assertEqual(cmd, ["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])

    def test_fdesetup_off(self):
        posture, _calls = self._collect({"fdesetup": Proc("FileVault is Off."),
                                         "dscl": DSCL})
        self.assertEqual(posture["encryption"]["volumes"],
                         [{"mount": "/", "method": "FileVault", "protected": False}])


class NeverRaisesTests(unittest.TestCase):
    def test_everything_broken_returns_a_dict(self):
        with patch.object(sys, "platform", "win32"), \
                patch("subprocess.run", side_effect=Exception("boom")):
            self.assertEqual(security_posture.collect_security_posture(), {})
        with patch.object(sys, "platform", "linux"), \
                patch("subprocess.run", side_effect=Exception("boom")), \
                patch.object(Path, "exists", return_value=True), \
                patch.object(Path, "read_text", side_effect=PermissionError("no")):
            self.assertEqual(security_posture.collect_security_posture(), {})


class CheckinWiringTests(unittest.TestCase):
    def test_features_advertise_security_posture(self):
        from vigil_agent import features
        self.assertIn("security_posture", features.FEATURES)

    def test_client_sends_the_key_only_when_present(self):
        from vigil_agent import client
        sent = {}

        class Resp:
            status_code = 200

            def raise_for_status(self):
                pass

            def json(self):
                return {}

        def fake_post(url, json=None, headers=None, timeout=None):
            sent.update(json)
            return Resp()

        class Cfg:
            server_url = "http://s"
            agent_token = "tok"
            mode = "monitor"
            tags = []
            allowlist = []
            allow_reprovision = False
            allow_device_lock = False
            allow_device_wipe = False
            allow_recovery_escrow = False
            allow_local_admin = False
            allow_baseline_enforce = False
            remote_shell_allowed = False
            remote_desktop_allowed = False
            live_docker_allowed = False
            poller = False
            data_dir = Path("/tmp")
            server_public_key = None

        with patch.object(client.requests, "post", fake_post), \
                patch.object(client, "_auth_headers", return_value={}), \
                patch("vigil_agent.verify.pending_next_key", return_value=None):
            client.checkin(Cfg(), [])
            self.assertNotIn("security_posture", sent)
            client.checkin(Cfg(), [], security_posture={"local_admins": {"group": "sudo"}})
            self.assertEqual(sent["security_posture"], {"local_admins": {"group": "sudo"}})


if __name__ == "__main__":
    unittest.main()
