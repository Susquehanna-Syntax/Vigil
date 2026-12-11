"""The mig.2 runtime report: are we in a container, and is data_dir its own mount?

Every path the probe reads is an argument, so the whole thing runs on fixture
text — no docker, no root, no reliance on the machine running the tests.
"""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

import tempfile
import unittest
from pathlib import Path

from vigil_agent.collector.inventory import (
    collect_inventory,
    data_dir_persistent,
    in_container,
    runtime_report,
)

DATA_DIR = "/var/lib/vigil-agent"

# A container's root, straight off the overlayfs storage driver.
ROOT_OVERLAY = (
    "19 0 0:46 / / rw,relatime master:1 - overlay overlay "
    "rw,lowerdir=/a/l,upperdir=/b/diff,workdir=/b/work\n")

# The same container with the agent's data dir mounted from a block device.
VOLUME = (
    "31 19 253:1 / /var/lib/vigil-agent rw,relatime shared:2 - ext4 "
    "/dev/vdb1 rw,seclabel\n")


def _proc(tmp: Path, cgroup: str | None = None,
          mountinfo: str | None = None) -> Path:
    """A stand-in /proc with only the files a test asked for."""
    proc = tmp / "proc"
    (proc / "1").mkdir(parents=True, exist_ok=True)
    (proc / "self").mkdir(parents=True, exist_ok=True)
    if cgroup is not None:
        (proc / "1" / "cgroup").write_text(cgroup, encoding="utf-8")
    if mountinfo is not None:
        (proc / "self" / "mountinfo").write_text(mountinfo, encoding="utf-8")
    return proc


class ContainerDetection(unittest.TestCase):
    def test_dockerenv_alone_is_enough(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            marker = tmp / "dockerenv"
            marker.touch()
            self.assertTrue(in_container(marker, tmp / "absent-cgroup"))

    def test_cgroup_markers(self):
        for marker_text in (
            "13:memory:/docker/deadbeefcafebabe\n",
            "0::/system.slice/containerd.service\n",
            "0::/kubepods/burstable/pod742c/puid\n",
        ):
            with self.subTest(marker=marker_text):
                with tempfile.TemporaryDirectory() as d:
                    tmp = Path(d)
                    (tmp / "cgroup").write_text(marker_text, encoding="utf-8")
                    self.assertTrue(
                        in_container(tmp / "absent-dockerenv", tmp / "cgroup"))

    def test_a_plain_systemd_host_is_not_a_container(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / "cgroup").write_text("0::/init.scope\n", encoding="utf-8")
            self.assertFalse(
                in_container(tmp / "absent-dockerenv", tmp / "cgroup"))

    def test_an_unreadable_cgroup_is_no_container(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            self.assertFalse(
                in_container(tmp / "absent-dockerenv", tmp / "absent-cgroup"))


class MountInfo(unittest.TestCase):
    def test_root_overlay_is_not_persistent(self):
        self.assertIs(data_dir_persistent(DATA_DIR, ROOT_OVERLAY), False)

    def test_own_mount_is_persistent(self):
        self.assertIs(data_dir_persistent(DATA_DIR, ROOT_OVERLAY + VOLUME),
                      True)

    def test_a_prefix_mount_counts_as_its_own(self):
        parent = VOLUME.replace("/var/lib/vigil-agent", "/var/lib")
        self.assertIs(data_dir_persistent(DATA_DIR, ROOT_OVERLAY + parent),
                      True)

    def test_a_sibling_directory_is_not_a_prefix(self):
        """The mount must end at a path separator, not merely be a string prefix."""
        sibling = VOLUME.replace("/var/lib/vigil-agent", "/var/lib/vigil-agentx")
        self.assertIs(data_dir_persistent(DATA_DIR, ROOT_OVERLAY + sibling),
                      False)

    def test_only_the_root_on_overlay_makes_it_ephemeral(self):
        """The rule is about the container root, so other roots read as persistent."""
        other_root = ROOT_OVERLAY.replace(" - overlay overlay ", " - tmpfs tmpfs ")
        self.assertIs(data_dir_persistent(DATA_DIR, other_root), True)

    def test_optional_fields_before_the_separator(self):
        line = ("19 0 0:46 / / rw,relatime master:1 - overlay overlay rw\n")
        self.assertIs(data_dir_persistent(DATA_DIR, line), False)

    def test_unreadable_mountinfo_is_unknown(self):
        self.assertIsNone(data_dir_persistent(DATA_DIR, ""))

    def test_escapes_in_mount_points_are_understood(self):
        spaced = ("41 19 253:1 / /var/lib/vigil\\040agent rw - ext4 /dev/vdb rw\n")
        self.assertIs(
            data_dir_persistent("/var/lib/vigil agent", ROOT_OVERLAY + spaced),
            True)


class RuntimeReport(unittest.TestCase):
    def test_outside_a_container_the_answer_is_null(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            report = runtime_report(
                DATA_DIR,
                proc_root=_proc(tmp, cgroup="0::/init.scope\n",
                                mountinfo=ROOT_OVERLAY),
                dockerenv=tmp / "absent")
            self.assertEqual(report,
                             {"container": False, "data_dir_persistent": None})

    def test_inside_a_container_on_the_root_overlay(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            dockerenv = tmp / "dockerenv"
            dockerenv.touch()
            report = runtime_report(
                DATA_DIR,
                proc_root=_proc(tmp, mountinfo=ROOT_OVERLAY),
                dockerenv=dockerenv)
            self.assertEqual(report,
                             {"container": True, "data_dir_persistent": False})

    def test_inside_a_container_on_a_volume(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            report = runtime_report(
                DATA_DIR,
                proc_root=_proc(tmp,
                                cgroup="0::/kubepods/pod1/container2\n",
                                mountinfo=ROOT_OVERLAY + VOLUME),
                dockerenv=tmp / "absent")
            self.assertEqual(report,
                             {"container": True, "data_dir_persistent": True})

    def test_a_container_without_a_readable_mountinfo_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            dockerenv = tmp / "dockerenv"
            dockerenv.touch()
            report = runtime_report(DATA_DIR, proc_root=_proc(tmp),
                                    dockerenv=dockerenv)
            self.assertEqual(report,
                             {"container": True, "data_dir_persistent": None})


class InventoryCarriesTheReport(unittest.TestCase):
    """The payload gains the runtime block — and nothing else changes."""

    def test_collect_inventory_includes_a_wellformed_runtime_block(self):
        inv = collect_inventory()
        self.assertIn("runtime", inv)
        runtime = inv["runtime"]
        self.assertEqual(
            set(runtime), {"container", "data_dir_persistent"})
        self.assertIsInstance(runtime["container"], bool)
        self.assertIn(runtime["data_dir_persistent"], (True, False, None))


if __name__ == "__main__":
    unittest.main()
