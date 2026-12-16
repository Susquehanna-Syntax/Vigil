"""72.2 (issue #72): the one-file build unpacks its bundle under $TMPDIR at
every start, which dies where /tmp is mounted noexec. The installed unit must
therefore point TMPDIR into a directory under the agent data dir, and the
installer must create that directory at mode 0700."""
import stat
import subprocess
import tempfile
from pathlib import Path

from django.template.loader import render_to_string
from django.test import SimpleTestCase

KEY = "q1Ivm7G1oQ0kq5mH0q2N4u3mXyZ9b8F6c5d4e3f2a1A="
UNIT_START = "cat > /etc/systemd/system/vigil-agent.service << EOF"
BLOCK_START = "  mkdir -p /var/lib/vigil-agent/tmp"
BLOCK_END = "chown root:root /var/lib/vigil-agent/tmp\n  fi"


class InstallTmpdirTests(SimpleTestCase):
    def _script(self):
        return render_to_string("agent_install.sh",
                                {"base_url": "https://vigil.test", "public_key": KEY})

    def test_the_unit_points_tmpdir_into_the_data_dir(self):
        script = self._script()
        unit = script[script.index(UNIT_START) + len(UNIT_START):]
        unit = unit[:unit.index("\nEOF")]
        self.assertIn("Environment=TMPDIR=/var/lib/vigil-agent/tmp", unit)
        self.assertNotRegex(unit, r"Environment=TMPDIR=/tmp")

    def _creation_block(self, script, data_dir):
        start = script.index(BLOCK_START)
        end = script.index(BLOCK_END, start) + len(BLOCK_END)
        return script[start:end].replace("/var/lib/vigil-agent", str(data_dir))

    def test_the_installer_creates_the_unpack_dir_0700(self):
        block = self._creation_block(self._script(), Path("/scratch/data"))
        self.assertIn("chmod 700", block)
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            body = ('chown() { :; }\nRUN_AS=""\n'
                    + self._creation_block(self._script(), data) + "\nexit 0\n")
            for _ in range(2):  # a reinstall re-runs it without complaint
                result = subprocess.run(["bash", "-c", body], capture_output=True,
                                        text=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
            unpack = data / "tmp"
            self.assertTrue(unpack.is_dir())
            self.assertEqual(stat.S_IMODE(unpack.stat().st_mode), 0o700)

    def test_the_unit_is_written_after_the_dir_exists(self):
        # Ordering: PyInstaller fails at once if TMPDIR names a missing dir,
        # so the mkdir/chmod block must precede the unit that points at it.
        script = self._script()
        self.assertLess(script.index(BLOCK_START), script.index(UNIT_START))

    def _owner_for(self, run_as):
        with tempfile.TemporaryDirectory() as tmp:
            body = ('chown() { echo "$1"; }\n'
                    f'RUN_AS="{run_as}"\n'
                    + self._creation_block(self._script(), Path(tmp) / "data"))
            result = subprocess.run(["bash", "-c", body], capture_output=True,
                                    text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_a_root_agent_unpacks_into_a_root_owned_dir(self):
        # A vigil-agent user left by an earlier monitor-mode install must not
        # own the folder a root agent runs its code from.
        self.assertEqual(self._owner_for(""), "root:root")

    def test_a_monitor_agent_owns_its_unpack_dir(self):
        self.assertEqual(self._owner_for("User=vigil-agent"), "vigil-agent:root")
