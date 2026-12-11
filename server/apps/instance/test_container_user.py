"""The server image runs as uid 1000, not root (issue #69).

Nothing here can be executed by a test — the proof is in the shipped files, so
these read them as source: the Dockerfile's USER line and its build-time
ownership, the entrypoint's lack of any root branch, and the `volume-init`
service that fixes volumes an older, root-running release left behind.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import yaml
from django.conf import settings
from django.test import SimpleTestCase

SERVER = Path(settings.BASE_DIR)
DOCKERFILE = SERVER / "Dockerfile"
ENTRYPOINT = SERVER / "entrypoint.sh"
COMPOSE = SERVER.parent / "docker-compose.yml"

#: The directories the app writes at runtime; the image must own them as
#: vigil, and volume-init must fix them on upgraded installs.
WRITABLE_PATHS = [
    "/app/media",
    "/var/lib/vigil/images",
    "/var/lib/vigil/backups",
    "/app/staticfiles",
]

APP_SERVICES = ("web", "celery-worker", "celery-beat", "link")


def _instructions(dockerfile_text: str) -> list[str]:
    """Top-level Dockerfile instruction keywords, in order.

    Continuation lines (the backslash at the end of a RUN) and comments do not
    start an instruction.
    """
    instrs: list[str] = []
    pending = False
    for raw in dockerfile_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#") and not pending:
            continue
        if pending:
            pending = line.endswith("\\")
            continue
        keyword = line.split(None, 1)[0]
        pending = line.endswith("\\")
        instrs.append(keyword.upper())
    return instrs


class DockerfileUserTests(SimpleTestCase):
    def setUp(self):
        self.text = DOCKERFILE.read_text()
        self.instrs = _instructions(self.text)

    def test_the_vigil_user_still_exists_at_uid_1000(self):
        self.assertIn("--uid 1000", self.text)
        self.assertIn("--gid 1000", self.text)

    def test_the_image_switches_to_vigil(self):
        user_lines = [
            line.strip()
            for line in self.text.splitlines()
            if line.strip().upper().startswith("USER ")
        ]
        self.assertEqual(user_lines, ["USER vigil"])

    def test_user_comes_after_the_last_run_and_before_the_entrypoint(self):
        # After the last RUN: the ownership it needs is set by build steps.
        # Before ENTRYPOINT: the entrypoint itself must run as vigil.
        self.assertIn("RUN", self.instrs)
        self.assertIn("ENTRYPOINT", self.instrs)
        self.assertIn("USER", self.instrs)
        self.assertGreater(
            self.instrs.index("USER"),
            len(self.instrs) - 1 - self.instrs[::-1].index("RUN"),
        )
        self.assertLess(self.instrs.index("USER"), self.instrs.index("ENTRYPOINT"))

    def test_gosu_is_gone(self):
        """The entrypoint no longer drops privileges, so the image has no
        reason to carry the binary — it was root's tool for leaving root."""
        self.assertNotIn("gosu", self.text)

    def test_writable_dirs_are_created_and_owned_at_build_time(self):
        """A fresh named volume inherits the ownership of the image directory
        it first mounts, so the build must create and chown them — an upgrade
        path exists too (volume-init), but a new install must not need it."""
        blocks = [
            b
            for b in self.text.split("\nRUN ")
            if "chown -R vigil:vigil" in b.split("\n\n")[0]
        ]
        self.assertTrue(blocks, "no build-time chown of the writable dirs")
        block = blocks[0].split("\n\n")[0]
        self.assertIn("mkdir -p", block)
        for path in WRITABLE_PATHS:
            self.assertIn(path, block)
        # The bundled agent binaries must stay root-owned: read-only to the
        # app, so a webshell cannot swap what every host downloads.
        self.assertNotIn("agent_dist", block)


class EntrypointTests(SimpleTestCase):
    def setUp(self):
        self.text = ENTRYPOINT.read_text()

    def test_no_gosu_and_no_run_as_root_escape_hatch(self):
        self.assertNotIn("gosu", self.text)
        self.assertNotIn("VIGIL_RUN_AS_ROOT", self.text)

    def test_root_is_refused_not_dropped_from(self):
        """There is no privilege drop left to do: a root invocation is a
        misconfiguration (or an image swap), and the entrypoint says so."""
        self.assertIn("id -u", self.text)
        self.assertRegex(self.text, r"(?m)^\s*exit 1\s*(#.*)?$")
        self.assertIn("volume-init", self.text)

    def test_no_chown_loop_remains(self):
        """The word may appear only in the comment that says volume-init does
        the job now — there is no chown left to execute as vigil."""
        code = [
            line for line in self.text.splitlines() if not line.lstrip().startswith("#")
        ]
        self.assertNotIn("chown", "\n".join(code))

    def test_the_script_is_syntactically_valid_sh(self):
        result = subprocess.run(
            ["sh", "-n", str(ENTRYPOINT)], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class ComposeVolumeInitTests(SimpleTestCase):
    def setUp(self):
        self.compose = yaml.safe_load(COMPOSE.read_text())
        self.services = self.compose["services"]

    def test_volume_init_runs_as_root_and_stays_down(self):
        init = self.services["volume-init"]
        self.assertEqual(init["user"], "0:0")
        self.assertEqual(init["restart"], "no")
        self.assertEqual(init["entrypoint"], ["sh", "-c"])

    def test_volume_init_fixes_the_app_ownership(self):
        command = (
            " ".join(self.services["volume-init"]["command"])
            if isinstance(self.services["volume-init"]["command"], list)
            else self.services["volume-init"]["command"]
        )
        self.assertIn("chown -R 1000:1000", command)
        for path in WRITABLE_PATHS:
            self.assertIn(path, command)
        self.assertIn("/app/secrets", command)
        # bootsecrets.ensure() chmods the secrets dir 0711 so the database
        # user and the app user can reach their files through it; volume-init
        # must set the same mode on a root-owned upgrade volume.
        self.assertIn("chmod 711 /app/secrets", command)

    def test_volume_init_mounts_every_volume_the_app_writes(self):
        mounts = self.services["volume-init"]["volumes"]
        named = [m.split(":")[0] for m in mounts]
        for volume in ("media", "images", "backups", "secrets", "rdp-recordings"):
            self.assertIn(volume, named)
        self.assertIn("rdp-recordings:/app/media/recordings/rdp", mounts)

    def test_app_services_wait_for_volume_init(self):
        for name in APP_SERVICES:
            depends = self.services[name]["depends_on"]
            self.assertIn("volume-init", depends, name)
            self.assertEqual(
                depends["volume-init"]["condition"],
                "service_completed_successfully",
                name,
            )

    def test_secrets_service_waits_for_volume_init_too(self):
        """It creates files in the secrets volume, so a root-owned volume from
        an upgrade has to be fixed before it boots — and it stays root, so its
        chown of the generated secrets to uid 1000 keeps working."""
        depends = self.services["secrets"]["depends_on"]
        self.assertIn("volume-init", depends)
        self.assertEqual(
            depends["volume-init"]["condition"], "service_completed_successfully"
        )
        self.assertEqual(self.services["secrets"]["user"], "0:0")

    def test_only_the_database_and_redis_stay_untouched(self):
        for name in ("db", "redis"):
            self.assertNotIn("user", self.services[name])
