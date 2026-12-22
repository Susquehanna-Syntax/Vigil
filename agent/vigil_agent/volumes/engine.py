"""The work on volumes and containers.

Volumes are read and written through a helper container that has no network, no
writable disk of its own and only the rights tar needs. Its image is pinned by digest.
"""

import json
import logging
import subprocess
import tarfile
import tempfile
import uuid

from .. import executor as ex
from ..engine import EngineError
from ..procenv import clean_env

logger = logging.getLogger("vigil.volumes")

_PROJECT, _SERVICE = "com.docker.compose.project", "com.docker.compose.service"
_VOLUME = "com.docker.compose.volume"
_SAFE = ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
         "--security-opt=label=disable")
_READ = ("--cap-add=DAC_OVERRIDE",)
_WRITE = ("--cap-add=DAC_OVERRIDE", "--cap-add=CHOWN", "--cap-add=FOWNER", "--cap-add=FSETID")

#: Replace what is in /to with what is in /from. The old content steps aside inside
#: the volume, which is a rename, and comes back if the copy fails (a full disk).
#: Run again after a crash it first undoes what was left half done: ".vigil-moving"
#: means the old content was still being moved, so nothing new is there yet;
#: ".vigil-before" means all of it had been, so the rest is new.
SWAP = """
cd /to || exit 1
back() { find "$1" -mindepth 1 -maxdepth 1 -exec mv {} . \\; && rmdir "$1"; }
new_out() { find . -mindepth 1 -maxdepth 1 ! -name .vigil-before -exec rm -rf {} +; }
if [ -d .vigil-moving ]; then back .vigil-moving || exit 1; fi
if [ -d .vigil-before ]; then new_out; back .vigil-before || exit 1; fi
[ "$1" = swap ] || exit 0
mkdir .vigil-moving || exit 1
find . -mindepth 1 -maxdepth 1 ! -name .vigil-moving -exec mv {} .vigil-moving/ \\;
if [ -n "$(find . -mindepth 1 -maxdepth 1 ! -name .vigil-moving)" ]; then
  back .vigil-moving; echo "could not move the old files aside" >&2; exit 1
fi
mv .vigil-moving .vigil-before || exit 1
if cp -a /from/. . && chown "$(stat -c %u:%g /from)" . && chmod "$(stat -c %a /from)" .; then
  rm -rf .vigil-before
else
  new_out; back .vigil-before; exit 1
fi
"""


def cli() -> str:
    return ex._compose_cmd()[0]


def _env() -> dict:
    return clean_env(ex._compose_env())


def _filter(**filters) -> dict:
    return {"filters": json.dumps(filters)}


# ── Volumes ──────────────────────────────────────────────────────────────────


def stack_volumes(project: str) -> dict[str, str]:
    """The stack's own volumes: their name in the compose file, and on this host."""
    found = ex._engine().get("/volumes", query=_filter(label=[f"{_PROJECT}={project}"])) or {}
    return {vol["Labels"][_VOLUME]: vol["Name"] for vol in found.get("Volumes") or []
            if (vol.get("Labels") or {}).get(_VOLUME)}


def volume_exists(name: str) -> bool:
    try:
        ex._engine().get(f"/volumes/{name}")
    except EngineError as exc:
        if exc.status == 404:
            return False
        raise
    return True


def create_volume(name: str) -> None:
    ex._engine().post("/volumes/create", body={"Name": name, "Labels": {"vigil.restore": "1"}})


def remove_volume(name: str) -> None:
    ex._engine().delete(f"/volumes/{name}", ok=(204, 404))


# ── Containers ───────────────────────────────────────────────────────────────


def running(project: str, volume: str = "") -> list[str]:
    """The running containers of the stack, and any other that uses *volume*."""
    asked = [{"label": [f"{_PROJECT}={project}"]}] + ([{"volume": [volume]}] if volume else [])
    ids = [c["Id"] for filters in asked
           for c in ex._engine().get("/containers/json", query=_filter(**filters)) or []]
    return list(dict.fromkeys(ids))


def stop(ids) -> None:
    for cid in ids:
        ex._engine().post(f"/containers/{cid}/stop", ok=(204, 304, 404), query={"t": "30"},
                          timeout=60)


def start(ids) -> str:
    """Start them all, whatever happens to one. What went wrong, or ""."""
    problems = []
    for cid in ids:
        try:
            ex._engine().post(f"/containers/{cid}/start", ok=(204, 304), timeout=60)
        except Exception as exc:  # noqa: BLE001 — the others must still start
            problems.append(str(exc))
    return "; ".join(problems)


def run_hook(project: str, hook: dict) -> None:
    """One command inside one service. No shell: the arguments are what runs."""
    found = ex._engine().get("/containers/json", query=_filter(
        label=[f"{_PROJECT}={project}", f"{_SERVICE}={hook['service']}"])) or []
    if not found:
        raise RuntimeError(f"the service {hook['service']} is not running")
    done = subprocess.run([cli(), "exec", found[0]["Id"], *hook["argv"]], env=_env(),
                          capture_output=True, text=True, timeout=3600)
    if done.returncode:
        raise RuntimeError(f"the command in {hook['service']} ended with {done.returncode}: "
                           f"{(done.stderr or done.stdout).strip()[-300:]}")


# ── The helper container ─────────────────────────────────────────────────────


class Helper:
    """One run of the helper image. Leaving the block early removes the container."""

    def __init__(self, image: str, mounts: list[str], rights, program: str, *args: str,
                 stdin=None, stdout=subprocess.DEVNULL):
        self.name = f"vigil-volume-{uuid.uuid4().hex[:12]}"
        argv = [cli(), "run", "--rm", "--name", self.name, *_SAFE, *rights]
        argv += ["-i"] if stdin else []
        for mount in mounts:
            argv += ["-v", mount]
        self._errors = tempfile.TemporaryFile()
        self._process = subprocess.Popen(
            [*argv, "--entrypoint", program, image, *args], env=_env(),
            stdin=stdin or subprocess.DEVNULL, stdout=stdout, stderr=self._errors)
        self.stdin, self.stdout = self._process.stdin, self._process.stdout
        self._finished = False

    def __enter__(self):
        return self

    def finish(self) -> None:
        """Wait for it. Raises RuntimeError with its own words when it failed."""
        if self.stdin:
            self.stdin.close()
        code = self._process.wait()
        self._finished = True
        if code:
            self._errors.seek(0)
            said = self._errors.read()[-300:].decode("utf-8", "replace").strip()
            raise RuntimeError(f"reading or writing the volume failed ({code}): {said}")

    def __exit__(self, *exc):
        if not self._finished:
            self._process.kill()
            # The container outlives the command that started it.
            subprocess.run([cli(), "rm", "-f", self.name], env=_env(), capture_output=True,
                           timeout=60)
            self._process.wait()
        for stream in (self.stdin, self.stdout, self._errors):
            if stream:
                try:
                    stream.close()
                except BrokenPipeError:
                    logger.debug("%s stopped reading", self.name)


def reader(image: str, volume: str) -> Helper:
    return Helper(image, [f"{volume}:/data:ro"], _READ, "tar", "--numeric-owner", "-C", "/data",
                  "-cf", "-", ".", stdout=subprocess.PIPE)


def writer(image: str, volume: str) -> Helper:
    return Helper(image, [f"{volume}:/data"], _WRITE, "tar", "--numeric-owner", "-C", "/data",
                  "-xf", "-", stdin=subprocess.PIPE)


def set_root(image: str, volume: str, entry: bytes) -> None:
    """Give the volume's top folder the owner and mode it had, from the archive's
    first entry. busybox's tar leaves a folder that exists as it is, and a database
    does not start in a folder that is not its own."""
    root = tarfile.TarInfo.frombuf(entry, "utf-8", "replace")
    if root.name not in (".", "./"):
        raise RuntimeError("the backup does not start with the volume's top folder")
    with Helper(image, [f"{volume}:/data"], _WRITE, "sh", "-c",
                'chown "$1" /data && chmod "$2" /data', "sh",
                f"{root.uid}:{root.gid}", f"{root.mode & 0o7777:o}") as helper:
        helper.finish()


def swap(image: str, source: str, target: str) -> None:
    with Helper(image, [f"{source}:/from:ro", f"{target}:/to"], _WRITE,
                "sh", "-c", SWAP, "sh", "swap") as helper:
        helper.finish()


def undo_swap(image: str, target: str) -> None:
    """After a crash: wait for a helper that may still be at it, then undo a swap that
    was not finished."""
    left = ex._engine().get("/containers/json", query=_filter(volume=[target],
                                                             name=["^/?vigil-volume-"])) or []
    for container in left:
        ex._engine().post(f"/containers/{container['Id']}/wait", ok=(200, 404), timeout=3600)
    with Helper(image, [f"{target}:/to"], _WRITE, "sh", "-c", SWAP, "sh", "undo") as helper:
        helper.finish()
