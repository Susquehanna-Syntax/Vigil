"""One backup run or one restore, from its first question to its last report.

``journal`` remembers on disk what must be put right if the agent stops halfway:
containers it had stopped, a volume it was changing, and what to tell the server.
"""

import base64
import json
import logging
import time
from pathlib import Path

import requests
from nacl.exceptions import CryptoError
from nacl.public import SealedBox

from .. import client
from ..agentkey import load_or_create
from ..verify import _write_private
from . import archive, engine

logger = logging.getLogger("vigil.volumes")

JOURNAL = "volume_job.json"
_URLS_AT_ONCE = 4


class Refused(RuntimeError):
    """The server no longer wants this: it was cancelled, or given up on."""


class Server:
    """What the server is asked and told about one backup or restore."""

    def __init__(self, config, kind: str, item: str):
        self._config, self._path = config, f"/api/v1/agent/{kind}/{item}/"
        self._urls: dict[int, str] = {}

    def post(self, what: str, body: dict) -> dict:
        url = f"{self._config.server_url.rstrip('/')}{self._path}{what}/"
        for attempt in range(1, 7):
            try:
                # The server first has the storage put the parts together.
                resp = client._post(self._config, url, body, timeout=(10, 300))
                if resp.status_code == 200:
                    return resp.json()
                if resp.status_code < 500 and resp.status_code not in (408, 429):
                    raise Refused(f"the server answered {resp.status_code}")
                problem = str(resp.status_code)
            except requests.RequestException as exc:
                problem = type(exc).__name__
            logger.warning("%s was not answered (try %d): %s", what, attempt, problem)
            if attempt < 6:
                time.sleep(10 * attempt)
        raise RuntimeError(f"the server did not answer: {problem}")

    def part_url(self, number: int, fresh: bool = False) -> str:
        if fresh or number not in self._urls:
            got = self.post("parts", {"from_part": number, "count": _URLS_AT_ONCE})
            self._urls = {int(part["part"]): str(part["url"]) for part in got["parts"]}
        return self._urls[number]

    def source_url(self) -> str:
        return str(self.post("source", {})["url"])

    def finish(self, **result) -> None:
        self.post("finish", result)


def _key(config, sealed: str) -> bytes:
    """The key of one backup. The task is not secret, so it is encrypted to this agent."""
    own = load_or_create(Path(config.data_dir)).to_curve25519_private_key()
    try:
        key = base64.b64decode(SealedBox(own).decrypt(base64.b64decode(sealed)))
    except (CryptoError, ValueError) as exc:
        raise RuntimeError("the backup's key was not encrypted to this agent") from exc
    if len(key) != 32:
        raise RuntimeError("the backup's key has the wrong length")
    return key


# ── Backing up ───────────────────────────────────────────────────────────────


def back_up(config, job: dict) -> None:
    servers = {spec["id"]: Server(config, "volume-backups", spec["id"])
               for spec in job["backups"]}
    # Before anything is stopped: does the server still want this run?
    for server in servers.values():
        server.part_url(1)
    results = {spec["id"]: {"error": "the backup did not run"} for spec in job["backups"]}
    warning = ""
    journal(config, backups=list(servers))
    try:
        if job["pre_hook"]:
            engine.run_hook(job["project"], job["pre_hook"])
        names = engine.stack_volumes(job["project"])
        stopped = engine.running(job["project"]) if job["stop_services"] else []
        journal(config, backups=list(servers), containers=stopped)
        try:
            engine.stop(stopped)
            for spec in job["backups"]:
                results[spec["id"]] = _one_backup(config, job, spec, names, servers[spec["id"]])
        finally:
            warning = engine.start(stopped)
        if job["post_hook"]:
            engine.run_hook(job["project"], job["post_hook"])
    except Exception as exc:  # noqa: BLE001 — every backup gets an answer
        logger.exception("volume backup of %s", job["project"])
        warning = "; ".join(filter(None, (warning, str(exc))))
    for item, result in results.items():
        if "error" in result:
            result = {"error": "; ".join(filter(None, (result["error"], warning)))[:1000]}
        elif warning:
            result = {**result, "warning": warning[:500]}
        try:
            servers[item].finish(**result)
        except RuntimeError as exc:
            logger.warning("could not report volume backup %s: %s", item, exc)
    journal(config)


def _one_backup(config, job, spec, names, server) -> dict:
    volume = names.get(spec["volume"])
    if volume is None:
        return {"error": f"the stack has no volume {spec['volume']} on this host"}
    try:
        with engine.reader(job["helper_image"], volume) as helper:
            def blocks():
                yield from archive.gzipped(helper.stdout.read)
                helper.finish()     # a tar that failed must not become a backup

            return archive.upload(archive.sealed(blocks(), _key(config, spec["key"])),
                                  server.part_url)
    except Exception as exc:  # noqa: BLE001 — the other volumes still get their turn
        logger.exception("volume backup of %s", volume)
        return {"error": str(exc)[:500]}


# ── Restoring ────────────────────────────────────────────────────────────────


def restore(config, job: dict) -> None:
    """Into a new volume first, always. The one in use is only touched once the whole
    backup has been read, checked and unpacked."""
    server = Server(config, "volume-restores", job["id"])
    journal(config, restore=job["id"])
    made = ""
    warning = ""
    try:
        volume = engine.stack_volumes(job["project"]).get(job["volume"])
        if job["in_place"] and volume is None:
            raise RuntimeError(f"the stack has no volume {job['volume']} on this host")
        if engine.volume_exists(job["target"]):
            raise RuntimeError(f"there already is a volume {job['target']}")
        source = archive.Download(server.source_url)
        engine.create_volume(job["target"])
        made = job["target"]
        journal(config, restore=job["id"], temporary=made)
        _unpack(config, job, source, made)
        if job["in_place"]:
            warning = _put_in_place(config, job, made, volume)
        else:
            made = ""       # it is what was asked for
        result = {"volume": volume if job["in_place"] else job["target"]}
        if warning:
            result["warning"] = warning[:500]
    except Exception as exc:  # noqa: BLE001 — the technician gets the reason
        logger.exception("restore of %s", job["volume"])
        result = {"error": str(exc)[:500]}
    finally:
        if made:
            _drop(made)
    try:
        server.finish(**result)
    except RuntimeError as exc:
        logger.warning("could not report volume restore %s: %s", job["id"], exc)
    journal(config)


def _unpack(config, job, source, volume: str) -> None:
    first = b""
    try:
        with engine.writer(job["helper_image"], volume) as helper:
            try:
                for block in archive.gunzipped(
                        archive.unsealed(source.read, _key(config, job["key"]))):
                    first += block[:512 - len(first)]
                    helper.stdin.write(block)
            except BrokenPipeError:
                pass        # it stopped reading: finish() has its reason
            helper.finish()
    finally:
        source.close()
    if source.sha256 != job["sha256"]:
        raise RuntimeError("the backup is not the file that was stored")
    engine.set_root(job["helper_image"], volume, first)


def _put_in_place(config, job, source: str, target: str) -> str:
    stopped = engine.running(job["project"], target)
    journal(config, restore=job["id"], temporary=source, containers=stopped,
            swap=[job["helper_image"], target])
    warning = ""
    try:
        engine.stop(stopped)
        engine.swap(job["helper_image"], source, target)
    finally:
        warning = engine.start(stopped)
    return warning


def _drop(volume: str) -> None:
    try:
        engine.remove_volume(volume)
    except Exception as exc:  # noqa: BLE001 — it is in the way, not harmful
        logger.warning("could not remove the volume %s: %s", volume, exc)


# ── After a crash ────────────────────────────────────────────────────────────


def journal(config, **state) -> None:
    path = Path(config.data_dir) / JOURNAL
    if state:
        _write_private(path, json.dumps(state))
    else:
        path.unlink(missing_ok=True)


def put_right(config) -> None:
    """What a job the agent did not live to finish left behind."""
    try:
        state = json.loads((Path(config.data_dir) / JOURNAL).read_text())
    except FileNotFoundError:
        return
    except (OSError, ValueError):
        logger.exception("the record of an unfinished volume job cannot be read")
        return
    logger.warning("the agent stopped during a volume job: cleaning up after it")
    warning = ""
    if state.get("swap"):
        try:
            engine.undo_swap(*state["swap"])
        except Exception as exc:  # noqa: BLE001 — the containers must start all the same
            logger.exception("could not undo a restore that was not finished")
            warning = f"the volume may be half restored: {exc}"
    warning = "; ".join(filter(None, (warning, engine.start(state.get("containers") or []))))
    if state.get("temporary"):
        _drop(state["temporary"])
    if state.get("folder"):
        from . import folders

        folders.drop(state["folder"])
    error = "; ".join(filter(None, ("the agent stopped before this was done", warning)))
    items = [("volume-backups", item) for item in state.get("backups") or []]
    items += [("volume-restores", state["restore"])] if state.get("restore") else []
    for kind, item in items:
        try:
            Server(config, kind, item).finish(error=error[:1000])
        except RuntimeError as exc:
            logger.warning("could not report %s %s: %s", kind, item, exc)
    journal(config)
