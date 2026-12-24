"""The live Docker channel (dx.1): what a ``docker`` session does when it is asked.

The Containers page asks for a container list and gets it in well under a second
instead of waiting for the next check-in's snapshot. The browser never talks to
this agent: every frame arrives over the session WebSocket the server opened with
a signed ticket, and this module decides what happens next — under two authorities
that deliberately do not trust each other to agree on anything.

The **ticket** (checked in ``sessions.py``, before a session like this exists) is
what authorises a *read*. It is signed by the pinned server key and bound to this
agent's token fingerprint, so nothing between the server and here can invent one.

A **mutation**, or a reveal of a container's environment values, needs more,
because a ticket is minted once when a human opens the page and then lives as long
as the session does — up to eight hours. Whoever holds a session could otherwise
restart production containers at leisure without asking anyone again. So each of
those carries its own ``auth`` block: a signature the server made over *that one
operation*, seconds earlier, after it had checked the operator's role and logged
the intent. It covers the op, its arguments, this session's id, this agent, a
timestamp and a nonce — so a captured auth cannot be pointed at another operation,
another container, another session, or another moment:

    json.dumps({"sid", "agent", "op", "args", "ts", "nonce", "v": 1}, sort_keys=True)

Nothing here is a new capability. A mutating op runs the *same* function the task
path runs and passes the same local gates first — this agent's mode, and its
action allowlist (``config.task_allowed``). A live channel that could do what a
task could not would make every allowlist in agent.yml decorative.

Frames are JSON objects, one per text message: ``{"id", "op", …}`` in;
``{"id", "ok": true, "data"}`` or ``{"id", "ok": false, "error"}`` out; a stream
answers with its ``stream`` id and then pushes ``{"stream", "event"}`` until
``{"op": "cancel", "stream": id}``. A frame this module does not own — a shell's
``out``, a ``resize`` — is left alone rather than failed.
"""

from __future__ import annotations

import base64
import itertools
import json
import logging
import queue
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from nacl.exceptions import BadSignatureError

# executor first: it imports the action modules at its end, and importing
# actions.containers first would find executor half-initialised.
from . import executor
from .actions.containers import _COMPOSE_PROJECT_LABEL, _lifecycle
from .config import AgentConfig
from .executor import ActionOutput
from .verify import agent_fingerprint

logger = logging.getLogger("vigil.docker")

#: At most this many follow streams per session: each is a thread and an open
#: engine socket. A page with several panels open needs five, and everyone
#: looking at this host shares the one session; the server holds each to eight.
MAX_STREAMS = 32

#: How many containers one fleet ``stats`` round samples at a time: a host with a
#: hundred containers must not open a hundred engine sockets at once.
STATS_WORKERS = 4

#: An ``auth`` this far from now is refused. Generous about the clock skew between
#: two machines an operator calls "the same rack", short enough that a signature
#: copied off the wire is worthless inside a minute.
AUTH_WINDOW_SECONDS = 60

#: A follow stream sends at most this many bytes of log per second, counting what
#: it puts on the wire — so the cap bounds what the session costs whoever reads
#: it, which is what a cap on a socket is for. Below it an operator watching a
#: chatty container sees every line as it appears; above it the agent would be
#: pushing a build's entire output at a browser that cannot read faster than a
#: human types, holding up the events that would show that container dying.
LOG_BYTES_PER_SECOND = 1024 * 1024

#: What replaces an environment value the operator has not been shown to be
#: allowed to read. Three characters of the same width whatever hides.
MASKED = "•••"

#: The engine objects the Containers page draws, and what ``inspect`` and the
#: event filter will accept.
KINDS = ("container", "image", "volume", "network")

#: The longest tail one ``logs`` request will fetch. A follow stream continues
#: past it on its own; more than this belongs in a file, not a browser tab.
MAX_TAIL = 5000

#: How long the engine may take to answer, or to finish something it began to
#: write. A quiet container is normal and has no limit: a follow loop only looks
#: up every ``DockerLive.poll_seconds`` to see whether it should have stopped.
READ_TIMEOUT = 30.0

#: An engine name or id. It reaches the engine as a URL path segment, so it may
#: not carry whitespace, and only an image reference may carry "/" (registry
#: and repository paths); "." and ".." segments are refused outright so a name
#: can never walk the URL to another engine endpoint.
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,255}$")
_IMAGE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,255}$")

#: Ops answered with one reply.
READ_OPS = ("list", "inspect", "logs", "images", "volumes", "networks", "df")

#: Ops answered with a stream id first and events after.
STREAM_OPS = ("events", "stats")


class Refused(Exception):
    """Why an op will not be run, in words the operator should see."""


class WrongType(TypeError):
    """Something that is not a request at all. A ``TypeError`` so a caller's own
    bug looks like one rather than like a refusal the operator has to be told
    about; caught by the same handler as ``Refused`` and reported as an error."""


class EngineFault(Exception):
    """The engine answered something it should not have. Distinct from ``Refused``
    because a refusal is the requester's and this one is nobody the browser asked
    about — and because logging one loudly is how a broken host gets noticed."""


# ---------------------------------------------------------------------------
# Privileged ops: what each one runs, and what gates it
# ---------------------------------------------------------------------------

#: Every op that changes something, mapped to the *task* action whose function it
#: runs — which is also the name its allowlist entry goes by. One name on both
#: sides is what makes a single agent.yml mean one set of permissions whichever
#: path an action arrived by.
MUTATIONS = {
    "start": "start_container",
    "stop": "stop_container",
    "restart": "restart_container",
    "update": "update_container",
    "recreate": "recreate_container",
    "pull": "pull_image",
    "remove": "remove_container",
    "remove_image": "image_remove",
    "remove_volume": "volume_remove",
    "remove_network": "network_remove",
    "prune": None,       # which of the three prune actions is the kind's business
    "compose_up": "docker_compose_up",
    "compose_down": "docker_compose_down",
    # No task action of their own — one engine verb each, run through the same
    # lifecycle helper the actions above use. Gated by what they leave behind:
    # kill and pause leave the container not running (a stop), unpause brings
    # it back (a start).
    "kill": "stop_container",
    "pause": "stop_container",
    "unpause": "start_container",
}

#: Revealing environment values is its own privilege and gets its own signature.
#: Not an allowlist action because nothing runs: it is a decision about how much
#: of one container's configuration one particular human may read.
REVEAL = "reveal_env"

#: The engine verbs with no task action behind them, and the verb each is.
_VERB_ONLY = {"kill": "kill", "pause": "pause", "unpause": "unpause"}

#: ``prune`` says what to prune the way the page names it; the actions are per-kind.
_PRUNE_ACTION = {"images": "image_prune", "volumes": "volume_prune",
                 "networks": "network_prune", "build_cache": "build_cache_prune"}


def _action_for(op: str, args: dict) -> str:
    """The task action *op* runs, which is the name its allowlist entry goes by."""
    if op != "prune":
        action = MUTATIONS.get(op)
        if action is None:
            raise Refused(f"unknown op {op!r}")
        return action
    kind = str(args.get("kind") or "")
    action = _PRUNE_ACTION.get(kind)
    if action is None:
        raise Refused(f"prune needs one of {'/'.join(sorted(_PRUNE_ACTION))}, "
                      f"got {kind!r}")
    return action


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def auth_payload(sid: str, agent_token: str, op: str, args: dict, ts: int,
                 nonce) -> bytes:
    """The exact bytes a server signature covers — and so the exact bytes this
    agent re-derives to check one. ``v`` is in the payload and not an argument
    because it identifies the payload itself."""
    return json.dumps({"sid": sid, "agent": agent_fingerprint(agent_token),
                       "op": op, "args": args, "ts": ts, "nonce": nonce, "v": 1},
                      sort_keys=True).encode()


class _Nonces:
    """Replay guard for one session's lifetime.

    An auth is worth 60 seconds and lives no longer than the session that spent
    it, so nothing here has to survive a restart — or outlive the socket."""

    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def use(self, nonce) -> bool:
        """False when this nonce is not one, or has been spent before."""
        if not isinstance(nonce, str) or not nonce:
            return False
        with self._lock:
            if nonce in self._seen:
                return False
            self._seen.add(nonce)
            return True


# ---------------------------------------------------------------------------
# Engine reads, shaped for a page rather than for docker
# ---------------------------------------------------------------------------

def _ref(value, label: str = "reference", *, image: bool = False) -> str:
    ref = str(value or "")
    pattern = _IMAGE_REF if image else _REF
    if not pattern.fullmatch(ref) or any(part in ("", ".", "..") for part in ref.split("/")):
        raise Refused(f"{label} {ref!r} is not usable")
    return ref


def _health_of(spec: dict) -> str:
    """The verdict a HEALTHCHECK declared, which the summary carries only as a
    suffix of ``Status`` and the list endpoint does not carry at all."""
    health = (spec.get("State") or {}).get("Health") or {}
    return str(health.get("Status") or "")


def _summary(row: dict) -> dict:
    """One ``/containers/json`` entry. Nothing here asks the engine again, which
    is what lets a host with two hundred containers answer in one round trip."""
    names = row.get("Names") or []
    name = str(names[0]).lstrip("/") if names else str(row.get("Id") or "")[:12]
    labels = {str(k): str(v) for k, v in (row.get("Labels") or {}).items()}
    ports = []
    for port in row.get("Ports") or []:
        if not isinstance(port, dict):
            continue
        entry = {"private": port.get("PrivatePort"), "type": port.get("Type", "tcp")}
        if port.get("PublicPort"):
            entry["public"] = port.get("PublicPort")
        ports.append(entry)
    status = str(row.get("Status") or "")
    health = ""
    if "(" in status and status.endswith(")"):
        health = status[status.rindex("(") + 1:-1]
    return {
        "id": str(row.get("Id") or "")[:64],
        "name": name,
        "image": str(row.get("Image") or ""),
        "state": str(row.get("State") or "").lower(),
        "status": status,
        "health": health,
        "created": row.get("Created"),
        "ports": ports,
        "labels": labels,
        "stack": labels.get(_COMPOSE_PROJECT_LABEL, ""),
        "service": labels.get("com.docker.compose.service", ""),
    }


def _env_list(spec: dict, *, reveal: bool) -> list[dict]:
    """A container's environment as ``[{name, value}]`` — the values masked unless
    *reveal*, which the caller has proved was signed for."""
    out = []
    for entry in (spec.get("Config") or {}).get("Env") or []:
        name, _, value = str(entry).partition("=")
        out.append({"name": name, "value": value if reveal else MASKED})
    return out


def _masked_spec(spec: dict) -> dict:
    """*spec* with every environment value replaced by MASKED. The engine puts
    them under Config.Env (and ContainerConfig.Env on older image inspects)."""
    out = dict(spec)
    for key in ("Config", "ContainerConfig"):
        section = out.get(key)
        if isinstance(section, dict) and isinstance(section.get("Env"), list):
            out[key] = {**section, "Env": [f"{str(e).partition('=')[0]}={MASKED}"
                                           for e in section["Env"]]}
    return out


def _inspect_reply(kind: str, spec: dict, *, reveal: bool) -> dict:
    """The fields a detail panel leads with, plus the engine's own object under
    ``spec`` — because a panel shows things no summary should enumerate first."""
    labels = {str(k): str(v) for k, v in ((spec.get("Config") or {}).get("Labels")
                                          or spec.get("Labels") or {}).items()}
    return {
        "kind": kind,
        "id": str(spec.get("Id") or "")[:64],
        "name": str(spec.get("Name") or "").lstrip("/"),
        "created": spec.get("Created"),
        "labels": labels,
        "stack": labels.get(_COMPOSE_PROJECT_LABEL, ""),
        "service": labels.get("com.docker.compose.service", ""),
        "state": str((spec.get("State") or {}).get("Status") or ""),
        "health": _health_of(spec),
        "image": str((spec.get("Config") or {}).get("Image") or ""),
        # Only a container has an environment to protect, so only a container is
        # asked whether the values may be shown.
        "env": _env_list(spec, reveal=reveal) if kind == "container" else [],
        "restart_policy": str(((spec.get("HostConfig") or {})
                               .get("RestartPolicy") or {}).get("Name") or ""),
        "ports": (spec.get("NetworkSettings") or {}).get("Ports") or {},
        "mounts": spec.get("Mounts") or [],
        "spec": spec if reveal else _masked_spec(spec),
    }


def _tail(value) -> int:
    """The requested tail. Over the cap is refused rather than quietly rounded
    down: whoever asked named a number and would notice a smaller answer."""
    if value in (None, ""):
        return MAX_TAIL
    try:
        tail = int(value)
    except (TypeError, ValueError):
        raise Refused("tail must be a number") from None
    if not 1 <= tail <= MAX_TAIL:
        raise Refused(f"tail must be between 1 and {MAX_TAIL}")
    return tail


_BUILTIN_NETWORKS = frozenset({"bridge", "host", "none", "podman"})


def _container_name(row: dict) -> str:
    names = row.get("Names") or []
    if names:
        return str(names[0]).lstrip("/")
    return str(row.get("Name") or "").lstrip("/") or str(row.get("Id") or "")[:12]


def _created(value):
    """Docker's unix timestamp as the ISO value the dashboard's timeAgo expects."""
    if value in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)


def _image_keys(value) -> set[str]:
    """The forms in which a container can name an image."""
    text = str(value or "")
    if not text:
        return set()
    keys = {text}
    if text.startswith("sha256:"):
        hex_id = text[7:]
        keys.update((hex_id, hex_id[:12]))
    return keys


def _add_usage(mapping: dict, key: str, value) -> None:
    if key:
        mapping.setdefault(key, []).append(value)


def _container_usage(eng) -> dict:
    """Container edges used by all three resource tables.

    The list endpoint normally carries ImageID, Mounts and NetworkSettings, so
    this is one call. Older/minimal engine replies may omit those fields; an
    inspect fills only that gap, and a vanished container simply contributes no
    edge rather than making the whole resource read fail.
    """
    rows = eng.get("/containers/json", query={"all": "1"}) or []
    if not isinstance(rows, list):
        raise RuntimeError("the engine did not answer the container list")
    usage = {"images": {}, "volumes": {}, "networks": {}, "network_states": {}}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = _container_name(row)
        if not name:
            continue
        detail = row
        if not row.get("ImageID") or "Mounts" not in row or "NetworkSettings" not in row:
            try:
                inspected = eng.get(f"/containers/{_ref(name, 'container name')}/json") or {}
                if isinstance(inspected, dict):
                    detail = {**row, **inspected}
            except Exception as exc:  # noqa: BLE001 — one vanished container is not no containers
                logger.debug("live inspect of container %s failed: %s", name, exc)
        state = detail.get("State") or row.get("State") or ""
        if isinstance(state, dict):
            state = state.get("Status") or state.get("Running") or ""
        state = str(state or "").lower()
        config = detail.get("Config") or {}
        # The id says which image it runs. The name only stands in for a missing
        # id: a tag may have moved to a newer image since the container started.
        refs = [ref for ref in (row.get("ImageID"), detail.get("ImageID")) if ref] or (
            row.get("Image"), detail.get("Image"),
            config.get("Image") if isinstance(config, dict) else None)
        for ref in refs:
            for key in _image_keys(ref):
                _add_usage(usage["images"], key, name)
        mounts = detail.get("Mounts")
        if mounts is None:
            mounts = row.get("Mounts") or []
        for mount in mounts if isinstance(mounts, list) else []:
            if not isinstance(mount, dict):
                continue
            # Named volumes have a Name; older replies may omit Type.
            if str(mount.get("Type") or "").lower() != "volume" and not mount.get("Name"):
                continue
            volume = str(mount.get("Name") or "")
            if volume:
                _add_usage(usage["volumes"], volume, {
                    "container": name,
                    "destination": str(mount.get("Destination") or ""),
                    "rw": bool(mount.get("RW", True)),
                })
        network_settings = detail.get("NetworkSettings") or {}
        networks = ((network_settings.get("Networks") or {})
                    if isinstance(network_settings, dict) else {})
        usage["network_states"][name] = state
        for network, settings in networks.items() if isinstance(networks, dict) else []:
            settings = settings if isinstance(settings, dict) else {}
            ip = str(settings.get("IPAddress") or settings.get("IPv4Address") or "").split("/")[0]
            _add_usage(usage["networks"], str(network), {
                "container": name, "ip": ip, "state": state,
            })
    # A container can have the same image under several names; do not show it
    # more than once in an image's used-by column.
    for key, names in usage["images"].items():
        usage["images"][key] = list(dict.fromkeys(names))
    return usage


def _image_rows(eng, rows, usage: dict | None = None) -> list[dict]:
    """Images in the same shape as the task-path snapshot's image rows."""
    usage = usage if usage is not None else _container_usage(eng)
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        image_id = str(row.get("Id") or "")
        tags = [str(tag)[:255] for tag in (row.get("RepoTags") or [])
                if tag and tag != "<none>:<none>"][:16]
        digests = [str(digest)[:300] for digest in (row.get("RepoDigests") or [])][:4]
        keys = _image_keys(image_id)
        for value in (*tags, *digests):
            keys.update(_image_keys(value))
        used_by = []
        for key in keys:
            for name in usage["images"].get(key, []):
                if name not in used_by:
                    used_by.append(name)
        used_by.sort()
        out.append({
            "id": image_id[:80],
            "short_id": image_id.split(":", 1)[-1][:12],
            "tags": tags,
            "digests": digests,
            "size": int(row.get("Size") or 0),
            "shared_size": max(0, int(row.get("SharedSize") or 0)),
            "created": _created(row.get("Created")),
            "used_by": used_by,
            "dangling": not tags,
        })
        if len(out) >= 2000:
            break
    return out


def _volume_rows(eng, rows, usage: dict | None = None) -> list[dict]:
    """Volumes with mount destinations and read/write flags for the dashboard."""
    usage = usage if usage is not None else _container_usage(eng)
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or "")[:255]
        labels = row.get("Labels") or {}
        usage_data = row.get("UsageData") or {}
        size = usage_data.get("Size") if isinstance(usage_data, dict) else None
        out.append({
            "name": name,
            "driver": str(row.get("Driver") or "")[:64],
            "stack": str(labels.get(_COMPOSE_PROJECT_LABEL, ""))[:200]
                     if isinstance(labels, dict) else "",
            "mountpoint": str(row.get("Mountpoint") or "")[:500],
            "created": str(row.get("CreatedAt") or "")[:40],
            "size": size if isinstance(size, int) and size >= 0 else None,
            "used_by": usage["volumes"].get(name, []),
        })
        if len(out) >= 2000:
            break
    return out


def _network_rows(eng, rows, usage: dict | None = None) -> list[dict]:
    """Networks with their attached containers and dashboard metadata.

    The per-network inspect remains the authority for attachment details; the
    container list supplies state and covers engines whose inspect omits an
    attachment that the list already showed.
    """
    usage = usage if usage is not None else _container_usage(eng)
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or "")
        detail = {}
        try:
            detail = eng.get(f"/networks/{_ref(name, 'network name')}") or {}
        except Exception as exc:  # noqa: BLE001 — one vanished network is not no networks
            logger.debug("live inspect of network %s failed: %s", name, exc)
        attached = ((detail.get("Containers") or {})
                    if isinstance(detail, dict) else {})
        containers = []
        ids = {}
        seen = set()
        if isinstance(attached, dict):
            for cid, container in attached.items():
                container = container if isinstance(container, dict) else {}
                container_name = str(container.get("Name") or "").lstrip("/") or str(cid)[:12]
                ip = str(container.get("IPv4Address") or container.get("IPAddress") or "").split("/")[0]
                state = str(container.get("State") or usage["network_states"].get(container_name) or "").lower()
                containers.append({"container": container_name, "ip": ip, "state": state})
                ids[container_name] = str(cid)[:64]
                seen.add(container_name)
        for entry in usage["networks"].get(name, []):
            if entry["container"] not in seen:
                containers.append({key: entry[key] for key in ("container", "ip", "state")})
                seen.add(entry["container"])
        labels = row.get("Labels") or {}
        subnets = [str(config.get("Subnet") or "")[:64]
                   for config in ((row.get("IPAM") or {}).get("Config") or [])
                   if isinstance(config, dict)][:8]
        out.append({
            "id": str(row.get("Id") or "")[:64],
            "name": name[:255],
            "driver": str(row.get("Driver") or "")[:64],
            "scope": str(row.get("Scope") or "")[:16],
            "internal": bool(row.get("Internal")),
            "subnets": subnets,
            "stack": str(labels.get(_COMPOSE_PROJECT_LABEL, ""))[:200]
                     if isinstance(labels, dict) else "",
            "builtin": name in _BUILTIN_NETWORKS,
            "containers": containers,
            # Keep the original live-channel field for callers from dx.1.
            "used_by": [{"id": ids.get(entry["container"], ""), "name": entry["container"]}
                        for entry in containers],
        })
        if len(out) >= 500:
            break
    return out


def _disk_usage(config) -> dict:
    """``docker system df``, as the page wants it. The task path's action returns
    its own text summary over the same engine call; that text is not what a panel
    draws, so the payload is read back out of it rather than reimplemented."""
    from .actions import docker_resources as resources

    out = resources._docker_disk_usage({}, config)
    return json.loads(str(out))


def _output_payload(out) -> dict:
    """An action's answer: its text, and whatever it declared as output — so a
    page reading ``updated`` after a recreate need not parse prose for it."""
    if isinstance(out, ActionOutput):
        return {"output": str(out), **out.data}
    return {"output": str(out)}


# ---------------------------------------------------------------------------
# Streams: the engine's follow endpoints
# ---------------------------------------------------------------------------

def _events_query(since, kinds) -> dict:
    """``since`` is what lets a panel opened a minute ago catch up rather than
    wait for something to happen. The filter is the kinds the pages draw: a
    daemon's own reloads and an exec's start are noise there, and on a busy host
    they are also most of what there is."""
    query = {"since": since} if since not in (None, "") else None
    types = [k for k in (kinds or KINDS) if k in KINDS]
    if types:
        query = {**(query or {}), "filters": json.dumps({"type": types})}
    return query or {}


class _LogStream:
    """The engine's log frames, then the lines they hold.

    Two layers because the engine gives neither of them ready-made. A non-TTY
    container's output arrives as 8-byte-headered frames and a TTY container's
    arrives raw; either way the bytes are not lines, a line may straddle two
    frames, and a frame may straddle two reads.

    The header is looked for where a line boundary already is (see ``take``): a
    header mid-line means a payload that contains those eight bytes by accident,
    and stripping them would corrupt a log line."""

    def __init__(self) -> None:
        self._frames = bytearray()
        self._line = bytearray()

    def take(self, chunk: bytes) -> list[str]:
        self._frames += chunk
        out = []
        while True:
            payload = self._frame()
            if payload is None:
                return out
            self._line += payload
            while b"\n" in self._line:
                head = bytes(self._line[:self._line.index(b"\n")])
                del self._line[:len(head) + 1]
                text = head.decode("utf-8", "replace").rstrip("\r")
                if text:
                    out.append(text)

    def finish(self) -> list[str]:
        """Whatever a stream held without a final newline — the last line before
        a container was killed rarely has one."""
        out = []
        while True:
            payload = self._frame()
            if payload is None:
                break
            self._line += payload
        if self._line:
            text = bytes(self._line).decode("utf-8", "replace").rstrip("\r")
            del self._line[:]
            if text:
                out.append(text)
        return out

    def _frame(self) -> bytes | None:
        """One demultiplexed frame, or None when there is not a whole one yet."""
        buf = self._frames
        if len(buf) < 8:
            # A TTY stream needs 8 bytes before it can be told from an empty
            # read; holding back that much costs a frame at most.
            return None
        if buf[0] in (0, 1, 2) and bytes(buf[1:4]) == b"\x00\x00\x00":
            size = int.from_bytes(bytes(buf[4:8]), "big")
            if len(buf) < 8 + size:
                return None
            payload = bytes(buf[8:8 + size])
            del buf[:8 + size]
            return payload
        # Not multiplexed: what is buffered is the payload. It may be a partial
        # line, which ``self._line`` is there to keep whole.
        payload = bytes(buf)
        del buf[:]
        return payload


def _log_row(line: str, timestamps: bool) -> dict:
    """One log line. With ``timestamps`` the engine prefixes a unix time to it,
    and the page needs the two apart to place the line on a timeline."""
    if not timestamps:
        return {"line": line}
    stamp, _, rest = line.partition(" ")
    try:
        return {"ts": float(stamp), "line": rest or line}
    except ValueError:
        return {"line": line}


def _event_row(line: str) -> dict | None:
    """One engine event. The four kinds the pages know about only; anything else
    is a daemon's business and stays on this machine."""
    try:
        row = json.loads(line)
    except ValueError:
        return None
    if not isinstance(row, dict):
        return None
    actor = row.get("Actor") or {}
    attributes = actor.get("Attributes") or {}
    kind = str(row.get("Type") or "")
    if kind not in KINDS:
        return None
    return {"id": str(actor.get("ID") or "")[:64], "type": kind,
            "action": str(row.get("Action") or ""),
            "name": str(attributes.get("name") or ""),
            "ts": row.get("time"), "status": str(row.get("status") or ""),
            "attributes": {str(k): str(v) for k, v in attributes.items()}}


def _stats_row(line, name: str, container_id: str) -> dict | None:
    """One ``/stats`` sample: the figures a card shows, computed the way the CLI
    computes them. Streaming rather than one-shot polling is what keeps the CPU
    percentage a delta between two instants instead of a container's whole life;
    the fleet stream hands over a parsed sample with its own earlier reading in
    ``precpu_stats``, which is the same delta."""
    if isinstance(line, dict):
        row = line
    else:
        try:
            row = json.loads(line)
        except ValueError:
            return None
    if not isinstance(row, dict):
        return None
    out: dict = {"id": container_id, "name": name}
    cpu, prior_cpu = row.get("cpu_stats") or {}, row.get("precpu_stats") or {}
    total = (cpu.get("cpu_usage") or {}).get("total_usage")
    prior = (prior_cpu.get("cpu_usage") or {}).get("total_usage")
    system, prior_system = cpu.get("system_cpu_usage"), prior_cpu.get("system_cpu_usage")
    if None not in (total, prior, system, prior_system) and system > prior_system:
        cpus = cpu.get("online_cpus") or len(
            (cpu.get("cpu_usage") or {}).get("percpu_usage") or []) or 1
        if total >= prior:
            out["cpu_percent"] = round((total - prior) / (system - prior_system)
                                       * cpus * 100.0, 2)
    mem = row.get("memory_stats") or {}
    usage, limit = mem.get("usage"), mem.get("limit")
    cache = (mem.get("stats") or {}).get("inactive_file") or mem.get("cache") or 0
    if isinstance(usage, int):
        real = max(usage - cache, 0)
        out["mem_usage_bytes"] = real
        if limit:
            out["mem_limit_bytes"] = limit
            out["mem_percent"] = round(real / limit * 100.0, 2)
    nets = row.get("networks") or {}
    if isinstance(nets, dict):
        out["net_rx_bytes"] = sum(int((n or {}).get("rx_bytes") or 0)
                                  for n in nets.values())
        out["net_tx_bytes"] = sum(int((n or {}).get("tx_bytes") or 0)
                                  for n in nets.values())
    reads = writes = 0
    for entry in ((row.get("blkio_stats") or {}).get("io_service_bytes_recursive") or []):
        if not isinstance(entry, dict):
            continue
        operation = str(entry.get("op") or "").lower()
        value = int(entry.get("value") or 0)
        if operation == "read":
            reads += value
        elif operation == "write":
            writes += value
    out["blk_read_bytes"] = reads
    out["blk_write_bytes"] = writes
    return out


#: A frame that was dropped still costs a message to say so. This is roughly what
#: one line's reply costs on the wire — its JSON envelope, quoting and all — added
#: to every line counted against ``LOG_BYTES_PER_SECOND``, so the cap bounds the
#: bytes this session actually puts out rather than the bytes it happened to read.
_LOG_FRAME_OVERHEAD = 48


class _Budget:
    """Bytes allowed per second, refilled as the clock moves."""

    def __init__(self, per_second: float, clock):
        self.per_second = per_second
        self.clock = clock
        self.used = 0.0
        self.since = clock()

    def take(self, count: int) -> bool:
        """False (and unchanged) when this much would go over the second's share."""
        now = self.clock()
        self.used = max(0.0, self.used - (now - self.since) * self.per_second)
        self.since = now
        if self.used + count > self.per_second:
            return False
        self.used += count
        return True


# ---------------------------------------------------------------------------
# The session
# ---------------------------------------------------------------------------

#: How the engine's follow endpoints are read: big enough that a burst of log
#: lines arrives as one event to forward rather than forty small ones, small
#: enough that nothing a single container prints in a second waits on a buffer.
STREAM_CHUNK = 4096


class DockerLive:
    """One live docker session: dispatch what arrives, keep its streams alive,
    and leave nothing running behind it.

    The session's pump (``sessions.SessionThread``) owns the socket; this class
    only ever writes to it. The engine is resolved once for the session: whoever
    opened a live view has already been told whether this host runs one, and
    re-discovering it per request would put a ``/_ping`` in front of every panel."""

    def __init__(self, config: AgentConfig, ticket: dict, ws, *, get_verify_key,
                 engine=None, poll_seconds: float = 0.5,
                 stats_seconds: float = 2.0, read_timeout: float = READ_TIMEOUT):
        self.config = config
        self.sid = str(ticket.get("sid") or "")
        self._ws = ws
        self._get_verify_key = get_verify_key
        #: How often a follow loop looks at its cancel event while the engine is
        #: silent: this bounds how long a stream that should be dead lingers.
        self.poll_seconds = poll_seconds
        #: The conventions' sampling interval for ``stats``, kept where a reader
        # (and a test) can point at it rather than have to infer it.
        self.stats_seconds = stats_seconds
        self.read_timeout = read_timeout
        #: Swappable so a rate limit can be proved against a moved clock.
        self.clock = time.monotonic
        self._engine = engine
        self._streams: dict[str, threading.Event] = {}
        self._stream_lock = threading.Lock()
        self._next_stream = 0
        self._nonces = _Nonces()
        # Stream threads and the pump all write to one WebSocket.
        self._send_lock = threading.Lock()
        #: Set by the session's pump when the peer goes away. Every follow loop
        #: checks it as well as its own cancel event: a socket that has gone must
        #: not leave a thread reading an engine nobody is listening to.
        self.stop = threading.Event()

    # ── the pump's side ─────────────────────────────────────────────────────

    def handle(self, raw) -> bool:
        """Answer one frame. False when the frame ends the session.

        Never raises for a frame it cannot make sense of: this is a network's
        input, and a malformed message is ordinary. Returning True keeps the
        session alive; only an explicit close ends it."""
        try:
            request = json.loads(raw) if isinstance(raw, str) else raw
        except (ValueError, TypeError) as exc:
            logger.debug("docker session %s ignored a frame: %s", self.sid, exc)
            return True
        if not isinstance(request, dict):
            return True
        if request.get("t") is not None:
            # A frame of the session's other vocabulary: close ends it, and
            # anything else is not this channel's to answer or to fail.
            return str(request.get("t")) != "close"
        if request.get("op") == "cancel":
            self._cancel(request.get("id"), request.get("stream"))
            return True
        self._dispatch(request)
        return True

    def close(self) -> None:
        """Stop every stream. The session calls this on its way out, however it
        got there; a follow thread left reading is a leak of both a thread and an
        engine socket."""
        self.stop.set()
        with self._stream_lock:
            stopping = list(self._streams.values())
            self._streams.clear()
        for stop in stopping:
            stop.set()

    # ── dispatch ────────────────────────────────────────────────────────────

    def _dispatch(self, request: dict) -> None:
        request_id = request.get("id")
        if not isinstance(request_id, int):
            # Nothing to reply against, and guessing an id would answer someone
            # else's outstanding request.
            logger.debug("docker session %s dropped a request with no usable id",
                         self.sid)
            return
        op = str(request.get("op") or "")
        try:
            if op in STREAM_OPS:
                self._start_stream(request_id, op, request)
            elif op in READ_OPS:
                self._read(request_id, op, request)
            elif op in MUTATIONS:
                self._mutate(request_id, op, request)
            else:
                self._error(request_id, f"unknown op {op!r}")
        except (Refused, WrongType) as exc:
            self._error(request_id, str(exc))
        # An EngineFault falls through with the rest deliberately. To whoever
        # asked, a host whose engine answered nonsense and an agent that broke
        # internally are the same news — "it did not happen" — and separating them
        # in the log would only invite a reader to treat one as routine. It stays a
        # named type so a caller can single it out if that ever changes, which an
        # isinstance check on RuntimeError would not allow.
        except Exception as exc:  # noqa: BLE001 — one failed request must not end a session
            logger.info("docker session %s op %s failed: %s", self.sid, op, exc)
            self._error(request_id, str(exc) or type(exc).__name__)

    def _client(self):
        if self._engine is None:
            # The same engine the task actions use, found the same way: rootful
            # before rootless, monitor-mode proxy included.
            self._engine = executor._engine()
        return self._engine

    # ── reads ───────────────────────────────────────────────────────────────

    def _read(self, request_id: int, op: str, request: dict) -> None:
        if op == "list":
            rows = self._client().get("/containers/json", query={"all": "1"})
            if not isinstance(rows, list):
                # An engine that answers nothing is not an engine with no
                # containers: the page would draw an empty fleet.
                raise RuntimeError("the engine did not answer the container list")
            self._reply(request_id, [_summary(row) for row in rows])
            return
        if op == "inspect":
            self._inspect(request_id, request)
            return
        if op == "logs":
            self._require_task_action("container_logs")
            self._logs(request_id, request)
            return
        if op == "images":
            eng = self._client()
            self._reply(request_id, _image_rows(eng, eng.get("/images/json") or []))
            return
        if op == "volumes":
            eng = self._client()
            payload = eng.get("/volumes") or {}
            if not isinstance(payload, dict):
                raise RuntimeError("the engine did not answer the volume list")
            # Sizes come from ``df``, which walks every volume, so a list never
            # waits for them: the page asks for that when somebody wants it.
            self._reply(request_id, _volume_rows(eng, payload.get("Volumes") or []))
            return
        if op == "networks":
            eng = self._client()
            usage = _container_usage(eng)
            self._reply(request_id, _network_rows(eng, eng.get("/networks"), usage))
            return
        if op == "df":
            self._require_task_action("docker_disk_usage")
            self._reply(request_id, _disk_usage(self.config))
            return
        raise Refused(f"unknown op {op!r}")

    def _require_task_action(self, action: str) -> None:
        """Reads that the task path offers only as an action (logs, disk usage)
        get the same mode and allowlist gate here, so the live channel never
        shows a monitor-mode or allowlisted host more than a task could."""
        if not self.config.task_allowed(action):
            raise Refused(f"this host's mode or allowlist does not permit {action}")

    def _inspect(self, request_id: int, request: dict) -> None:
        kind = str(request.get("kind") or "container")
        if kind not in KINDS:
            raise Refused(f"inspect needs kind of {'|'.join(KINDS)}")
        ref = _ref(request.get("ref"), f"{kind} name", image=kind == "image")
        reveal = self._may_reveal(request, {"kind": kind, "ref": ref})
        path = {"container": f"/containers/{ref}/json", "image": f"/images/{ref}/json",
                "volume": f"/volumes/{ref}", "network": f"/networks/{ref}"}[kind]
        spec = self._client().get(path)
        if not isinstance(spec, dict):
            # Not "no such thing" — the engine answered, and answered with a list
            # or null where one object belongs. That is its fault, not the
            # requester's, so it is an error rather than a refusal.
            raise EngineFault(f"the engine gave no {kind} for {ref!r}")
        self._reply(request_id, _inspect_reply(kind, spec, reveal=reveal))

    def _may_reveal(self, request: dict, args: dict) -> bool:
        """Whether to show a container's environment values.

        Anything wrong about the claim — no auth, another key's signature, an auth
        aimed at a different container or session, a spent nonce — answers "masked"
        rather than an error. A request that merely asked is a legitimate one, and
        the difference between the two would tell whoever sent it something about
        this agent's state that it has no need to know."""
        if not request.get("reveal_env"):
            return False
        try:
            self._verify_auth(request.get("auth"), REVEAL, args)
        except (Refused, WrongType) as exc:
            logger.info("docker session %s kept the environment masked: %s",
                        self.sid, exc)
            return False
        return True

    def _logs(self, request_id: int, request: dict) -> None:
        tail = _tail(request.get("tail"))
        target = _ref(request.get("target") or request.get("container"),
                      "container name")
        since = request.get("since")
        timestamps = bool(request.get("timestamps"))
        if request.get("follow"):
            # The reader, not its events: the engine call belongs to the thread
            # that will read it, so nothing is opened until that thread asks.
            self._open_stream(request_id, lambda stop: self._follow_logs(
                target, tail, since, timestamps, stop))
            return
        from .actions.logs import fetch

        self._reply(request_id, {"lines": fetch(target, tail=tail, since=since)})

    # ── privileged ops ──────────────────────────────────────────────────────

    def _mutate(self, request_id: int, op: str, request: dict) -> None:
        args = request.get("args")
        if not isinstance(args, dict):
            raise WrongType(f"{op} needs its arguments as an object")
        # The action's name first: it is what the signature has to have been made
        # for, and what the allowlist entry is called. Resolving it before
        # verifying means a prune of an unknown kind cannot be probed either.
        action = _action_for(op, args)
        self._verify_auth(request.get("auth"), op, args)
        if not self.config.live_docker_mutations:
            raise Refused(f"{op} is refused while this agent only monitors")
        if not self.config.task_allowed(action):
            raise Refused(f"this host's allowlist does not permit {action}")
        out = self._run_action(op, action, args)
        self._reply(request_id, _output_payload(out))

    def _run_action(self, op: str, action: str, args: dict):
        """Run *action* through the task path's own entry point
        (``executor.execute_action``: allowlist check, then the same handler a
        task runs), or the containers lifecycle helper for the three engine verbs
        that have no task action of their own."""
        if op in _VERB_ONLY:
            return _lifecycle(args, _VERB_ONLY[op])
        try:
            return executor.execute_action(action, dict(args), self.config)
        except ValueError as exc:
            raise Refused(str(exc)) from exc

    def _verify_auth(self, auth, op: str, args: dict) -> None:
        """Every reason this auth does not authorise *op*, right now.

        The signature is checked before the nonce is spent: an unverified blob of
        bytes must not be able to occupy a nonce that a real auth will need."""
        if not isinstance(auth, dict):
            # Not "no auth" — the shape of a request is the caller's bug, and an
            # operator cannot fix it. Same answer to whoever sent it, though: this
            # op needs a signature, and what arrived was not one.
            raise WrongType(f"{op} needs its auth as an object")
        ts, nonce, signature = auth.get("ts"), auth.get("nonce"), auth.get("sig")
        if not isinstance(ts, int) or isinstance(ts, bool):
            raise WrongType("auth has no usable timestamp")
        if not isinstance(signature, str) or not signature:
            # An op with no signature is the common case — a browser that has not
            # been given one yet — so this one is worded for an operator.
            raise Refused(f"{op} needs a signed auth")
        if abs(time.time() - float(ts)) > AUTH_WINDOW_SECONDS:
            raise Refused(f"auth is too old or from too far ahead "
                          f"(more than {AUTH_WINDOW_SECONDS}s from now)")
        key = self._get_verify_key()
        if key is None:
            raise Refused("no pinned server key")
        payload = auth_payload(self.sid, self.config.agent_token, op, args, ts, nonce)
        try:
            key.verify(payload, base64.b64decode(signature, validate=True))
        except (BadSignatureError, ValueError, TypeError) as exc:
            raise Refused("auth signature does not verify") from exc
        if not self._nonces.use(nonce):
            raise Refused("auth nonce was already used in this session")

    # ── streams ─────────────────────────────────────────────────────────────

    def _start_stream(self, request_id: int, op: str, request: dict) -> None:
        if op == "events":
            # As above: opened by the thread that reads it.
            self._open_stream(request_id, lambda stop: self._follow_events(
                request.get("since"), request.get("kinds"), stop))
            return
        target = request.get("target") or request.get("container")
        if not target:
            # The fleet form (dx.3b): every running container over ONE stream,
            # because a browser may hold only eight streams and a host may run
            # far more containers than that.
            self._open_stream(request_id, self._follow_stats_fleet)
            return
        target = _ref(target, "container name")
        # As above: opened by the thread that reads it.
        self._open_stream(request_id, lambda stop: self._follow_stats(target, stop))

    def _open_stream(self, request_id: int, reader) -> None:
        """Hand the caller a stream id and start pushing events against it.

        *reader* is called with its cancel event on the stream's own thread, so
        the engine socket it opens belongs to the thread that reads it — which is
        what lets a close there be the thing that unsubscribes us."""
        stop = threading.Event()
        with self._stream_lock:
            if len(self._streams) >= MAX_STREAMS:
                raise Refused(f"this session already has its {MAX_STREAMS} streams")
            self._next_stream += 1
            stream_id = f"s{self._next_stream}"
            self._streams[stream_id] = stop
        thread = threading.Thread(target=self._pump_stream,
                                  args=(stream_id, stop, reader),
                                  daemon=True, name=f"vigil-docker-{stream_id}")
        try:
            thread.start()
        except RuntimeError as exc:       # nothing to start a thread on any more
            with self._stream_lock:
                self._streams.pop(stream_id, None)
            raise Refused(f"cannot start a stream: {exc}") from exc
        self._send({"id": request_id, "ok": True, "stream": stream_id})

    def _pump_stream(self, stream_id: str, stop: threading.Event, reader) -> None:
        """Push one stream's events until it ends, is cancelled, or breaks.

        *reader* is a function of the stop event and yields events — it opens its
        engine call only when called, so the socket belongs to this thread; that
        is also what makes it cancellable, since closing the generator below is
        what closes the socket and tells the daemon this reader has gone.

        Nothing here waits between one event and the next: ``_chunks`` does all
        the waiting, and a cancel lands within ``poll_seconds``."""
        try:
            for event in reader(stop):
                if stop.is_set() or self.stop.is_set():
                    break
                self._send({"stream": stream_id, "event": event})
        except Exception as exc:  # noqa: BLE001 — reported once, then the slot is free
            logger.info("docker session %s stream %s ended: %s", self.sid, stream_id, exc)
            self._send({"ok": False, "stream": stream_id, "error": str(exc)})
        finally:
            with self._stream_lock:
                self._streams.pop(stream_id, None)

    def _follow(self, path: str, query: dict):
        """Open one engine follow stream. Yields the response object; leaving the
        block closes it, and so does the engine erroring on the way in."""
        return self._client().stream("GET", path, query=query,
                                     timeout=self.read_timeout)

    def _chunks(self, resp, stop: threading.Event):
        """What the engine writes, as it writes it, until it ends or *stop* is set."""
        while not (stop.is_set() or self.stop.is_set()):
            if not resp.ready(self.poll_seconds):
                continue
            chunk = resp.read(STREAM_CHUNK)
            if not chunk:
                return
            yield chunk

    def _lines(self, resp, stop: threading.Event):
        """The newline-delimited JSON of ``/events`` and of a streaming
        ``/stats``, one object at a time. Both are plain line streams — unlike a
        log, the engine does not frame them."""
        pending = bytearray()
        for chunk in self._chunks(resp, stop):
            pending += chunk
            while b"\n" in pending:
                index = pending.index(b"\n")
                text = bytes(pending[:index]).decode("utf-8", "replace").strip()
                del pending[:index + 1]
                if text:
                    yield text

    def _follow_events(self, since, kinds, stop: threading.Event):
        with self._follow("/events", _events_query(since, kinds)) as resp:
            for line in self._lines(resp, stop):
                event = _event_row(line)
                if event is not None:
                    yield event

    def _follow_stats(self, target: str, stop: threading.Event):
        # One inspect per stream, not per sample: the card wants the container's
        # id and a name it can key its DOM on, and neither changes while we watch.
        spec = self._client().get(f"/containers/{target}/json") or {}
        container_id = str(spec.get("Id") or "")[:64]
        with self._follow(f"/containers/{target}/stats", {}) as resp:
            for line in self._lines(resp, stop):
                row = _stats_row(line, target, container_id)
                if row is not None:
                    yield row

    def _fleet_sample(self, out: queue.Queue, container_id: str, name: str,
                      stop: threading.Event, earlier: dict) -> None:
        """One container's single non-streaming sample, put back to the round —
        the row, or ``None`` when this container is to be skipped. Exactly one
        item per call, so the round can tell a skipped container from a slow
        one without waiting for a worker that has already answered."""
        row = None
        try:
            if not stop.is_set():
                sample = self._client().get(f"/containers/{container_id}/stats",
                                            query={"stream": "false",
                                                   "one-shot": "true"})
                if isinstance(sample, dict):
                    # one-shot: the engine answers at once instead of measuring
                    # for a second per container, and the delta is ours. An old
                    # engine ignores it and fills precpu_stats itself, which
                    # serves for the first round.
                    before, earlier[container_id] = (earlier.get(container_id),
                                                     sample.get("cpu_stats") or {})
                    if before:
                        sample = {**sample, "precpu_stats": before}
                    row = _stats_row(sample, name, container_id)
        except Exception:  # noqa: BLE001 — a container removed mid-round skips itself
            logger.debug("docker session %s skipped %s this stats round",
                         self.sid, container_id[:12])
        out.put(row)

    def _follow_stats_fleet(self, stop: threading.Event):
        """Every running container on one stream (dx.3b), sampled about every
        ``stats_seconds``.

        Each round re-lists what is running and reads one non-streaming sample
        per container through a pool of at most ``STATS_WORKERS`` threads, so
        containers that start or stop join or leave the stream by themselves,
        one that is removed mid-round costs only its own sample, and the
        session never holds an engine socket open per container forever.

        Cancellation lands between samples: the round's wait is bounded by
        ``poll_seconds``, and a worker that is mid-request when the stream dies
        finishes against its own request timeout and finds no listener — its
        one put goes to a queue nobody reads. Not-yet-started work is cancelled
        on the way out, and idle pool threads exit with it."""
        pool = ThreadPoolExecutor(max_workers=STATS_WORKERS,
                                  thread_name_prefix="vigil-stats")
        earlier: dict[str, dict] = {}     # container id -> its last cpu_stats
        try:
            while not stop.is_set() and not self.stop.is_set():
                started = self.clock()
                rows = self._client().get("/containers/json", query={"all": "0"})
                if not isinstance(rows, list):
                    raise EngineFault("the engine did not answer the container list")
                out: queue.Queue = queue.Queue()
                owed = 0
                running = {str(r.get("Id") or "")[:64] for r in rows if isinstance(r, dict)}
                for gone in set(earlier) - running:
                    del earlier[gone]
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    container_id = str(row.get("Id") or "")[:64]
                    if not container_id:
                        continue
                    names = row.get("Names") or []
                    name = str(names[0]).lstrip("/") if names else container_id[:12]
                    pool.submit(self._fleet_sample, out, container_id, name, stop, earlier)
                    owed += 1
                while owed:
                    try:
                        item = out.get(timeout=self.poll_seconds)
                    except queue.Empty:
                        if stop.is_set() or self.stop.is_set():
                            return
                        continue
                    owed -= 1
                    if item is not None:
                        yield item
                rest = self.stats_seconds - (self.clock() - started)
                while rest > 0:
                    step = min(rest, self.poll_seconds)
                    if stop.wait(step) or self.stop.is_set():
                        return
                    rest -= step
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _follow_logs(self, target: str, tail: int, since, timestamps: bool,
                     stop: threading.Event):
        """Follow a container's log, capped at ``LOG_BYTES_PER_SECOND``.

        The cap drops lines rather than slowing the reader down; see
        ``LOG_BYTES_PER_SECOND`` for why dropping is the kinder half of that."""
        budget = _Budget(LOG_BYTES_PER_SECOND, self.clock)
        dropped = 0
        log = _LogStream()
        query = {"stdout": "1", "stderr": "1", "tail": str(tail), "since": since,
                 "timestamps": "1" if timestamps else None, "follow": "1"}
        with self._follow(f"/containers/{target}/logs", query) as resp:
            # The empty chunk at the end asks for a last line without a newline.
            for chunk in itertools.chain(self._chunks(resp, stop), (b"",)):
                for text in log.take(chunk) if chunk else log.finish():
                    # Counted as it goes out, at the length it will have on the
                    # wire: the cap bounds what this session costs whoever reads
                    # it, and a JSON quote is part of that cost.
                    if not budget.take(len(text) + _LOG_FRAME_OVERHEAD):
                        dropped += 1
                        yield {"dropped": dropped}
                        continue
                    if dropped:
                        # One marker per run of drops — enough to explain a gap,
                        # not one frame for every line lost inside it.
                        dropped = 0
                    yield _log_row(text, timestamps)

    # ── replies ─────────────────────────────────────────────────────────────

    def _cancel(self, request_id, stream_id) -> None:
        with self._stream_lock:
            stop = self._streams.pop(str(stream_id), None) if stream_id else None
        if stop is None:
            # No slot to free: the reply says so rather than pretending, since a
            # page that believes it cancelled will not cancel again.
            self._reply(request_id, {"cancelled": False})
            return
        stop.set()
        self._reply(request_id, {"cancelled": True})

    def _reply(self, request_id, data) -> None:
        if isinstance(request_id, int):
            self._send({"id": request_id, "ok": True, "data": data})

    def _error(self, request_id, message: str) -> None:
        if isinstance(request_id, int):
            self._send({"id": request_id, "ok": False, "error": message})

    def _send(self, payload: dict) -> None:
        try:
            with self._send_lock:
                self._ws.send(json.dumps(payload))
        except Exception as exc:  # noqa: BLE001 - websocket raises its own types too
            # The server went away. The session's pump notices and shuts this
            # down; a stream thread should not die making noise about it.
            logger.debug("docker session %s could not send: %s", self.sid, exc)
