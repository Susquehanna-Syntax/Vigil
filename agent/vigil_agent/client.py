"""HTTPS client for Vigil server communication.

All requests verify TLS certificates. There is no option to disable this.
"""

import logging
import os
import platform
import socket
from pathlib import Path
from urllib.parse import urlsplit

import requests

from . import agentkey
from .__version__ import __version__
from .config import AgentConfig
from .features import advertised
from .verify import agent_fingerprint

logger = logging.getLogger("vigil.client")

_TIMEOUT = (10, 30)  # (connect, read) seconds


def _agent_key(config: AgentConfig):
    """This machine's signing key, or None when there is no usable one.

    A missing or corrupt key file must not take monitoring down — an agent that
    stops reporting metrics is an outage, and the server keeps whatever key it
    already has either way. That is the same call-or-none rule 66.1 set for the
    key in the check-in body; agentkey logs why, and repeating that once per
    request would be noise.
    """
    try:
        return agentkey.identity(Path(config.data_dir)).signing_key()
    except Exception:  # noqa: BLE001 — any key-file failure means an unsigned request
        return None


def _auth_headers(config: AgentConfig, method: str, path_with_query: str,
                  body_bytes: bytes = b"") -> dict:
    """The headers every request carries (issue #66).

    A bearer token alone is what a relay holds and what anyone who read one
    could replay as this host, so a request also signs its method, wire path and
    body bytes with the agent's Ed25519 key — which a relay can forward but
    cannot make. Once the server has confirmed it holds that key, the token
    stays home and its SHA-256 names this agent instead.

    *path_with_query* and *body_bytes* must be the wire forms: the server
    verifies over `request.get_full_path()` and the raw body, and `requests`
    re-quotes URLs, so callers derive them from a prepared request (`_wire`)
    and never hand over a URL string a caller was passed. No signature header
    at all when this host has no usable key (see `_agent_key`).
    """
    headers = {"Authorization": f"Bearer {config.agent_token}"}
    key = _agent_key(config)
    if key is not None:
        if agentkey.identity(Path(config.data_dir)).is_confirmed(key):
            headers = {agentkey.AGENT_ID_HEADER: agent_fingerprint(config.agent_token)}
        headers[agentkey.SIGNATURE_HEADER] = agentkey.sign_request(
            key, method, path_with_query, body_bytes)
    return headers


def _server_path(config: AgentConfig, path_url: str) -> str:
    """*path_url* as the dashboard will see it: without the path of the agent's
    base URL.

    A tenant relay is reached at `https://relay/t/<tenant>` and forwards
    `/t/<tenant>/api/v1/checkin` as `/api/v1/checkin`; the server verifies
    the path it received, so that is the one to sign. With a base URL at the
    root (the dashboard itself, a single-tenant relay) nothing is stripped.
    """
    prefix = urlsplit(config.server_url or "").path.rstrip("/")
    if prefix and (path_url == prefix or path_url.startswith((prefix + "/", prefix + "?"))):
        return path_url[len(prefix):] or "/"
    return path_url


def _wire(config: AgentConfig, request: requests.Request) -> tuple[str, bytes]:
    """(server-side path with query, body bytes) of *request*, as they go out.

    `requests`' own preparation is the only place the final path and the final
    body exist. Preparing the same arguments this module then sends means the
    signature and the wire can only ever see one serialisation of one payload.
    """
    prepared = request.prepare()
    body = prepared.body
    if isinstance(body, str):
        # requests encodes a str body as UTF-8 on the wire; that is what the
        # server hashes, so that is what gets signed.
        body = body.encode("utf-8")
    return _server_path(config, prepared.path_url), body or b""


def _post(config: AgentConfig, url: str, payload: dict,
          timeout=_TIMEOUT, **kwargs) -> requests.Response:
    """Send *payload* as JSON, signed over the very bytes `requests` sends."""
    path, body = _wire(config, requests.Request("POST", url, json=payload))
    return requests.post(url, json=payload, timeout=timeout,
                         headers=_auth_headers(config, "POST", path, body), **kwargs)


def _get(config: AgentConfig, url: str, params=None,
         timeout=_TIMEOUT, extra_headers=None, **kwargs) -> requests.Response:
    """GET *url*, signed over the path and query as they will be sent.
    *extra_headers* go along unsigned."""
    path, body = _wire(config, requests.Request("GET", url, params=params))
    return requests.get(url, params=params, timeout=timeout,
                        headers={**(extra_headers or {}),
                                 **_auth_headers(config, "GET", path, body)}, **kwargs)


def agent_request_headers(config: AgentConfig, method: str, url: str,
                          body_bytes: bytes = b"") -> dict:
    """Bearer + signature for a server *url* requested outside this module —
    the wake long-poll and the WebSocket upgrade (issue #66).

    Preparation re-quotes the path the same way for `wss://` as for `https://`,
    and a WebSocket handshake is a GET with no body: an empty body is what the
    server will hash for an upgrade.
    """
    path, _ = _wire(config, requests.Request(method, url))
    return _auth_headers(config, method, path, body_bytes)


def _system_info() -> dict:
    from . import collector  # local import: collector imports client

    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "kernel": platform.release(),
        "machine_id": collector.machine_fingerprint(),
    }


def _checkin_agent_fields(config: AgentConfig) -> dict:
    """This agent's key, as the register and check-in bodies carry it (issue #66).

    Loaded from data_dir on every call rather than cached in a module global: an
    unreadable key file costs one warning per request instead of taking
    monitoring down, since with no key the server simply keeps what it has.
    """
    try:
        own = agentkey.identity(Path(config.data_dir))
        key = own.signing_key()
        offer = own.next_key_offer(config.agent_token)
    except Exception as exc:  # noqa: BLE001 — a missing/unreadable key is not fatal
        logger.warning("No agent signing key available, sending none: %s", exc)
        return {}
    return {"public_key": agentkey.public_b64(key),
            "key_id": agentkey.key_id(bytes(key.verify_key)),
            **({"next_key": offer} if offer else {})}


def server_holds_our_key(config: AgentConfig) -> bool:
    """Whether this agent is known to the server by its key. It then has nothing
    to register, and registering would show its token to every relay."""
    key = _agent_key(config)
    return key is not None and agentkey.identity(Path(config.data_dir)).is_confirmed(key)


def learn_agent_key(config: AgentConfig, response, verify_key, pq_key=None) -> None:
    """Take in what a check-in response says about this agent's signing key. A
    disk problem here must not cost the tasks that came with it."""
    try:
        agentkey.identity(Path(config.data_dir)).learn(
            response, config.agent_token, verify_key, pq_key)
    except Exception:  # noqa: BLE001 — see above
        logger.exception("Could not store the server's word on this agent's key")


def _learn_from_refusal(config: AgentConfig, resp, verify_key, pq_key) -> None:
    """A refusal can say which key the server holds instead of ours."""
    try:
        body = resp.json()
    except ValueError:
        return
    learn_agent_key(config, body, verify_key, pq_key)


def forget_confirmation(config: AgentConfig) -> None:
    """For an agent with no pinned server key: it cannot check the server's word
    on its own key, so it introduces itself with its token."""
    agentkey.identity(Path(config.data_dir)).forget_confirmation()


def register(config: AgentConfig) -> dict:
    """Register this agent with the Vigil server. Returns {"id", "status"}."""
    payload = {
        "agent_token": config.agent_token,
        **_system_info(),
        **_checkin_agent_fields(config),
    }
    if config.tags:
        payload["tags"] = list(config.tags)
    # Additive (issue #99): sent only when the config carries a key, so an
    # agent without one registers exactly as before, against an old server too.
    if config.enroll_key:
        payload["enroll_key"] = config.enroll_key
    url = f"{config.server_url}/api/v1/register"
    # Signed, because the server stores only a key whose holder proves it.
    resp = _post(config, url, payload)
    resp.raise_for_status()
    result = resp.json()
    logger.info("Registered with server: id=%s status=%s", result.get("id"), result.get("status"))
    return result


#: How many features a server before 2027.1 takes. It reads a longer list as a
#: corrupt one and would then believe this agent supports nothing at all.
FEATURES_FIRST = 20


def _feature_lists(names) -> dict:
    """The features as a check-in carries them: the first 20 where every server
    looks, the rest in a list older servers do not read."""
    lists = {"features": list(names[:FEATURES_FIRST])}
    if len(names) > FEATURES_FIRST:
        lists["features_more"] = list(names[FEATURES_FIRST:])
    return lists


def checkin(
    config: AgentConfig,
    metrics: list[dict],
    inventory: dict | None = None,
    docker_containers: list[dict] | None = None,
    docker_resources: dict | None = None,
    reboot_required: bool | None = None,
    windows_updates: dict | None = None,
    software: dict | None = None,
    windows_update_list: list[dict] | None = None,
    container_engines: list[dict] | None = None,
    network: dict | None = None,
    agent_update: dict | None = None,
    poller: bool | None = None,
    check_results: list[dict] | None = None,
    scan_result: dict | None = None,
    security_posture: dict | None = None,
    accounts_inventory: list[dict] | None = None,
    storage_health: dict | None = None,
    verify_key=None,
    pq_key=None,
) -> dict:
    """Send metrics and receive tasks. Returns the full server response."""
    payload = {
        **_system_info(),
        "vigil_version": __version__,
        # The key rides on every check-in (issue #66): it is how a host that
        # enrolled before keys existed gets one, under the server's enrolment
        # rule, and from 66.2 on it says which key this agent's are made with.
        **_checkin_agent_fields(config),
        "mode": config.mode,
        "metrics": metrics,
        **_feature_lists(advertised(config)),
        # What this agent will run, so the server can warn before a deploy to
        # a host whose allowlist refuses the task (M7). Empty is meaningful.
        "allowlist": sorted(config.allowlist),
        "allow_reprovision": bool(config.allow_reprovision),
        # Lost-device switches (lock.1a), same contract as reprovision: the
        # server only offers lock/wipe UI for hosts whose own config arms
        # them; the agent re-checks locally regardless of what it said here.
        "allow_device_lock": bool(config.allow_device_lock),
        "allow_device_wipe": bool(config.allow_device_wipe),
        # Same contract as the flags either side of it: reported so the
        # dashboard can hide an escrow button this host would refuse (esc.1a).
        # The agent re-checks its own config on every task regardless.
        "allow_recovery_escrow": bool(config.allow_recovery_escrow),
        "allow_local_admin": bool(config.allow_local_admin),
        "allow_baseline_enforce": bool(config.allow_baseline_enforce),
        # What this host will open for a human, per its own config (QA-57).
        # Reported so the dashboard can hide the buttons a host refuses; the
        # agent re-checks every ticket locally regardless of what it said here.
        "allow_remote_shell": bool(config.remote_shell_allowed),
        "allow_remote_desktop": bool(config.remote_desktop_allowed),
    }
    # A managed agent left on the monitor-mode unit runs unprivileged and fails
    # every task; the server marks such a host as refusing them (QA-08).
    try:
        payload["runs_as_root"] = os.geteuid() == 0
    except AttributeError:      # Windows
        pass
    # The ingest distinguishes an absent key (agent too old to report it —
    # stored value left alone) from an explicit False, so the key is only
    # sent when the probe produced a value.
    if reboot_required is not None:
        payload["reboot_required"] = reboot_required
    # Same contract: absent means "this agent cannot count" — not Windows, no
    # backend, or the scan failed — and the server keeps what it already knew
    # rather than being told zero by a machine that cannot count.
    if windows_updates is not None:
        payload["windows_updates"] = windows_updates
    # The per-update list rides along only after a fresh scan; absent means
    # "nothing new", and the server keeps the rows it has.
    if windows_update_list is not None:
        payload["windows_update_list"] = windows_update_list
    # Docker / Podman engines this host runs (M11); absent = none found, and
    # the server keeps what it had.
    if container_engines is not None:
        payload["container_engines"] = container_engines
    # The next signing key this agent holds, so the server knows it may
    # switch (sprint M3 phase 3). Absent while there is none.
    from . import verify
    try:
        ack = verify.pending_next_key(config.data_dir, config.server_public_key)
    except Exception:  # noqa: BLE001 - a broken key file must not stop check-ins
        ack = None
    if ack:
        payload["key_ack"] = ack
    if config.tags:
        payload["tags"] = list(config.tags)
    if inventory:
        payload["inventory"] = inventory
    # None → Docker unavailable, omit the key so the server keeps the prior
    # snapshot. An empty list is meaningful ("no containers now") and is sent.
    if docker_containers is not None:
        payload["docker_containers"] = docker_containers
    if docker_resources is not None:
        payload["docker_resources"] = docker_resources
    # Same contract: an absent key means "nothing new to store", so the server
    # keeps the software list it already has. Only a fresh payload is sent.
    if software is not None:
        payload["software"] = software
    # Same contract: absent means "nothing new to store", so the server keeps
    # the network snapshot it already has (14.4 — the topology view).
    if network is not None:
        payload["network"] = network
    # How a self-update ended, once known (update_guard): confirmed, rolled
    # back, or not applied. Absent on every ordinary check-in.
    if agent_update is not None:
        payload["agent_update"] = agent_update
    # Always a bool: the server stores it and never sets it itself (S9). The
    # argument lets a caller override the file; by default it is this file's own.
    payload["poller"] = bool(config.poller if poller is None else poller)
    # Device-check results (S9): sent only when there are some, so an absent
    # key means "nothing to store" just like the other optional payloads.
    if check_results:
        payload["check_results"] = check_results
    if scan_result is not None:
        payload["scan_result"] = scan_result
    # AV / disk encryption / local admins, once per slow refresh (103.1).
    # Same contract: absent means "nothing new to store", so the server keeps
    # the posture it already has.
    if security_posture:
        payload["security_posture"] = security_posture
    if accounts_inventory is not None:
        payload["accounts_inventory"] = accounts_inventory
    if storage_health:
        payload["storage_health"] = storage_health
    url = f"{config.server_url}/api/v1/checkin"
    resp = _post(config, url, payload)
    try:
        resp.raise_for_status()
    except requests.HTTPError:
        if resp.status_code == 401:
            _learn_from_refusal(config, resp, verify_key, pq_key)
        raise
    return resp.json()


#: Ceiling on task output, in characters.
#:
#: Was 10,000, applied as a silent ``output[:10_000]``, which is why no Trivy
#: scan was ever ingested: a raw report is ~30 MB, so the server received an
#: unterminated fragment and could only report that it found no report at all.
#:
#: Then 1,000,000, which was sized from a single sample — a workstation with
#: 265 unique findings condensing to 243 KB. That was too small for real
#: servers: production hit it on three hosts at once, with condensed reports
#: of 2-10 MB.
#:
#: Reports are now deduplicated (2.1x) and gzipped (5.0x after base64), which
#: is what keeps this number small instead of chasing the largest host in
#: anyone's fleet. A host with 11,000 unique findings — far beyond the ones
#: that broke — packs to under 1 MB, so this leaves room to spare without
#: asking the server to buffer megabytes per request.
#:
#: Must stay below the server's DATA_UPLOAD_MAX_MEMORY_SIZE, or Django rejects
#: the whole POST with a 400 the agent cannot explain.
_MAX_OUTPUT = 2_000_000


def _cap_output(output: str | None) -> str:
    """Bound task output, saying so when the bound actually bites.

    Truncation used to be silent, so a result that arrived mangled was
    indistinguishable from one that arrived whole. Anything that reads this
    output — a human in run details, or the Trivy ingest path — can now tell
    the difference.
    """
    text = output or ""
    if len(text) <= _MAX_OUTPUT:
        return text
    dropped = len(text) - _MAX_OUTPUT
    return (f"{text[:_MAX_OUTPUT]}\n"
            f"[OUTPUT TRUNCATED — {dropped:,} of {len(text):,} characters "
            f"dropped at the agent's {_MAX_OUTPUT:,}-character cap]")


def report_result(
    config: AgentConfig, task_id: str, state: str, output: str, steps=None
) -> dict:
    """Report task execution result to the server."""
    payload = {
        "task_id": task_id,
        "state": state,
        "output": _cap_output(output),
    }
    if steps is not None:
        payload["steps"] = steps
    url = f"{config.server_url}/api/v1/tasks/result/"
    resp = _post(config, url, payload)
    resp.raise_for_status()
    return resp.json()


def post_log_lines(config: AgentConfig, session: str, lines: list[str]) -> bool:
    """Ship new log lines for a live tail (M11); True while the viewer is
    still watching. Any failure stops the tail — it is a convenience, and an
    agent must never hammer a server that is not answering."""
    url = f"{config.server_url}/api/v1/agent/log-tail/{session}/"
    try:
        resp = _post(config, url, {"lines": lines}, timeout=10)
        resp.raise_for_status()
        return bool(resp.json().get("continue"))
    except Exception:  # noqa: BLE001 — see above
        return False


def post_log_entries(config: AgentConfig, entries: list, cursors: dict,
                     timeout=_TIMEOUT) -> requests.Response:
    """Ship a batch of log entries and their cursors (logs.2).

    Unlike the other posts this returns the raw response rather than raising: a
    ``413`` is not an error to report but the shipper's signal to split the batch
    in half and try each, and every other status is the shipper's call to make
    too — hold, back off, or requeue. Only a transport failure propagates."""
    url = f"{config.server_url}/api/v1/agent/logs/"
    return _post(config, url, {"entries": entries, "cursors": cursors}, timeout=timeout)


def fetch_stack_env(config: AgentConfig, ticket: str) -> str:
    """Redeem a deploy's one-time env ticket (M11) for the .env text."""
    url = f"{config.server_url}/api/v1/agent/stack-env/{ticket}/"
    resp = _get(config, url)
    if resp.status_code != 200:
        raise RuntimeError(f"the server would not hand over this deploy's .env "
                           f"({resp.status_code}) — the ticket is used or expired; deploy again")
    return str(resp.json().get("env") or "")


def fetch_edge_dns(config: AgentConfig, ticket: str) -> dict:
    """Redeem an edge_apply's one-time DNS ticket (dom.2) for the provider
    token map. The tokens never ride in the task itself."""
    url = f"{config.server_url}/api/v1/agent/edge-dns/{ticket}/"
    resp = _get(config, url)
    if resp.status_code != 200:
        raise RuntimeError(f"the server would not hand over the DNS tokens "
                           f"({resp.status_code}) — the ticket is used or expired; apply again")
    dns = resp.json().get("dns")
    if not isinstance(dns, dict):
        raise TypeError("the server's DNS ticket answer carried no token map")
    return dns


#: A Git stack's packed source folder (the server caps it at 20 MB).
MAX_STACK_SOURCE_BYTES = 20 * 1024 * 1024


def fetch_stack_source(config: AgentConfig, ticket: str) -> bytes:
    """Redeem a deploy's one-time source ticket (2026.14.1) for the packed
    folder of a Git stack. The caller checks it against the signed sha256."""
    url = f"{config.server_url}/api/v1/agent/stack-source/{ticket}/"
    with _get(config, url, stream=True) as resp:
        if resp.status_code != 200:
            raise RuntimeError(f"the server would not hand over this deploy's source "
                               f"({resp.status_code}) — the ticket is used or expired; deploy again")
        body = bytearray()
        for chunk in resp.iter_content(64 * 1024):
            body += chunk
            if len(body) > MAX_STACK_SOURCE_BYTES:
                raise RuntimeError("the stack's source is larger than an agent accepts")
    return bytes(body)


def fetch_file_chunk(config: AgentConfig, ticket: str, start: int, end: int) -> bytes:
    """One piece of a staged file (issue #98): a Range request against a
    one-time ticket. The server answers 206 with exactly these bytes, and
    the caller hashes the whole transfer against the signed sha256."""
    url = f"{config.server_url}/api/v1/agent/file-ticket/{ticket}/"
    with _get(config, url, stream=True,
              extra_headers={"Range": f"bytes={start}-{end}"}) as resp:
        if resp.status_code != 206:
            raise RuntimeError(f"the server would not hand over this file "
                               f"({resp.status_code}) — the ticket is used or expired")
        want = end - start + 1
        body = bytearray()
        for piece in resp.iter_content(64 * 1024):
            body += piece
            if len(body) > want:
                # Stop reading here: a server or relay that streams past the
                # range asked for must not be buffered into memory.
                raise RuntimeError(f"the server sent more than the {want}-byte chunk asked for")
    return bytes(body)


def upload_file_chunk(config: AgentConfig, ticket: str, start: int, end: int,
                      total: int, data: bytes, sha256: str | None = None) -> dict:
    """One piece of a pulled file (issue #98 phase 2): a Content-Range POST
    against a one-time pull ticket. (Relays forward no PUT.) The server appends in order, and only the
    piece that carries the last byte — the one bearing the whole file's
    sha256 — becomes the upload."""
    url = f"{config.server_url}/api/v1/agent/file-upload/{ticket}/"
    path, body = _wire(config, requests.Request("POST", url, data=data))
    headers = {**_auth_headers(config, "POST", path, body),
               "Content-Range": f"bytes {start}-{end}/{total}",
               "Content-Type": "application/octet-stream"}
    if sha256:
        # Not X-Vigil-*: relays drop every header with that prefix.
        headers["Vigil-File-Sha256"] = sha256
    resp = requests.post(url, data=data, headers=headers, timeout=_TIMEOUT)
    if resp.status_code not in (200, 201, 202):
        raise RuntimeError(f"the server refused this upload chunk "
                           f"({resp.status_code}) — the ticket is used or expired, "
                           f"or the chunks are out of order")
    try:
        return resp.json()
    except ValueError:
        return {}


def post_stack_read(config: AgentConfig, ticket: str, payload: dict) -> None:
    """Hand an adopted stack's files to the server (M11) — over the agent's
    own connection, never in the task result, because .env holds secrets."""
    url = f"{config.server_url}/api/v1/agent/stack-adopt/{ticket}/"
    resp = _post(config, url, payload)
    if resp.status_code != 200:
        raise RuntimeError(f"the server refused the adoption ({resp.status_code}) — "
                           f"the ticket is used or expired; adopt again")


def fetch_registry_auth(config: AgentConfig, registry: str) -> dict | None:
    """The private registry login the server holds for this host (M11), or
    None — a public pull needs none, and any failure means pull anonymously."""
    url = f"{config.server_url}/api/v1/agent/registry-auth/"
    try:
        resp = _get(config, url, params={"registry": registry})
    except requests.RequestException:
        return None
    if resp.status_code != 200:
        return None
    body = resp.json()
    return body if isinstance(body, dict) and body.get("username") else None
