"""edge_apply — the managed Caddy edge proxy (dom.1).

The server renders a host's full Caddy JSON config and sends it in the
signed task. This action makes it live:

* attach the routed services to the ``vigil-edge`` network by writing a
  compose override next to the project's own compose file (an explicit
  alias per service, so the config's ``<project>-<service>`` dial names
  resolve whatever the engine's default aliasing does), then ``up -d``;
* POST the config to Caddy's admin API ``/load`` **through the unix
  socket only** — the admin endpoint has no auth, so a TCP listen would
  hand the proxy (and ACME) to anything on the network. A socket
  parameter that is not a plain absolute path is refused.

Certificates are Caddy's business (automatic HTTPS); after loading we
read them back so the server can show per-domain status.
"""

from __future__ import annotations

import http.client
import json
import logging
import os
import re
import socket as socket_mod
from pathlib import Path
from urllib.parse import quote

from .. import collector
from .. import executor as ex
from ..config import AgentConfig
from ..engine import EngineError
from ..executor import ActionOutput
from .stacks import _write_new

log = logging.getLogger(__name__)

EDGE_NETWORK = "vigil-edge"
#: Caddy's admin socket, shared with the agent by a bind mount in the edge
#: stack's compose file. Never a TCP endpoint.
EDGE_ADMIN_SOCKET = "/var/lib/vigil-edge/admin.sock"
EDGE_OVERRIDE = "vigil.edge.override.yml"
EDGE_PROJECT = "vigil-edge"
#: A certificate directory name: a hostname, or Caddy's "wildcard_" form.
_NAME = re.compile(r"^[a-z0-9_*][a-z0-9_.*-]{0,252}$")

_PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_SERVICE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
_COMPOSE_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ya?ml$")


class _UnixHTTP(http.client.HTTPConnection):
    """HTTP to Caddy's admin API over its unix socket — the only transport
    this module may use, and the family is fixed, not inferred."""

    def __init__(self, path: str, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        self.sock = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def _socket_path(params: dict) -> str:
    """The admin socket path. Only Vigil's own socket is accepted: anything
    else — a ``tcp://`` URL, a host:port, or another unix socket such as the
    engine's — is refused here, before a single request is made."""
    raw = params.get("socket")
    path = EDGE_ADMIN_SOCKET if raw is None else str(raw)
    if path != EDGE_ADMIN_SOCKET:
        raise ValueError(
            f"edge admin socket {raw!r} must be {EDGE_ADMIN_SOCKET} — "
            "the Caddy admin API is never reachable over TCP or another socket")
    return path


def _admin_request(sock_path: str, method: str, path: str, body: bytes | None = None
                   ) -> tuple[int, bytes]:
    """One admin-API call; raises RuntimeError on any non-200."""
    conn = _UnixHTTP(sock_path)
    try:
        headers = {"Host": "localhost"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        if resp.status != 200:
            raise RuntimeError(
                f"Caddy admin {method} {path}: {resp.status} "
                f"{data.decode('utf-8', 'replace')[:300]}")
        return resp.status, data
    finally:
        conn.close()


def _ensure_network(name: str) -> None:
    """The shared bridge network the edge stack and the routed services sit on."""
    if not _SERVICE.match(name) and not _PROJECT.match(name):
        raise ValueError(f"{name!r} is not a network name")
    engine = ex._engine()
    try:
        engine.get(f"/networks/{name}")
        return
    except EngineError as exc:
        if exc.status != 404:
            raise
    engine.post("/networks/create", body={"Name": name, "driver": "bridge"})


def _override_doc(network: str, entries: list[dict]) -> dict:
    """The compose override that joins this project's routed services to the
    edge network under the aliases the rendered config dials."""
    services: dict[str, dict] = {}
    for e in entries:
        services[e["service"]] = {"networks": {network: {"aliases": [e["alias"]]}}}
    return {"services": services, "networks": {network: {"external": True}}}


def _service_entries(params: dict) -> dict[str, list[dict]]:
    """Validated services grouped by compose project, in task order."""
    services = params.get("services")
    if isinstance(services, str):
        services = json.loads(services)
    grouped: dict[str, list[dict]] = {}
    for s in services or []:
        if not isinstance(s, dict):
            raise ValueError("each edge service must be an object")
        project, service = str(s.get("project") or ""), str(s.get("service") or "")
        alias = str(s.get("alias") or f"{project}-{service}")
        wd, compose_file = str(s.get("working_dir") or ""), str(s.get("compose_file") or "compose.yaml")
        if not _PROJECT.match(project):
            raise ValueError(f"{project!r} is not a compose project name")
        if not _SERVICE.match(service) or not _SERVICE.match(alias):
            raise ValueError(f"edge service {service!r}/{alias!r} is not a valid name")
        path = Path(wd)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError(f"working_dir {wd!r} must be an absolute path without '..'")
        if not _COMPOSE_FILE.match(compose_file):
            raise ValueError(f"compose_file {compose_file!r} must be a plain .yaml / .yml file name")
        grouped.setdefault(project, []).append(
            {"service": service, "alias": alias, "workdir": path, "compose_file": compose_file})
    return grouped


def _edge_data_dir() -> Path | None:
    """Where the edge Caddy's /data volume lives on the host, from the engine:
    the running container of the vigil-edge compose project, its /data mount."""
    engine = ex._engine()
    filters = json.dumps({"label": [f"com.docker.compose.project={EDGE_PROJECT}"]})
    for summary in engine.get(f"/containers/json?filters={quote(filters)}") or []:
        for mount in summary.get("Mounts") or []:
            if mount.get("Destination") == "/data" and mount.get("Source"):
                return Path(mount["Source"])
    return None


def _certificate_names(data_dir: Path | None) -> list[str]:
    """The names Caddy holds an ACME certificate for. Caddy's admin API has no
    listing of these (its /pki endpoints are the local CA's), so read the
    certificate store on the data volume: caddy/certificates/<issuer>/<name>/
    <name>.crt. Nothing is followed through a link and nothing is read but
    directory entries. Unknown is not an error: issuance is asynchronous, so
    the server shows "pending" and refreshes."""
    if data_dir is None:
        return []
    names: set[str] = set()
    try:
        with os.scandir(data_dir / "caddy" / "certificates") as issuers:
            for issuer in issuers:
                if not issuer.is_dir(follow_symlinks=False):
                    continue
                with os.scandir(issuer.path) as sites:
                    for site in sites:
                        crt = Path(site.path) / f"{site.name}.crt"
                        if (site.is_dir(follow_symlinks=False) and _NAME.match(site.name)
                                and crt.is_file() and not crt.is_symlink()):
                            names.add(site.name)
    except OSError:
        return []
    return sorted(names)


def _edge_apply(params: dict, config: AgentConfig, *, socket_path: str | None = None) -> str:
    cfg = params.get("config")
    if isinstance(cfg, str):
        # The task language keeps params primitive — the config arrives as
        # JSON text, exactly as a stack's compose YAML does.
        cfg = json.loads(cfg)
    if not isinstance(cfg, dict):
        raise ValueError("config must be the rendered Caddy JSON object")
    sock = _socket_path(params) if socket_path is None else socket_path
    network = str(params.get("network") or EDGE_NETWORK)
    grouped = _service_entries(params)

    if grouped:
        _ensure_network(network)
    import yaml

    for project, entries in grouped.items():
        workdir = entries[0]["workdir"]
        _write_new(workdir / EDGE_OVERRIDE, yaml.safe_dump(_override_doc(network, entries)), 0o644)
        ex._run([*ex._compose_cmd(), "-p", project, "--project-directory", str(workdir),
                 "-f", str(workdir / entries[0]["compose_file"]), "-f", str(workdir / EDGE_OVERRIDE),
                 "up", "-d"], timeout=600, extra_env=ex._compose_env())

    _admin_request(sock, "POST", "/load", body=json.dumps(cfg).encode())
    try:
        certificates = _certificate_names(_edge_data_dir())
    except (EngineError, OSError):  # a status read must never fail the load
        certificates = []
    if grouped:
        collector.request_docker_recheck()
    routes = sum(len(s.get("routes") or [])
                 for s in ((cfg.get("apps") or {}).get("http") or {}).get("servers", {}).values())
    return ActionOutput(
        f"loaded {routes} route(s) into Caddy; {len(certificates)} certificate(s) issued",
        {"loaded": True, "certificates": certificates,
         # The server's step-result store keeps scalars only, so the names
         # ride along joined up too — that is what per-domain cert status reads.
         "certificate_names": ",".join(certificates)})
