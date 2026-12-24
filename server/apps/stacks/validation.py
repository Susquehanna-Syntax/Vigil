"""What a stack file and its .env may contain (M11).

A compose file deployed by Vigil runs as root's engine on the host, so it is
checked on the server before it is ever stored: it must parse, have
``services``, and not reach out of its own sandbox — no ``..`` in a bind
source, no bind of the engine socket or of the host's system directories, no
``privileged``, no host PID namespace, no ``cap_add: ALL``. Everything else
compose accepts is the operator's call.
"""

from __future__ import annotations

import re
from bisect import bisect_left

import yaml

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
MAX_COMPOSE = 200_000
MAX_ENV = 64_000

#: Host paths a stack may not bind — the engine's socket and the system.
_FORBIDDEN_BINDS = ("/run", "/var/run", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/usr",
                    "/bin", "/sbin", "/lib", "/lib64", "/var/lib/docker", "/var/lib/containers",
                    "/var/lib/containerd", "/var/lib/vigil-agent", "/var/spool/cron", "/opt/vigil")


def _bind_forbidden(source: str) -> bool:
    """A bind reaches a forbidden path if it is one, is inside one, or *contains*
    one: binding /var reaches /var/lib/docker, and /run or /var/run reach every
    engine and systemd socket on the host."""
    import posixpath
    # Linux reads //run as /run, but normpath keeps a leading "//" (POSIX
    # leaves it implementation-defined), so collapse it before comparing.
    path = "/" + posixpath.normpath(source).lstrip("/")
    if path == "/":
        return True
    return any(path == p or path.startswith(p + "/") or p.startswith(path + "/")
               for p in _FORBIDDEN_BINDS)


class StackError(ValueError):
    #: 1-based place of a YAML error, when the parser reported one.
    line = None
    column = None


#: The one host path an env_file may name from outside its stack folder:
#: the 0600 DNS-01 token file the agent keeps in the edge's own directory
#: (dom.2). edge.py imports this as EDGE_DNS_ENV; the agent keeps its own
#: copy of the same literal.
EDGE_DNS_ENV = "/var/lib/vigil-edge/dns.env"


#: Capabilities that hand a container the host (kernel modules, mounts, other
#: processes' memory, raw devices, LSM policy). NET_ADMIN and friends stay
#: allowed: VPN and network containers need them and they do not escape.
_FORBIDDEN_CAPS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "SYS_BOOT",
                   "DAC_READ_SEARCH", "BPF", "PERFMON", "MAC_ADMIN", "MAC_OVERRIDE"}
#: Host devices a stack may pass through: GPUs, a TUN device for VPNs, FUSE.
#: Namespaces a stack may not share with the host. network_mode: host stays
#: allowed; it shares ports, not the filesystem or other processes.
_HOST_NAMESPACE_KEYS = ("pid", "ipc", "userns_mode", "cgroup", "uts")


def _local_path_problem(value, what: str, name: str) -> None:
    """A path compose reads on the host must stay inside the stack's folder."""
    text = str(value or "").strip()
    if not text:
        return
    if what == "env_file" and text == EDGE_DNS_ENV:
        # The edge stack's DNS-01 token file (dom.2): server-rendered compose
        # only — and a compose editor could already bind-mount the edge's own
        # host directory (its compose does), so this one exact path adds no
        # reach a stack did not already have.
        return
    parts = text.replace("\\", "/").split("/")
    if text.startswith(("/", "~")) or ".." in parts:
        raise StackError(f"{name}: {what} must be a path inside the stack's folder, not {text}")


def _bind_source(volume) -> str:
    if isinstance(volume, dict):
        return str(volume.get("source") or "") if volume.get("type") == "bind" else ""
    text = str(volume)
    if ":" not in text:
        return ""
    source = text.split(":", 1)[0]
    return source if source.startswith(("/", ".", "~")) else ""


#: Top-level keys a stack file may use. ``x-*`` extension fields are allowed
#: too. Everything else is refused: ``include`` pulls in other compose files
#: from the host, unchecked, and a key added to compose later is unknown here
#: until someone has looked at what it can reach.
_TOP_LEVEL_KEYS = {"version", "name", "services", "networks", "volumes", "secrets", "configs"}

#: Service keys a stack may use. An allowlist, not a denylist: compose keeps
#: adding ways to reach the host (use_api_socket, device_cgroup_rules,
#: volumes_from a container that holds the engine socket), and a denylist only
#: knows the ones someone already thought of. Keys checked further below are
#: marked; the rest cannot reach outside the container's own namespaces.
_SERVICE_KEYS = {
    "image", "command", "entrypoint", "environment", "ports", "expose", "restart",
    "depends_on", "networks", "healthcheck", "labels", "logging", "container_name", "hostname",
    "domainname", "user", "working_dir", "stop_signal", "stop_grace_period", "deploy", "cap_drop",
    "dns", "dns_search", "dns_opt", "extra_hosts", "tmpfs", "ulimits", "shm_size", "mem_limit",
    "memswap_limit", "mem_reservation", "cpus", "cpu_shares", "cpuset", "cpu_count", "cpu_percent",
    "pids_limit", "read_only", "init", "tty", "stdin_open", "platform", "pull_policy", "profiles",
    "group_add", "oom_score_adj", "oom_kill_disable", "mac_address", "links", "attach", "scale",
    "gpus",
    # checked below
    "build", "env_file", "volumes", "volumes_from", "devices", "cap_add", "security_opt",
    "privileged", "pid", "ipc", "userns_mode", "cgroup", "uts", "network_mode", "sysctls",
    "secrets", "configs",
}

#: Build keys a stack may use. ssh, entitlements, privileged builds, host
#: networking and local cache import/export all reach the host.
_BUILD_KEYS = {"context", "dockerfile", "dockerfile_inline", "args", "target", "labels",
               "cache_from", "tags", "platforms", "shm_size", "extra_hosts", "no_cache",
               "pull", "additional_contexts", "network"}

#: Devices a stack may pass through, matched on the normalised path: GPUs (DRI
#: render/card nodes, NVIDIA, AMD KFD), TUN for VPNs, and FUSE.
_DEVICE_RE = re.compile(
    r"/dev/dri(/(card|renderD)\d+)?|/dev/nvidia(\d+|ctl|-uvm|-uvm-tools|-modeset)"
    r"|/dev/net/tun|/dev/fuse|/dev/kfd")


def _device_allowed(source: str) -> bool:
    import posixpath
    if ".." in source.split("/") or posixpath.normpath(source) != source.rstrip("/"):
        return False
    return bool(_DEVICE_RE.fullmatch(posixpath.normpath(source)))


#: Values compose reads as true, whatever YAML parser read them first.
_TRUTHY = {"true", "yes", "y", "on", "1"}


def _no_variables(value, where: str) -> None:
    """A $-variable is substituted by compose at deploy time, from the .env or
    the agent's environment, after this check has run: in a field that decides
    what the container can reach, it would let a later value undo the check."""
    if "$" in str(value):
        raise StackError(f"{where}: variables are not allowed here ({value})")


def _no_variable_keys(node, where: str = "compose file", _seen=None, _depth: int = 0) -> None:
    """No $ in any mapping key, anywhere. The checks below look keys up by
    name, and a key compose would fill in at deploy time is one they cannot.

    YAML anchors let a small file reference one node many times over; each
    node is walked once (by identity) and nesting is capped, so a crafted
    file cannot make this walk run for ever."""
    _seen = set() if _seen is None else _seen
    if id(node) in _seen:
        return
    if _depth > 64:
        raise StackError(f"{where}: nested too deeply")
    if isinstance(node, dict):
        _seen.add(id(node))
        for key, value in node.items():
            if "$" in str(key):
                raise StackError(f"{where}: variables are not allowed in keys ({key})")
            if str(key).lower().startswith("x-podman"):
                # an extension field to docker, but podman-compose acts on it (podman_args, pod_args, …)
                raise StackError(f"{where}: {key} is not allowed in a Vigil-managed stack")
            _no_variable_keys(value, f"{where}.{key}", _seen, _depth + 1)
    elif isinstance(node, list):
        _seen.add(id(node))
        for value in node:
            _no_variable_keys(value, where, _seen, _depth + 1)


def _flag(value) -> bool:
    return value is True or str(value).strip().lower() in _TRUTHY


def _parse_compose(text: str) -> dict:
    if not text or not text.strip():
        raise StackError("the compose file is empty")
    if len(text) > MAX_COMPOSE:
        raise StackError("the compose file is too large")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        err = StackError(f"the compose file is not valid YAML: {exc}")
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            err.line, err.column = mark.line + 1, mark.column + 1
        raise err from exc
    except RecursionError:
        raise StackError("the compose file is nested too deeply") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict) or not doc["services"]:
        raise StackError("the compose file needs a services: mapping with at least one service")
    for key in doc:
        if key not in _TOP_LEVEL_KEYS and not str(key).startswith("x-"):
            raise StackError(f"top-level key {key!r} is not allowed in a Vigil-managed stack")

    _no_variable_keys(doc)
    return doc


def _validate_privileged(where: str, svc: dict) -> None:
    if "privileged" in svc:
        _no_variables(svc["privileged"], f"{where}: privileged")
        if _flag(svc["privileged"]):
            raise StackError(f"{where}: privileged containers are not allowed")


def _validate_host_namespaces(where: str, svc: dict) -> None:
    for key in _HOST_NAMESPACE_KEYS:
        if key in svc:
            value = str(svc[key] or "").strip().lower()
            _no_variables(value, f"{where}: {key}")
            if value == "host" or value.startswith("container:"):
                raise StackError(f"{where}: {key}: {value} is not allowed")


def _validate_network_mode(where: str, svc: dict, service_names: set) -> None:
    if "network_mode" not in svc:
        return
    mode = str(svc["network_mode"] or "")
    _no_variables(mode, f"{where}: network_mode")
    if mode.startswith("service:") and mode.split(":", 1)[1] not in service_names:
        raise StackError(f"{where}: network_mode {mode} names a service outside this stack")


def _validate_capabilities(where: str, svc: dict) -> None:
    for cap in svc.get("cap_add") or []:
        _no_variables(cap, f"{where}: cap_add")
        normal = str(cap).upper().removeprefix("CAP_")
        if normal in _FORBIDDEN_CAPS:
            raise StackError(f"{where}: cap_add: {normal} is not allowed")


def _validate_security_opts(where: str, svc: dict) -> None:
    for opt in svc.get("security_opt") or []:
        _no_variables(opt, f"{where}: security_opt")
        low = str(opt).lower().replace("=", ":")
        if "unconfined" in low or low in ("label:disable", "no-new-privileges:false"):
            raise StackError(f"{where}: security_opt {opt} is not allowed")


def _validate_devices(where: str, svc: dict) -> None:
    for device in svc.get("devices") or []:
        source = (str(device.get("source") or "") if isinstance(device, dict)
                  else str(device).split(":", 1)[0])
        _no_variables(source, f"{where}: devices")
        if not _device_allowed(source):
            raise StackError(f"{where}: passing through the host device {source} is not allowed")


def _validate_sysctls(where: str, svc: dict) -> None:
    for key, value in (svc.get("sysctls") or {}).items() if isinstance(svc.get("sysctls"), dict) else []:
        if not str(key).startswith("net."):
            raise StackError(f"{where}: sysctl {key} is not allowed (only net.*)")
    for entry in svc.get("sysctls") or [] if isinstance(svc.get("sysctls"), list) else []:
        if not str(entry).startswith("net."):
            raise StackError(f"{where}: sysctl {entry} is not allowed (only net.*)")


def _validate_security_options(where: str, svc: dict) -> None:
    _validate_capabilities(where, svc)
    _validate_security_opts(where, svc)
    _validate_devices(where, svc)
    _validate_sysctls(where, svc)


def _validate_volumes_from(where: str, svc: dict, service_names: set) -> None:
    for source in svc.get("volumes_from") or []:
        _no_variables(source, f"{where}: volumes_from")
        target = str(source).split(":", 1)[0]
        if str(source).startswith("container:") or target not in service_names:
            raise StackError(f"{where}: volumes_from may only name a service in this stack ({source})")


def _validate_env_files(where: str, svc: dict) -> None:
    env_files = svc.get("env_file") or []
    for env_file in env_files if isinstance(env_files, list) else [env_files]:
        path = env_file.get("path") if isinstance(env_file, dict) else env_file
        _no_variables(path, f"{where}: env_file")
        _local_path_problem(path, "env_file", where)


def _validate_build_keys(where: str, build: dict) -> None:
    for key in build:
        if key not in _BUILD_KEYS:
            raise StackError(f"{where}: build.{key} is not allowed in a Vigil-managed stack")


def _validate_build_paths(where: str, build: dict) -> None:
    for key in ("context", "dockerfile"):
        if build.get(key) is not None:
            _no_variables(build[key], f"{where}: build.{key}")
            _local_path_problem(build[key], f"build.{key}", where)


def _validate_build_network(where: str, build: dict) -> None:
    if str(build.get("network") or "") not in ("", "default", "none"):
        raise StackError(f"{where}: build.network {build['network']} is not allowed")


def _validate_build_cache(where: str, build: dict) -> None:
    for ref in build.get("cache_from") or []:
        text_ref = str(ref)
        _no_variables(text_ref, f"{where}: build.cache_from")
        if "type=local" in text_ref.replace(" ", ""):
            raise StackError(f"{where}: build.cache_from may not read a local path ({ref})")


def _validate_additional_contexts(where: str, build: dict) -> None:
    contexts = build.get("additional_contexts") or {}
    for ctx in (contexts.values() if isinstance(contexts, dict) else contexts):
        text_ctx = str(ctx).split("=", 1)[-1] if not isinstance(contexts, dict) else str(ctx)
        _no_variables(text_ctx, f"{where}: build.additional_contexts")
        if text_ctx.startswith(("docker-image://", "service:", "https://", "git@")):
            continue
        _local_path_problem(text_ctx, "build.additional_contexts", where)


def _validate_build(where: str, build) -> None:
    if build is None:
        return
    if not isinstance(build, dict):
        build = {"context": build}
    _validate_build_keys(where, build)
    _validate_build_paths(where, build)
    _validate_build_network(where, build)
    _validate_build_cache(where, build)
    _validate_additional_contexts(where, build)


def _validate_service_volumes(where: str, svc: dict) -> None:
    for volume in svc.get("volumes") or []:
        if isinstance(volume, dict):
            _no_variables(volume.get("source") or "", f"{where}: volumes")
        else:
            _no_variables(str(volume).split(":", 1)[0], f"{where}: volumes")
        source = _bind_source(volume)
        if not source:
            continue
        if source.startswith("~"):
            raise StackError(f"{where}: binding a home directory ({source}) is not allowed")
        parts = source.replace("\\", "/").split("/")
        if ".." in parts:
            raise StackError(f"{where}: a bind source may not climb out with '..' ({source})")
        if source.startswith("/") and _bind_forbidden(source):
            raise StackError(f"{where}: binding {source} from the host is not allowed")


def _validate_volumes(where: str, svc: dict, service_names: set) -> None:
    _validate_volumes_from(where, svc, service_names)
    _validate_env_files(where, svc)
    _validate_build(where, svc.get("build"))
    _validate_service_volumes(where, svc)


def _validate_service(name, svc, service_names: set) -> None:
    where = f"service {name!r}"
    if not isinstance(svc, dict):
        raise StackError(f"{where} must be a mapping")
    for key in svc:
        if key not in _SERVICE_KEYS and not str(key).startswith("x-"):
            raise StackError(f"{where}: {key!r} is not allowed in a Vigil-managed stack")

    _validate_privileged(where, svc)
    _validate_host_namespaces(where, svc)
    _validate_network_mode(where, svc, service_names)
    _validate_security_options(where, svc)
    _validate_volumes(where, svc, service_names)


def _validate_services(doc: dict) -> None:
    service_names = set(doc["services"])
    for name, svc in doc["services"].items():
        _validate_service(name, svc, service_names)


def _validate_top_level_volumes(doc: dict) -> None:
    # Top-level named volumes can bind a host path through driver_opts.
    for vname, vol in (doc.get("volumes") or {}).items():
        opts = (vol or {}).get("driver_opts") if isinstance(vol, dict) else None
        for opt_value in (opts or {}).values():
            _no_variables(opt_value, f"volume {vname!r}: driver_opts")
        device = str((opts or {}).get("device") or "")
        if device and (device.startswith(("/", "~")) or ".." in device.split("/")):
            raise StackError(f"volume {vname!r}: binding the host path {device} is not allowed")


def _validate_top_level_files(doc: dict) -> None:
    # Secrets/configs can read a host file into the container.
    for section in ("secrets", "configs"):
        for item, spec in (doc.get(section) or {}).items():
            if isinstance(spec, dict) and "file" in spec:
                _no_variables(spec["file"], f"{section[:-1]} {item!r}")
                _local_path_problem(spec["file"], "file", f"{section[:-1]} {item!r}")


def validate_compose(text: str) -> dict:
    """The parsed file, or a StackError for the first thing it may not contain."""
    doc = _parse_compose(text)
    _validate_services(doc)
    _validate_top_level_volumes(doc)
    _validate_top_level_files(doc)
    return doc


#: ``${VAR}`` / ``${VAR:-default}`` / ``$VAR``. Group 2 is a clause — a
#: default or an error form — and either one settles the reference.
# The clause is bounded: without a closing brace, each ${ would otherwise read
# to the end of the file.
_ENV_REF = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-?][^}]{0,1000})?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)


def _env_refs(text: str) -> tuple[dict[str, int], dict[str, int]]:
    """(every reference, the ones that need a value), each with the place in
    *text* it is first made; sorted by name.

    A reference whose match starts just after the first ``$`` of a ``$$`` is
    an escaped dollar sign — ``$$FOO`` is a literal ``$`` followed by text,
    and never something to satisfy. Only the bare ``$VAR`` / ``${VAR}`` forms
    land in the second one; see ``describe_compose`` for why a clause of any
    kind settles a reference."""
    refs, needed = {}, {}
    for match in _ENV_REF.finditer(text):
        if text[match.start() - 1:match.start()] == "$":
            continue
        name = match.group(1) or match.group(3)
        refs.setdefault(name, match.start())
        if match.group(1) is None or match.group(2) is None:
            needed.setdefault(name, match.start())
    return dict(sorted(refs.items())), dict(sorted(needed.items()))


def _place_of(text: str, message: str) -> tuple[int | None, int | None]:
    """Where a refusal of ``validate_compose`` points, as (line, column): the
    key it names inside the service (or volume, …) it names, else that service.

    Read from the YAML nodes, which carry their place and share what an anchor
    repeats, so a crafted file costs no more here than its own length."""
    def pairs(node):
        return node.value if isinstance(node, yaml.MappingNode) else []

    def words(key_node):
        return key_node.value if isinstance(key_node, yaml.ScalarNode) else ""

    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError):
        return None, None
    # What it names: "service 'web': cap_add: ALL is not allowed".
    subject = re.match(r"(service|volume|secret|config) (['\"])(.*?)\2:?\s*(.*)", message, re.S)
    found, rest = None, message
    if subject:
        rest = subject.group(4)
        for section, items in pairs(root):
            if words(section) != subject.group(1) + "s":
                continue
            for key, value in pairs(items):
                if words(key) == subject.group(3):
                    found, root = key, value
    named = set(re.findall(r"[A-Za-z_][\w-]*", rest))
    if found is not None or not subject:
        for key, _value in pairs(root):
            if words(key) in named:
                found = key
                break
    if found is None:
        return None, None
    return found.start_mark.line + 1, found.start_mark.column + 1


def _missing_problems(text: str, missing: dict[str, int]) -> list[dict]:
    """A warning at the place of each reference in *missing*."""
    ends = [i for i, char in enumerate(text) if char == "\n"]
    problems = []
    for name, start in missing.items():
        line = bisect_left(ends, start)
        column = start - (ends[line - 1] if line else -1)
        problems.append(_problem("warning", f"{name} is used but not set", (line + 1, column)))
    return problems


def _reads_env_file(services: dict) -> bool:
    """Whether a service takes the whole .env, so any key in it may be used."""
    return any(svc.get("env_file") for svc in services.values())


def _problem(severity: str, message: str, place=(None, None)) -> dict:
    return {"severity": severity, "message": message, "line": place[0], "column": place[1]}


def describe_compose(text: str, env_keys=()) -> dict:
    """What the editor's side panel shows for this text, valid or not.

    Never raises: a refusal from ``validate_compose`` is the answer, not an
    exception, so the editor can show it without treating a bad file as a
    failed request. The full refusal is reused rather than a lighter copy of
    the rules, so the sandbox in ``validate_compose`` stays the one gate.

    A reference counts as missing only when nothing can resolve it: a
    ``${VAR…}`` clause of any kind settles it (a default supplies a value, the
    ``?`` forms fail in compose itself), and a bare ``$VAR``/``${VAR}`` is
    resolved by the stack's ``.env`` — which is what ``env_keys`` is the
    editor's view of, and which compose consults for exactly this form through
    a service's ``env_file: .env``. Unset and un-defaulted, compose would
    substitute an empty string, and that is what to warn about."""
    try:
        doc = validate_compose(text)
    except StackError as exc:
        if len(text or "") > MAX_COMPOSE:
            text = ""   # refused for its size, so nothing else reads it either
        place = (exc.line, exc.column) if exc.line else _place_of(text, str(exc))
        return {"ok": False, "error": str(exc), "line": place[0], "services": [],
                "env_refs": list(_env_refs(text)[0]), "missing_env": [], "unused_env": [],
                "problems": [_problem("error", str(exc), place)]}
    services = [{"name": str(name), "image": str(svc.get("image") or ""),
                 "ports": [str(p) for p in (svc.get("ports") or [])],
                 "build": svc.get("build") is not None}
                for name, svc in doc["services"].items()]
    refs, needed = _env_refs(text)
    known = {str(k) for k in env_keys if isinstance(k, str)}
    missing = {name: start for name, start in needed.items() if name not in known}
    unused = [] if _reads_env_file(doc["services"]) else sorted(known - set(refs))
    return {"ok": True, "error": "", "line": None, "services": services,
            "env_refs": list(refs), "missing_env": list(missing), "unused_env": unused,
            "problems": _missing_problems(text, missing)
                        + [_problem("info", f"{k} is set but not used") for k in unused]}


def parse_env(text: str) -> list[tuple[str, str]]:
    """``KEY=value`` lines (comments and blanks allowed), refused otherwise."""
    if len(text or "") > MAX_ENV:
        raise StackError("the .env is too large")
    pairs = []
    for n, line in enumerate((text or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, sep, value = stripped.partition("=")
        key = key.strip()
        if not sep or not ENV_KEY_RE.match(key):
            raise StackError(f".env line {n}: expected KEY=value")
        pairs.append((key, value))
    return pairs


def render_env(pairs: list[tuple[str, str]]) -> str:
    return "".join(f"{k}={v}\n" for k, v in pairs)
