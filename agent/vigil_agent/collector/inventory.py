"""Host inventory: hardware, OS, network, disks.

Collected once and shipped alongside the metrics payload on its own (slower)
cadence — hardware moves at human timescales. Every sub-probe is optional: a
host that cannot read ``/proc/cpuinfo`` or reach ``dmidecode`` still gets an
inventory row with the fields it could fill.
"""

import ipaddress
import platform
import re
from pathlib import Path

from ..procenv import clean_env
from ._common import psutil, shutil, subprocess
from .disks import _is_real_disk


def collect_inventory(data_dir: str | Path | None = None) -> dict:
    """Best-effort hardware inventory snapshot.

    Returns a dict with whatever information could be gathered. Fields that
    require root or privileged access (DMI reads can on some distros) fall
    back to "" / 0. The server stores this verbatim alongside the host.

    *data_dir* is this agent's configured data directory, asked for by the
    runtime block; the agent loop always passes it, and the fallback is the
    config default.
    """
    inv: dict = {}
    try:
        mem = psutil.virtual_memory()
        inv["ram_total_bytes"] = int(mem.total)
    except Exception:
        inv["ram_total_bytes"] = 0

    try:
        inv["cpu_cores"] = int(psutil.cpu_count(logical=True) or 0)
    except Exception:
        inv["cpu_cores"] = 0

    cpu_model = ""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        try:
            for line in cpuinfo.read_text(errors="replace").splitlines():
                if line.lower().startswith("model name"):
                    _, _, value = line.partition(":")
                    cpu_model = value.strip()
                    break
        except OSError:
            pass
    if not cpu_model:
        cpu_model = platform.processor() or platform.machine() or ""
    inv["cpu_model"] = cpu_model

    for key, candidates in _DMI_FIELDS.items():
        inv[key] = _read_dmi_field(candidates)

    # If DMI failed entirely, try `dmidecode -s` as a privileged fallback.
    if not any(inv.get(k) for k in _DMI_FIELDS) and shutil.which("dmidecode"):
        for field, dmi_arg in (
            ("service_tag", "system-serial-number"),
            ("manufacturer", "system-manufacturer"),
            ("model", "system-product-name"),
        ):
            try:
                proc = subprocess.run(
                    ["dmidecode", "-s", dmi_arg],
                    capture_output=True, text=True, timeout=5, shell=False,
                    env=clean_env(),
                )
                if proc.returncode == 0:
                    inv[field] = proc.stdout.strip()
            except (subprocess.TimeoutExpired, OSError):
                continue

    # OS info — try host path first so Flatpak/container agents report the real OS
    _os_release: dict = {}
    for _os_rel_path in [Path("/run/host/os-release"), Path("/etc/os-release")]:
        if _os_rel_path.exists():
            try:
                for _line in _os_rel_path.read_text(errors="replace").splitlines():
                    _k, _, _v = _line.partition("=")
                    _os_release[_k.strip()] = _v.strip().strip('"')
                break
            except OSError:
                continue
    inv["os_name"] = (
        _os_release.get("PRETTY_NAME")
        or _os_release.get("NAME", "")
        or f"{platform.system()} {platform.release()}"
    ).strip()
    inv["os_version"] = (_os_release.get("VERSION_ID") or platform.release()).strip()
    inv["kernel_version"] = platform.release()
    inv["architecture"] = platform.machine()

    # Auto-tag inputs — the server uses these to derive os/pkg/arch
    # tags on Host.tags so target_tags: filters and conditional steps
    # have something to match against. All best-effort; missing fields
    # turn into empty strings and the server skips that tag.
    inv["os_family"] = _detect_os_family(_os_release)
    inv["arch_normalized"] = _normalize_arch(platform.machine())
    try:
        from .pkg_manager import detect as _detect_pkg
        _pm = _detect_pkg()
        inv["pkg_manager"] = _pm.name if _pm else ""
    except Exception:
        inv["pkg_manager"] = ""

    # Uptime
    try:
        import time as _time_mod
        inv["uptime_seconds"] = int(_time_mod.time() - psutil.boot_time())
    except Exception:
        inv["uptime_seconds"] = 0

    # Last logged-in user
    try:
        _users = psutil.users()
        if _users:
            _last_user = max(_users, key=lambda u: u.started)
            inv["last_logged_user"] = _last_user.name
        else:
            inv["last_logged_user"] = ""
    except Exception:
        inv["last_logged_user"] = ""

    # BIOS info from DMI
    inv["bios_version"] = _read_dmi_field(["bios_version"])
    inv["bios_date"] = _read_dmi_field(["bios_date"])

    # System timezone
    try:
        _tz_path = Path("/etc/timezone")
        if _tz_path.exists():
            inv["system_timezone"] = _tz_path.read_text(errors="replace").strip()
        else:
            import time as _time_mod2
            inv["system_timezone"] = (_time_mod2.tzname or ("",))[0]
    except Exception:
        inv["system_timezone"] = ""

    inv["mac_addresses"] = _read_mac_addresses()
    # WOL peer picking (2027.1 wol.1a): per-interface MAC/IPv4/prefix/broadcast.
    inv["interfaces"] = _read_interfaces()
    inv["disks"] = _read_disks()
    inv["runtime"] = runtime_report(data_dir)

    return inv

_DMI_PATH = Path("/sys/class/dmi/id")
_DMI_FIELDS = {
    "service_tag": ["product_serial", "chassis_serial", "board_serial"],
    "manufacturer": ["sys_vendor", "board_vendor", "chassis_vendor"],
    "model": ["product_name", "board_name"],
}


def _read_dmi_field(filenames: list[str]) -> str:
    """Best-effort read of /sys/class/dmi/id/*. Returns "" on any failure."""
    for name in filenames:
        path = _DMI_PATH / name
        try:
            value = path.read_text(errors="replace").strip()
        except (OSError, PermissionError):
            continue
        if value and value.lower() not in {"to be filled by o.e.m.", "unknown", "default string", "system manufacturer", "system product name"}:
            return value
    return ""


def _read_mac_addresses() -> dict[str, str]:
    """Return {iface: mac} for every non-loopback interface psutil reports."""
    return {row["name"]: row["mac"] for row in _read_interfaces() if row["mac"]}


def _read_interfaces() -> list[dict]:
    """Per-interface WOL addressing: MAC, IPv4, prefix length and broadcast.

    The server's Wake-on-LAN peer picker (2027.1 wol.1a) matches a sleeping
    host's last known subnet against these rows, so the broadcast address is
    reported as well — psutil gives it on Linux and Windows; elsewhere it is
    the arithmetic answer for the prefix. Empty when nothing could be read;
    hosts on an old agent simply carry no rows.
    """
    out: list[dict] = []
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        return out
    for iface, entries in addrs.items():
        if iface == "lo":
            continue
        mac = ""
        ipv4 = broadcast = ""
        netmask = ""
        for entry in entries:
            # AF_LINK on macOS, AF_PACKET on Linux — both expose .address
            fam_name = getattr(entry.family, "name", str(entry.family))
            if not mac and ("PACKET" in fam_name or "LINK" in fam_name):
                candidate = (entry.address or "").lower()
                if re.fullmatch(r"[0-9a-f:]{17}", candidate) \
                        and candidate != "00:00:00:00:00:00":
                    mac = candidate
            elif not ipv4 and "INET" in fam_name and not fam_name.endswith("6"):
                candidate = (entry.address or "").strip()
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                ipv4 = candidate
                netmask = (entry.netmask or "").strip()
                broadcast = (getattr(entry, "broadcast", "") or "").strip()
        if not (mac or ipv4):
            continue
        prefix_len = _prefix_length(netmask)
        out.append({
            "name": iface,
            "mac": mac,
            "ipv4": ipv4,
            "prefix": prefix_len,
            "broadcast": broadcast or _broadcast_for(ipv4, netmask),
        })
    return out


def _prefix_length(netmask: str) -> int | None:
    """A dotted netmask as a CIDR length, or None when it isn't one."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
    except ValueError:
        return None


def _broadcast_for(ipv4: str, netmask: str) -> str:
    """The subnet's directed broadcast, or "" when either part is unusable."""
    if not ipv4 or not netmask:
        return ""
    try:
        return str(ipaddress.IPv4Network(f"{ipv4}/{netmask}", strict=False)
                   .broadcast_address)
    except ValueError:
        return ""


def _read_disks() -> list[dict]:
    """Return a list of {device, size_bytes} for fixed disks."""
    disks: list[dict] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except Exception:
        return disks
    seen_devices: set[str] = set()
    for part in partitions:
        if not _is_real_disk(part):
            continue
        device = part.device
        if device in seen_devices:
            continue
        seen_devices.add(device)
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append({
                "device": device,
                "mount": part.mountpoint,
                "fstype": part.fstype,
                "size_bytes": int(usage.total),
            })
        except (PermissionError, OSError):
            continue
    return disks


def _detect_os_family(os_release: dict) -> str:
    """Map /etc/os-release ID/ID_LIKE into a coarse family bucket.

    Used by the server to derive ``os_family:debian`` style auto-tags.
    Returns ``""`` when we genuinely can't tell.
    """
    if platform.system() == "Darwin":
        return "macos"
    if platform.system() == "Windows":
        return "windows"
    raw_ids = (os_release.get("ID", "") + " " + os_release.get("ID_LIKE", "")).lower()
    if any(t in raw_ids for t in ("debian", "ubuntu")):
        return "debian"
    if any(t in raw_ids for t in ("rhel", "fedora", "centos", "rocky", "alma", "ol")):
        return "rhel"
    if "arch" in raw_ids:
        return "arch"
    if "alpine" in raw_ids:
        return "alpine"
    if "suse" in raw_ids:
        return "suse"
    return ""


def _normalize_arch(machine: str) -> str:
    """Map ``uname -m`` strings into amd64 / arm64 / arm / i386 / ``""``."""
    m = (machine or "").lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    if m.startswith("arm"):
        return "arm"
    if m in ("i386", "i686", "x86"):
        return "i386"
    return m or ""


# ---------------------------------------------------------------------------
# Runtime report (mig.2)
# ---------------------------------------------------------------------------

#: What a container leaves in /proc/1/cgroup. runc reports one of these lines
#: for pid 1; a systemd host's "0::/init.scope" never matches.
_CONTAINER_MARKERS = ("docker", "containerd", "kubepods")

#: Same default as AgentConfig.data_dir; the agent loop always passes its own.
_DEFAULT_DATA_DIR = "/var/lib/vigil-agent"


def runtime_report(data_dir: str | Path | None = None,
                   proc_root: Path = Path("/proc"),
                   dockerenv: Path = Path("/.dockerenv")) -> dict:
    """The inventory's ``runtime`` block for the 2027.1 upgrade wizard.

    Outside a container ``data_dir_persistent`` is null: on a host the data
    directory is plain disk, and that is not the question the wizard asks.
    """
    if not in_container(dockerenv, proc_root / "1" / "cgroup"):
        return {"container": False, "data_dir_persistent": None}
    mountinfo = _read_text(proc_root / "self" / "mountinfo")
    return {"container": True,
            "data_dir_persistent": data_dir_persistent(
                str(data_dir or _DEFAULT_DATA_DIR), mountinfo)}


def in_container(dockerenv: Path, cgroup: Path) -> bool:
    """``/.dockerenv`` or a container manager's line in pid 1's cgroup."""
    if dockerenv.exists():
        return True
    text = _read_text(cgroup)
    return any(marker in text for marker in _CONTAINER_MARKERS)


def data_dir_persistent(data_dir: str, mountinfo: str) -> bool | None:
    """False when *data_dir* sits on the container's root overlay mount.

    The longest mount point that prefixes *data_dir* is the mount it lives
    on; only ``/`` with fstype ``overlay`` — the storage driver's own layer —
    means the directory dies with the container. An unreadable mountinfo
    answers None, which the wizard treats as "not this problem".
    """
    target = _unescape_mount(str(data_dir))
    best_mount, best_fstype = "", ""
    for line in mountinfo.splitlines():
        parts = line.split()
        if len(parts) < 7:
            continue
        # mountinfo puts a variable-length run of optional fields between
        # the mount options and the fstype, closed by a bare "-".
        try:
            sep = parts.index("-", 6)
        except ValueError:
            fstype = parts[6]
        else:
            if sep + 1 >= len(parts):
                continue
            fstype = parts[sep + 1]
        mount_point = _unescape_mount(parts[4])
        if not _is_prefix_mount(mount_point, target):
            continue
        if len(mount_point) > len(best_mount):
            best_mount, best_fstype = mount_point, fstype
    if not best_mount:
        return None
    return not (best_mount == "/" and best_fstype == "overlay")


def _is_prefix_mount(mount: str, target: str) -> bool:
    """True when *target* is on *mount* — whole path segments only."""
    if mount == "/":
        return True
    return target == mount or target.startswith(mount.rstrip("/") + "/")


def _unescape_mount(text: str) -> str:
    """Undo the octal escapes mountinfo uses inside mount points."""
    for escaped, char in (("\\040", " "), ("\\011", "\t"),
                          ("\\012", "\n"), ("\\134", "\\")):
        text = text.replace(escaped, char)
    return text


def _read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


