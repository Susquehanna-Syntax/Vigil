"""Discovery scans for agent-less networks (S9 06b): the signed hand-off and the answer.

A poller is handed at most one scan, the oldest queued or sent one of its own,
inside its check-in response and signed with the task key like the device-check
list (vigil.signing). The answer — found hosts, or an error — comes back in a
later check-in and is stored here. Nothing schedules any of it: a check-in is
what times a scan out as well as what hands it out.
"""

import base64
import ipaddress
import json
import math
import time
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from vigil import pqsign, scoping
from vigil.signing import get_signing_key

from .crypto import decrypt_secret
from .models import DiscoveredHost, DiscoveryScan, Host

#: How long a poller may hold a scan without answering before it fails.
SCAN_ANSWER_TIMEOUT = timedelta(minutes=30)
#: Addresses one scan covers: the agent sweeps them in a bounded time.
MAX_ADDRESSES = 1024
#: Ports to try when the request names none — the common remote-admin set.
DEFAULT_PORTS = [22, 23, 80, 443, 445, 3389, 8080, 8443]
MAX_PORTS = 16
#: Queued or sent scans one poller may be holding at a time.
MAX_OPEN_SCANS_PER_POLLER = 3
#: Found hosts stored per scan; the agent sends at most this many anyway.
MAX_FOUND = 1024
MAX_NAME = 100
MAX_PORTS_PER_HOST = 16
NO_ANSWER = "The poller did not answer."
BAD_COMMUNITY = "The SNMP community could not be read; enter it again."


def _fail(scan: DiscoveryScan, error: str) -> None:
    scan.state = DiscoveryScan.State.FAILED
    scan.error = error[:200]
    scan.finished_at = now()
    scan.save(update_fields=["state", "error", "finished_at"])


def _not_a_network(raw):
    """True when *raw* is text that names no network at all.

    Checking rather than raising on the type keeps the refusal one sentence for
    every kind of bad cidr, as the API answers it; ValueError with a TypeError
    would split garbage text from a body whose cidr is a number.
    """
    return not isinstance(raw, str)


def validate_cidr(raw):
    """The normalised network text of a scannable ``cidr``, or ValueError.

    Pointed at the poller's own networks, never at someone else's, and it has
    to finish inside the deadline the agent works to.

    :raises ValueError: with the one sentence an API answer carries.
    """
    if _not_a_network(raw):
        raise ValueError("cidr must be a network such as 10.0.0.0/24")
    try:
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        raise ValueError("cidr must be a network such as 10.0.0.0/24") from None
    if net.version != 4:
        raise ValueError("only IPv4 networks can be scanned")
    if not net.is_private or net.is_loopback or net.is_multicast or net.is_unspecified:
        raise ValueError("only private networks can be scanned")
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"at most {MAX_ADDRESSES} addresses (a /22) per scan")
    return str(net)


def validate_ports(raw) -> list[int]:
    """The port list to scan: ``DEFAULT_PORTS`` when none was given.

    1..MAX_PORTS port numbers, de-duplicated in the order given; a bool is not
    a port number here even though Python says it is an int.
    """
    if raw is None:
        return list(DEFAULT_PORTS)
    if not isinstance(raw, list) or not (1 <= len(raw) <= MAX_PORTS):
        raise ValueError("ports must be a list of 1 to 16 port numbers")
    ports: list[int] = []
    for raw_port in raw:
        if isinstance(raw_port, bool) or not isinstance(raw_port, int) \
                or not (1 <= raw_port <= 65535):
            raise ValueError("ports must be a list of 1 to 16 port numbers")
        if raw_port not in ports:
            ports.append(raw_port)
    return ports


def signed_scan(host: Host, *, signed_pq: bool = False) -> dict:
    """The ``scan`` keys of this poller's check-in response, or {} when it has none.

    A scan the poller never answered fails first and is not handed out again;
    a queued scan becomes ``sent`` as it leaves. Only this poller's own scans
    are ever read or written — an agent cannot be steered onto another poller's
    work by naming its id.
    """
    if not host.agent_poller:
        return {}
    # Instance-wide like checks_for: the agent is authenticated by its own
    # token, and a check-in answers for one poller across every site (a device
    # or scan of another site must still be reachable to be handed out).
    with scoping.system(reason="agent check-in: this poller's own scans, whichever site made it"):
        current = now()
        stale = list(DiscoveryScan.objects.filter(
            poller=host, state=DiscoveryScan.State.SENT,
            sent_at__lt=current - SCAN_ANSWER_TIMEOUT))
        for scan in stale:
            _fail(scan, NO_ANSWER)
        scan = (DiscoveryScan.objects.filter(
            poller=host, state__in=[DiscoveryScan.State.QUEUED, DiscoveryScan.State.SENT])
            .order_by("created_at", "id").first())
        if scan is None:
            return {}
        if scan.state == DiscoveryScan.State.QUEUED:
            scan.state = DiscoveryScan.State.SENT
            scan.sent_at = current
            scan.save(update_fields=["state", "sent_at"])
        entry = {"id": str(scan.id), "cidr": scan.cidr, "ports": scan.ports}
        if scan.secret:
            community = decrypt_secret(scan.secret)
            if not community:
                # SECRET_KEY rotated since the scan was queued: fail it rather
                # than send a poller a scan it cannot finish, and say nothing
                # of the community itself.
                _fail(scan, BAD_COMMUNITY)
                return {}
            entry["community"] = community
    payload = {"v": 1, "type": "discovery-scan", "agent": host.token_fingerprint,
               "issued": int(time.time()), "scan": entry}
    canonical = json.dumps(payload, sort_keys=True).encode()
    signature = base64.b64encode(
        get_signing_key().sign(canonical).signature
    ).decode()
    body = {"scan": entry, "scan_issued": payload["issued"], "scan_sig": signature}
    if signed_pq:
        pqsign.add_pq_signature(body, "scan", canonical, pqsign.CTX_SCAN)
    return body


def _latency(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) and value >= 0 else None


def _ports(raw) -> list:
    if not isinstance(raw, list):
        return []
    ports = {p for p in raw if isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535}
    return sorted(ports)[:MAX_PORTS_PER_HOST]


def _text(value) -> str:
    """A name a device reported: printable characters only, cut to MAX_NAME."""
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value if c.isprintable())[:MAX_NAME]


def store_scan_result(host: Host, data) -> bool:
    """Store what a poller answered a scan with. Returns whether anything was stored.

    The scan must be this poller's own and still ``sent``; a scan already done
    or failed keeps its answer, so a repeat send cannot duplicate its rows.
    """
    if not isinstance(data, dict):
        return False
    try:
        scan_id = uuid.UUID(data.get("id"))
    except (TypeError, ValueError, AttributeError):   # not a string, or not a UUID
        return False
    with scoping.system(reason="agent check-in: this poller's own scan answer"), \
            transaction.atomic():
        scan = DiscoveryScan.objects.filter(poller=host, id=scan_id).first()
        if scan is None or scan.state != DiscoveryScan.State.SENT:
            return False
        # Parsed once: a cidr that is not a network answers no rows at all.
        try:
            network = ipaddress.ip_network(scan.cidr)
        except ValueError:
            network = None
        error = data.get("error")
        if isinstance(error, str):
            _fail(scan, error)
            return True
        rows = []
        seen: set[str] = set()
        found = data.get("found")
        for entry in (found if isinstance(found, list) else [])[:MAX_FOUND]:
            if not isinstance(entry, dict):
                continue
            raw_ip = entry.get("ip")
            if not isinstance(raw_ip, str):
                continue
            try:
                address = ipaddress.IPv4Address(raw_ip)
            except ValueError:      # a bad octet, or an empty one
                continue
            # A poller that answers outside the range it was given is lying
            # about a network it was never asked about; so is a repeated ip.
            if network is None or address not in network:
                continue
            text = str(address)
            if text in seen:
                continue
            seen.add(text)
            alive_by = entry.get("alive_by")
            rows.append(DiscoveredHost(
                scan=scan, ip=text,
                alive_by=alive_by if alive_by in ("ping", "tcp") else "tcp",
                latency_ms=_latency(entry.get("latency_ms")),
                open_ports=_ports(entry.get("open_ports")),
                name=_text(entry.get("name")),
                sys_name=_text(entry.get("sys_name")),
                sys_descr=_text(entry.get("sys_descr"))))
        DiscoveredHost.objects.bulk_create(rows)
        raw = data.get("scanned")
        scanned = raw if isinstance(raw, int) and not isinstance(raw, bool) else 0
        scan.state = DiscoveryScan.State.DONE
        scan.scanned = max(0, scanned)
        scan.truncated = data.get("truncated") if isinstance(data.get("truncated"), bool) else False
        scan.finished_at = now()
        scan.save(update_fields=["state", "scanned", "truncated", "finished_at"])
    return True
