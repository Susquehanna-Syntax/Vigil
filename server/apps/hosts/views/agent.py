"""apps.hosts.views: agent views (split from the old single module, unchanged)."""
from datetime import timedelta

from drf_spectacular.utils import extend_schema

from ..api_schema import (HostsCheckinBodySerializer, HostsCheckinSerializer,
                          HostsCheckPendingSerializer, HostsCheckPendingTokenSerializer,
                          HostsErrorSerializer, HostsHostSerializer,
                          HostsRegisterResponseSerializer, HostsRegisterSerializer,
                          HostsTransportAckBodySerializer, HostsTransportAckSerializer)
from .. import agent_keys
from ..agent_signature import HEADER_META, verify_signature
from ..device_checks import signed_check_list, store_check_results
from ..discovery import signed_scan, store_scan_result
from ..hostnames import is_valid_hostname
from ..versions import agent_supported
from ._common import *  # noqa: F401,F403


def _agent_support(agent_version: str) -> dict:
    """The supported-agent window this server declares, and where the agent
    reporting ``agent_version`` sits in it (issue #67).

    Keyed to each check-in because an agent may be mid-self-update: what it
    runs is whatever its latest report said. Below the minimum an agent is
    flagged; nothing here refuses a task — see docs/wire-protocol.md.
    """
    from django.conf import settings

    minimum = getattr(settings, "VIGIL_AGENT_MIN_SUPPORTED", "") or ""
    current = getattr(settings, "VIGIL_AGENT_VERSION", "") or ""
    return {"minimum": minimum, "current": current,
            "supported": agent_supported(agent_version, minimum)}


#: The outcomes an agent may report for a self-update (agent update_guard).
AGENT_UPDATE_STATES = ("confirmed", "rolled_back", "not_applied")


def _agent_update_outcome(raw) -> dict | None:
    """The ``agent_update`` a check-in carried, cleaned, or None when it
    carried none or one that is not an outcome. Every value is the agent's
    own claim about itself: it is stored for display and never trusted to
    decide what the host may do."""
    if not isinstance(raw, dict) or raw.get("state") not in AGENT_UPDATE_STATES:
        return None

    def text(key, limit):
        value = raw.get(key)
        return " ".join(value.split())[:limit] if isinstance(value, str) else ""

    return {"state": raw["state"], "from_version": text("from_version", 50),
            "to_version": text("to_version", 50), "running": text("running", 50),
            "reason": text("reason", 300), "at": now().isoformat()}


#: How far back a rolled-back or not-applied report reaches for the
#: update_agent task it is about.
AGENT_UPDATE_REPORT_WINDOW = timedelta(hours=24)

#: The prefix of the alert a rolled-back update raises; also how the alert is found again.
AGENT_UPDATE_ROLLBACK_ALERT = "Agent update rolled back:"


def _register_agent_key(request, existing, raw_body: bytes):
    """This register's Ed25519 key (issue #66), as (base64, id) or None.

    Only a key that signed this very request counts. Any other is ignored, not
    refused: the host's first signed check-in enrols it. A host that already has
    a key keeps it: re-registering with a different one is refused rather than
    silently moving every future signature to another identity. Returns
    (key, None) or (None, error Response).
    """
    incoming = host_agent_key(request.data.get("public_key"))
    if incoming and not verify_signature(
            request.META.get(HEADER_META), *incoming, request.method,
            request.get_full_path(), raw_body)[0]:
        incoming = None
    if incoming and existing and existing.agent_pubkey \
            and incoming[0] != existing.agent_pubkey:
        return None, Response(
            {"error": "agent key already registered; rotate with a signed request"},
            status=409,
        )
    return incoming, None


def _record_agent_update_outcome(host, outcome: dict) -> None:
    """Carry an agent's update outcome into run history and the rollout gate.

    The update_agent task completed when the new binary was handed off, so a
    rollback that comes later would look like a success everywhere. A
    rolled_back or not_applied report therefore fails that task (once), and
    its run is recomputed; a rolled_back report also raises an alert, which
    a later confirmed report resolves. confirmed changes no task.
    """
    from apps.alerts.models import Alert as _Alert
    from apps.tasks.models import Task
    from apps.tasks.summary import run_outcome

    state = outcome["state"]
    reason = outcome["reason"]

    if state in ("rolled_back", "not_applied"):
        task = (Task.objects.filter(
                    host=host, action="update_agent", state=Task.State.COMPLETED,
                    completed_at__gte=now() - AGENT_UPDATE_REPORT_WINDOW)
                .order_by("-completed_at").first())
        if task is not None:
            line = (f"Rolled back on the host: {reason}" if state == "rolled_back"
                    else f"The update did not take effect: {reason}")
            task.state = Task.State.FAILED
            task.result_output = (f"{task.result_output}\n{line}" if task.result_output else line)
            task.save(update_fields=["state", "result_output"])
            if task.run_id is not None:
                run = task.run
                rows = run.tasks.values_list("state", "on_failure")
                recomputed = run_outcome(rows)
                if run.state != recomputed:
                    run.state = recomputed
                    run.save(update_fields=["state"])

    if state == "rolled_back":
        open_alert = _Alert.objects.filter(
            host=host, rule=None,
            state__in=[_Alert.State.FIRING, _Alert.State.ACKNOWLEDGED],
            message__startswith=AGENT_UPDATE_ROLLBACK_ALERT,
        ).exists()
        if not open_alert:
            _Alert.objects.create(
                host=host,
                rule=None,
                state=_Alert.State.FIRING,
                severity="warning",
                message=(f"{AGENT_UPDATE_ROLLBACK_ALERT} {host.hostname} returned to "
                         f"v{outcome['from_version']} from v{outcome['to_version']}: {reason}"),
                metric_value=None,
                fix_context={"host_id": str(host.id), "hostname": host.hostname},
            )
    elif state == "confirmed":
        _Alert.objects.filter(
            host=host, rule=None,
            state__in=[_Alert.State.FIRING, _Alert.State.ACKNOWLEDGED],
            message__startswith=AGENT_UPDATE_ROLLBACK_ALERT,
        ).update(state=_Alert.State.RESOLVED, resolved_at=now())


def _resolve_enrollment_key(raw: str):
    """The live EnrollmentKey for a presented plaintext key, else None.

    Shape, hash lookup and liveness in one go: every miss answers the same
    403 at the caller, so the response never says which part failed.
    """
    import hashlib

    from apps.agentprofiles.models import EnrollmentKey
    from ..models import TOKEN_RE

    if not raw or not TOKEN_RE.match(raw):
        return None
    key = EnrollmentKey.objects.filter(
        token_hash=hashlib.sha256(raw.encode("utf-8")).hexdigest()).first()
    if key is None or key.revoked_at is not None:
        return None
    if key.expires_at is not None and key.expires_at <= now():
        return None
    return key


def _claim_enrollment_key(key) -> bool:
    """Consume one use of the key; False when the row no longer allows it.

    A fleet installs in parallel, so the claim is a conditional UPDATE and
    its rowcount is the lock: two hosts can never share the last use of a
    capped key, the same way EnrollConfig claims its one-time token.
    """
    from django.db.models import F, Q

    from apps.agentprofiles.models import EnrollmentKey

    return EnrollmentKey.objects.filter(
        pk=key.pk, revoked_at__isnull=True,
    ).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now())).filter(
        Q(max_uses__isnull=True) | Q(uses__lt=F("max_uses")),
    ).update(uses=F("uses") + 1) == 1


@scoping.system_view(reason="agent enrolment: a new host registers with no user")
@extend_schema(request=HostsRegisterSerializer, responses={
    201: HostsRegisterResponseSerializer, 200: HostsRegisterResponseSerializer,
    400: HostsErrorSerializer, 403: HostsErrorSerializer})
@api_view(["POST"])
@permission_classes([AllowAny])
@throttle_classes([_RegisterRateThrottle])
def register(request):
    """Register a new agent. Creates a pending Host awaiting admin approval.

    ``enroll_key`` (issue #99) is optional and additive: an old agent sends
    nothing and behaves exactly as before. A live key claims one use and, if
    it is an auto-approve key, the host skips the queue.
    """
    raw_body = request.body  # read before request.data, which consumes it
    token = request.data.get("agent_token", "").strip()
    hostname = request.data.get("hostname", "").strip()

    if not token or not hostname:
        return Response(
            {"error": "agent_token and hostname are required"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if len(token) > _MAX_TOKEN_LEN or len(hostname) > _MAX_HOSTNAME_LEN:
        return Response(
            {"error": "Field value too long"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not is_valid_hostname(hostname):
        # The name is written into installer answer files and .rdp files, so
        # a newline here is a new instruction in the next rebuild's kickstart.
        return Response(
            {"error": "hostname is not a valid host name"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    from ..models import TOKEN_RE
    if not TOKEN_RE.match(token):
        # Tokens are stored hashed; one shaped like anything else (a stored
        # hash included) is refused rather than guessed at.
        return Response({"error": "agent_token must be 16-128 letters, digits, '-' or '_'"},
                        status=status.HTTP_400_BAD_REQUEST)

    machine_id = str(request.data.get("machine_id") or "").strip()[:200]

    # The installers used to leave this literal string in agent.yml for the
    # operator to replace. Since the server stores whatever token an agent
    # presents, an agent started before that edit authenticated with a value
    # published in the install script itself — and because this endpoint is
    # idempotent on the token, a second machine presenting it inherited the
    # first host's already-approved identity, with no admin action and no new
    # pending record. Refusing it here closes that path.
    #
    # Deliberately only on registration: an existing host stuck on this token
    # keeps checking in and keeps being monitored. Breaking ingest to punish a
    # weak credential would be the worse failure, and rotating it is an
    # operator action, not something to force mid-flight.
    if token in PLACEHOLDER_AGENT_TOKENS:
        logger.warning(
            "Refused registration for %r using a placeholder agent token. "
            "Reinstall the agent so the installer generates one.", hostname,
        )
        return Response(
            {
                "error": (
                    "That agent token is the installer's placeholder, which is "
                    "public. Reinstall the agent so a real token is generated, "
                    "or set one explicitly via VIGIL_TOKEN."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # Idempotent: if the token already exists, return current status. The
    # agent's own Ed25519 key (issue #66) is checked against what is on file
    # before anything is written: a request that cannot be honoured changes
    # nothing.
    existing = Host.objects.by_token(token).first()
    incoming_key, key_error = _register_agent_key(request, existing, raw_body)
    if key_error is not None:
        return key_error
    if existing:
        # Filled in when missing, never changed: a different machine ID under a
        # known token is the check-in's to judge.
        if machine_id and not existing.machine_id:
            existing.machine_id = machine_id
            existing.save(update_fields=["machine_id"])
        return Response(
            {"id": str(existing.id), "status": existing.status},
            status=status.HTTP_200_OK,
        )

    # Only a new host needs its key. An agent registers on every start with
    # whatever agent.yml holds, so the hosts a key enrolled returned above
    # and keep working after the key is revoked or runs out.
    enroll_key_raw = str(request.data.get("enroll_key") or "").strip()
    enrollment_key = None
    if enroll_key_raw:
        enrollment_key = _resolve_enrollment_key(enroll_key_raw)
        if enrollment_key is None:
            return Response({"error": "enrollment key is not valid"},
                            status=status.HTTP_403_FORBIDDEN)

    # If the claim loses a race, nothing was created.
    if enrollment_key is not None and not _claim_enrollment_key(enrollment_key):
        return Response({"error": "enrollment key is not valid"},
                        status=status.HTTP_403_FORBIDDEN)

    seed_tags = _normalize_tags(_namespace_agent_tags(request.data.get("tags")))

    host = Host.objects.create(
        hostname=hostname,
        os=request.data.get("os", "")[:100],
        kernel=request.data.get("kernel", "")[:100],
        ip_address=request.META.get("REMOTE_ADDR"),
        agent_token=token,
        machine_id=machine_id,
        status=Host.Status.PENDING,
        tags=seed_tags,
        # A host that enrols with a key has had one since its first boot, so
        # the check-in window is already shut behind it. One that arrives with
        # no key leaves the window open for the upgraded agent to walk through.
        agent_pubkey=incoming_key[0] if incoming_key else "",
        agent_key_id=incoming_key[1] if incoming_key else "",
        agent_key_registered_at=now() if incoming_key else None,
        agent_key_enrol_open=incoming_key is None,
    )

    if enrollment_key is not None:
        # The key's site lands the host there only with the sites feature
        # licensed; on Community the row stays unassigned and carries the
        # key's name as a provenance tag instead.
        from vigil.licensing import has_feature
        if enrollment_key.site_id and has_feature("sites"):
            scoping.place(host, enrollment_key.site_id)
        else:
            host.tags = _normalize_tags(host.tags + [f"key:{enrollment_key.name}"])
            host.save(update_fields=["tags"])
        if enrollment_key.auto_approve:
            # Fleet installs skip the queue, but not the approve path.
            from .hosts import _approve_host
            host, _ = _approve_host(request, host, approved_by=None)

    return Response(
        {"id": str(host.id), "status": host.status},
        status=status.HTTP_201_CREATED,
    )


def _ship_response_keys(host):
    """The check-in keys apps.logs adds for agents that understand them.

    Absent unless the agent advertised the feature — an old agent must not
    meet a key it would choke on. The rules and the scope-crossing live in
    apps.logs.rules.
    """
    from apps.logs.rules import SHIP_FEATURE, cursor_payload, ship_payload
    if SHIP_FEATURE not in set(host.agent_features or []):
        return {}
    keys = {"log_ship": ship_payload(host)}
    if cursors := cursor_payload(host):
        keys["log_cursors"] = cursors
    return keys


def _pq_binding(host) -> dict | None:
    """The ``{"pq", "sig"}`` statement binding this server's PQ key to its
    Ed25519 one, when what this host is sent carries an ML-DSA signature too:
    its agent understands both, and this install has a key to make one with."""
    if {"signed_v2", "signed_pq"} <= set(host.agent_features or []):
        return pq_key_statement()
    return None


def _hand_over_tasks(host, *, signed_pq: bool, action: str | None = None) -> list[dict]:
    """This host's due tasks, signed for it and marked dispatched. With
    *action*, only tasks of that action; the rest stay pending."""
    # Sign and hand off any pending tasks. Two gates apply before dispatch:
    #   1. ``not_before`` — used to space out retries by retry_delay_seconds
    #   2. ``schedule.window`` — agents only receive tasks during the
    #      configured maintenance window. Tasks outside the window remain
    #      PENDING and are picked up at the next eligible checkin.
    from apps.instance.config import setting as instance_setting
    current = now()
    _tz_name = instance_setting("VIGIL_TIMEZONE")
    try:
        _tz = zoneinfo.ZoneInfo(_tz_name)
        _local = current.astimezone(_tz)
    except Exception:
        _local = current
    eligible: list[Task] = []
    pending = Task.objects.filter(host=host, state=Task.State.PENDING)
    if action is not None:
        pending = pending.filter(action=action)
    candidates = list(pending)
    if candidates:
        # Safety gate before the window check: a deferral-bearing reboot must
        # never reach an agent too old to honour it. Refused tasks fail now;
        # everything else follows the normal not_before / window path.
        _refuse_outdated_reboot(host)
        # The feature gate: a task whose params carry a `relevant:` block must
        # never reach an agent that cannot understand it (it would ignore the
        # block and run the fix on every host). Same shape as the reboot gate.
        _refuse_unsupported_features(host)
        # Re-query: the gates saved state on their own querysets, and the
        # in-memory candidates above are stale copies the bulk DISPATCHED
        # update below would resurrect.
        candidates = list(pending.all())
        weekday = _local.weekday()
        hour = _local.hour
        minute = _local.minute
        for task in candidates:
            if task.expires_at is not None and task.expires_at <= current:
                # The hunt's stays_open has elapsed; the sweep expires it.
                continue
            if task.not_before and task.not_before > current:
                continue
            if not schedule_window_active(task.schedule, weekday=weekday, hour=hour, minute=minute):
                continue
            eligible.append(task)

    # host.agent_features already holds this body's list (ingest above), or the
    # last one reported when the body has none.
    features = set(host.agent_features or [])
    # An agent that understands v2 gets a signature over the dispatch time and
    # its own identity too (SEC-4), and refuses anything less. One that also
    # understands ML-DSA gets a second signature over those very same bytes —
    # hybrid, not replaceable.
    signed_v2 = "signed_v2" in features

    tasks_payload = []
    if eligible:
        # Snapshot a single dispatch timestamp so every task in this checkin
        # response gets the same reference time and the DB write matches what
        # the agent receives.
        dispatch_ts = now()
        dispatch_iso = dispatch_ts.isoformat()
        from apps.escrow.tasks import wire_params
        from apps.localadmin import rotation

        for task in eligible:
            # A sealed credential opens only here, into the in-memory params
            # that are signed and sent; the row keeps the sealed form.
            task.params = (rotation.wire_params(task, host) if task.action == rotation.ACTION
                           else wire_params(task, host))
            if signed_v2:
                signature = sign_task_v2(task, dispatch_iso, host.token_fingerprint)
            else:
                if not task.signature:
                    task.signature = sign_task(task)
                    task.save(update_fields=["signature"])
                signature = task.signature
            tasks_payload.append(
                {
                    "id": str(task.id),
                    "host_id": str(task.host_id),
                    "action": task.action,
                    "params": task.params,
                    "nonce": task.nonce,
                    "signature": signature,
                    **({"sig_v": 2} if signed_v2 else {}),
                    **({"sig_pq": sign_task_pq(task, dispatch_iso, host.token_fingerprint)}
                       if signed_pq else {}),
                    "ttl_seconds": task.ttl_seconds,
                    # ``dispatched_at`` is what the agent uses for TTL — it
                    # represents when the signed payload went on the wire, so
                    # a task that waited days for a schedule.window can still
                    # be processed. ``created_at`` is kept for older agents
                    # but should not be used as a freshness proof.
                    "dispatched_at": dispatch_iso,
                    "created_at": task.created_at.isoformat(),
                }
            )
        Task.objects.filter(id__in=[t.id for t in eligible]).update(
            state=Task.State.DISPATCHED, dispatched_at=dispatch_ts
        )
    return tasks_payload


#: How long a host waits before the server queues it another agent update of its
#: own accord. An update that keeps failing must not be retried at every check-in.
AUTO_UPDATE_EVERY = timedelta(hours=24)


def _queue_key_upgrade(host) -> None:
    """Queue the agent update that gives an old agent a signing key, once a day
    at most. Nobody asked for it, so ``requested_by`` is empty."""
    from apps.agent_dist.views import all_binary_sha256

    if (host.mode == Host.Mode.MONITOR           # its agent refuses every task
            or agent_keys.FEATURE in (host.agent_features or [])  # already new enough
            or Task.objects.filter(host=host, action="update_agent",
                                   created_at__gte=now() - AUTO_UPDATE_EVERY).exists()):
        return
    if digests := all_binary_sha256():
        Task.objects.create(
            host=host, requested_by=None, action="update_agent",
            params={"binary_sha256": digests}, risk_level=Task.RiskLevel.STANDARD,
            state=Task.State.PENDING, nonce=secrets.token_hex(32))


def _limited_checkin(host, data):
    """The answer to a check-in that proved only that somebody holds the token,
    on an install that no longer takes that as proof (VIGIL_AGENT_LEGACY_BEARER).

    Nothing it reports is stored and no task but the agent upgrade is handed
    out. The host still counts as seen, and an agent whose key was revoked may
    offer its new one.
    """
    with transaction.atomic():
        current = (Host.objects.select_for_update(of=("self",)).filter(pk=host.pk).first())
        if current is None or current.agent_token != host.agent_token:
            return Response({"error": "Invalid agent token"},
                            status=status.HTTP_401_UNAUTHORIZED)
        host = current
        host.last_checkin = now()
        agent_keys.update_from_checkin(host, data, signed_kid="")
        host.save(update_fields=["last_checkin", "updated_at", *agent_keys.KEY_FIELDS])

    binding = _pq_binding(host)
    answer = {"status": "pending", "auth": "token-only", "tasks": [],
              **agent_keys.statement(host, signed_pq=binding is not None)}
    if host.status in (Host.Status.PENDING, Host.Status.REJECTED):
        return Response(answer)
    _queue_key_upgrade(host)
    return Response({
        **answer,
        "status": "ok",
        "public_key": get_public_key_b64(),
        **({"public_key_pq": binding} if binding is not None else {}),
        "tasks": _hand_over_tasks(host, signed_pq=binding is not None, action="update_agent"),
    })


#: What a check-in decides on but does not own: people, approval and key
#: enrolment change these, so they are read again under the lock before saving.
_DECIDED_ELSEWHERE = ("status", "tags", "agent_token", *agent_keys.KEY_FIELDS)


def _stored_values(host) -> dict:
    """Every column of *host* as it stands on the instance, by field name."""
    return {f.name: getattr(host, f.attname) for f in host._meta.concrete_fields}


# ── One check-in, step by step: checkin() below runs these in this order ──────
#
# A _take_* step changes `host` in memory, _save_host writes what changed, and the
# _store_* steps after it write the rest. In all of them, a value the agent did
# not send leaves the stored one alone.

def _take_identity(request, host, data):
    """Who and where the host is: its names, address and machine ID."""
    # Update host metadata from the payload
    host.last_checkin = now()
    host.last_relay_id = getattr(request, "vigil_relay_id", None)
    # IP is taken from the connection, never the agent-supplied body: a rogue
    # agent must not be able to steer Nessus scans or .rdp targets at hosts it
    # does not own. Matches register() above.
    if remote_addr := request.META.get("REMOTE_ADDR"):
        host.ip_address = remote_addr
    for field in ("hostname", "os", "kernel"):
        if not (val := data.get(field)):
            continue
        # Rejected outright at registration; a check-in carrying a bad one
        # (an agent predating the check) keeps the name already stored rather
        # than adopting it.
        if field == "hostname" and not is_valid_hostname(val):
            logger.warning("Ignoring invalid hostname %r from host %s",
                           val, host.pk)
            continue
        setattr(host, field, val)
    if val := str(data.get("machine_id") or "").strip()[:200]:
        host.machine_id = val


def _take_mode(host, data):
    """The mode the agent runs in, which only its own config decides."""
    # Sync mode from agent config so the server always reflects what the agent
    # will accept. This is the design and stays: CLAUDE.md is explicit that the
    # agent's mode is authoritative, and 07b of the M6 audit confirmed nothing
    # the server sends can change it — so a host claiming full_control it does
    # not have receives tasks its own allowlist then refuses. It cannot
    # escalate; it can only misrepresent itself.
    #
    # But mode decides what an operator believes they can deploy where, so a
    # change to it is worth a line in the log. Silently accepting a host that
    # went from monitor to full_control is how an operator ends up targeting a
    # machine on the strength of something the machine said about itself.
    if agent_mode := data.get("mode"):
        valid_modes = {m.value for m in Host.Mode}
        if agent_mode in valid_modes:
            if agent_mode != host.mode:
                logger.info(
                    "host %s reported a mode change: %s -> %s",
                    host.hostname, host.mode, agent_mode)
            host.mode = agent_mode
        else:
            logger.warning(
                "host %s reported an unknown mode %r — keeping %s",
                host.hostname, agent_mode, host.mode)


#: What the agent.yml of a host allows, by the name in a check-in: the host field
#: that keeps it. Written only from the agent's own check-in, never from the
#: dashboard, so that nobody can switch one on for a machine from here.
_LOCAL_SWITCHES = {
    "allow_reprovision": "agent_allow_reprovision",
    "allow_remote_shell": "agent_allow_remote_shell",
    "allow_remote_desktop": "agent_allow_remote_desktop",
    "allow_device_lock": "agent_allow_device_lock",
    "allow_device_wipe": "agent_allow_device_wipe",
    "allow_recovery_escrow": "agent_allow_recovery_escrow",
    "allow_local_admin": "agent_allow_local_admin",
    "allow_baseline_enforce": "agent_allow_baseline_enforce",
    "runs_as_root": "agent_runs_as_root",   # absent on Windows
    "poller": "agent_poller",               # polls devices that have no agent
}


def _take_agent_settings(host, data):
    """The agent's version, next signing key, allowlist and local switches."""
    if agent_ver := data.get("vigil_version"):
        host.agent_version = str(agent_ver)[:50]

    # The next signing key this agent says it holds (sprint M3 phase 3). Only
    # a well-formed public key is stored; it decides nothing on its own, it
    # only tells `signing_key rotate` who is ready.
    ack = data.get("key_ack")
    if isinstance(ack, str) and len(ack) == 44 and ack.endswith("="):
        host.signing_key_ack = ack

    # The allowlist the agent will enforce. Anything malformed leaves the stored
    # value alone rather than wiping what a good check-in said.
    raw_allow = data.get("allowlist")
    if (isinstance(raw_allow, list) and len(raw_allow) <= 200
            and all(isinstance(a, str) and 0 < len(a) <= 60 for a in raw_allow)):
        host.agent_allowlist = sorted(set(raw_allow))
    for reported, field in _LOCAL_SWITCHES.items():
        # Booleans only: the string "false" is not consent.
        if isinstance(data.get(reported), bool):
            setattr(host, field, data[reported])


def _recheck_version_alerts(host):
    """The agent runs another version than at its last check-in: look at its
    "outdated" alerts now, in the background, not at the next hourly check."""
    from apps.alerts.tasks import recheck_agent_version

    transaction.on_commit(lambda: recheck_agent_version.delay(str(host.pk)), robust=True)


def _take_update_outcome(host, data):
    """How the agent's last update of itself went, if it says."""
    if (outcome := _agent_update_outcome(data.get("agent_update"))) is not None:
        host.agent_update = outcome
        if outcome["state"] != "confirmed":
            logger.warning("host %s: agent update %s -> %s %s: %s", host.hostname,
                           outcome["from_version"], outcome["to_version"],
                           outcome["state"], outcome["reason"])
        # Failing a task and raising an alert act on the install, so they wait
        # for approval like every other effect of a check-in. Storing the
        # outcome for display above does not.
        if host.status not in (Host.Status.PENDING, Host.Status.REJECTED):
            _record_agent_update_outcome(host, outcome)


def _take_features(host, data):
    """What this agent understands, and whether the host needs a reboot."""
    if data.get("features") is not None:
        # A list of short strings the agent understands (task-language
        # features). Anything else is treated as absent: a corrupt payload
        # must not silently grant features the agent never advertised.
        host.agent_features = _normalize_agent_features(
            data.get("features"), data.get("features_more"))

    # reboot_required: an ABSENT key means the agent is too old to report
    # it — leave the stored value alone. An explicit False does write.
    if data.get("reboot_required") is not None:
        host.reboot_required = bool(data["reboot_required"])


def _save_host(request, host, data, stored, machine_changed):
    """Write what this check-in changed. Returns the answer to send instead when
    somebody deleted, rejected or re-keyed the host in the meantime, else None."""
    # Only what this check-in changed is written, over a fresh look at the
    # fields others change too. The request read the host before doing all of
    # the above: saving the whole row from that copy would undo an approval or
    # a tag edit made in between, and bring back a row deleted meanwhile.
    with transaction.atomic():
        current = (Host.objects.select_for_update(of=("self",))
                   .filter(pk=host.pk).only(*_DECIDED_ELSEWHERE).first())
        if current is None:
            # Approval folded this enrolment into the machine's earlier row,
            # which now owns the token; the next check-in lands there.
            return Response({"status": "pending", "tasks": []})
        if current.status == Host.Status.REJECTED:
            return Response({"error": "Host enrollment has been rejected"},
                            status=status.HTTP_403_FORBIDDEN)
        if current.agent_token != stored["agent_token"]:
            return Response({"error": "Invalid agent token"},
                            status=status.HTTP_401_UNAUTHORIZED)
        for name in _DECIDED_ELSEWHERE:
            stored[name] = getattr(current, name)
            setattr(host, name, stored[name])

        # The agent's Ed25519 key (issue #66): its first one, or the new one an
        # admin asked for.
        agent_keys.update_from_checkin(host, data, request.vigil_signed_kid)

        # An approval is for one machine. Another one using its credentials (a
        # cloned disk, a copied config) waits for a person like any newcomer.
        reapprove = machine_changed and host.status not in (
            Host.Status.PENDING, Host.Status.REJECTED)
        if reapprove:
            host.status = Host.Status.PENDING

        # Merge tags advertised by the agent.yml — namespaced under agent:*
        # so a rogue agent can't impersonate operator-set tags used for
        # deploy targeting. Server-side tags always win.
        if "tags" in data:
            host.tags = _normalize_tags(
                _namespace_agent_tags(data.get("tags")), existing=host.tags
            )

        # A previously offline host that successfully checks in is back online
        if host.status == Host.Status.OFFLINE:
            host.status = Host.Status.ONLINE
            from apps.alerts.models import Alert as _Alert
            from apps.alerts.tasks import OFFLINE_PREFIX
            # Acknowledged counts too: someone saying "I know" does not keep the
            # alert open after the host is back. The resolved notice is owed, not
            # sent: a slow channel must not hold up this check-in, so the
            # stale-host job sends it (alerts.tasks._send_owed_resolutions).
            _Alert.objects.filter(
                host=host,
                rule=None,
                state__in=[_Alert.State.FIRING, _Alert.State.ACKNOWLEDGED],
                message__startswith=OFFLINE_PREFIX,
            ).update(state=_Alert.State.RESOLVED, resolved_at=now(), resolve_pending=True)

        # Auto-tag based on intrinsic facts (OS family, mode). Runs after the
        # agent.yml merge so derived tags appear alongside operator-set ones.
        host.tags = merge_auto_tags(host)

        host.save(update_fields=sorted(
            {name for name, value in _stored_values(host).items() if value != stored[name]}
            | {"status", "tags", "last_checkin", "updated_at"}))
        if reapprove:
            agent_keys.raise_identity_alert(host, stored["machine_id"], host.machine_id)
    if reapprove:
        agent_keys.end_sessions(host, "the host needs approval again")


def _store_polled(host, data):
    """What a poller found on the devices and networks it was asked to look at."""
    # S9: results for the device checks this host polled. Stored after the save above
    # (which may have brought the host back online), so the assignment sees it as online.
    if host.status not in (Host.Status.PENDING, Host.Status.REJECTED):
        store_check_results(host, data.get("check_results"))
        # S9 06b: this poller's answer to the discovery scan it was handed.
        if host.agent_poller:
            store_scan_result(host, data.get("scan_result"))


def _count_or_none(value):
    """A number above zero that an agent reported, or None."""
    try:
        return int(value or 0) or None
    except (TypeError, ValueError):
        return None


def _store_inventory(host, inv_payload):
    """Hardware and operating system. Sent now and then, not at every check-in.
    Custom columns, filled by collector tasks, are kept."""
    inv, _ = HostInventory.objects.get_or_create(host=host)
    inv.mac_addresses = inv_payload.get("mac_addresses") or {}
    inv.ram_total_bytes = _count_or_none(inv_payload.get("ram_total_bytes"))
    inv.cpu_model = (inv_payload.get("cpu_model") or "")[:255]
    inv.cpu_cores = _count_or_none(inv_payload.get("cpu_cores"))
    inv.service_tag = (inv_payload.get("service_tag") or "")[:120]
    inv.manufacturer = (inv_payload.get("manufacturer") or "")[:120]
    inv.model_name = (inv_payload.get("model") or inv_payload.get("model_name") or "")[:160]
    inv.os_name = (inv_payload.get("os_name") or "")[:200]
    inv.os_version = (inv_payload.get("os_version") or "")[:120]
    inv.kernel_version = (inv_payload.get("kernel_version") or "")[:120]
    inv.architecture = (inv_payload.get("architecture") or "")[:32]
    inv.uptime_seconds = _count_or_none(inv_payload.get("uptime_seconds"))
    inv.last_logged_user = (inv_payload.get("last_logged_user") or "")[:120]
    inv.bios_version = (inv_payload.get("bios_version") or "")[:120]
    inv.bios_date = (inv_payload.get("bios_date") or "")[:50]
    inv.system_timezone = (inv_payload.get("system_timezone") or "")[:80]
    disks = inv_payload.get("disks") or []
    inv.disks = disks if isinstance(disks, list) else []
    runtime = inv_payload.get("runtime")
    if isinstance(runtime, dict):
        # mig.2: the agent's runtime block lives in the inventory's
        # free-form JSON rather than a new column. The wizard reads it
        # back; an agent too old to send it simply leaves the last value.
        persistent = runtime.get("data_dir_persistent")
        custom = dict(inv.custom_columns or {})
        custom["runtime"] = {
            "container": bool(runtime.get("container")),
            "data_dir_persistent": persistent if isinstance(persistent, bool) else None,
        }
        inv.custom_columns = custom
    # WOL peer picking (2027.1 wol.1a): per-interface MAC/IPv4/prefix/
    # broadcast. Absent on an old agent → empty, so a host never keeps
    # rows for interfaces it no longer has.
    inv.interfaces = _wol_interfaces(inv_payload.get("interfaces"))
    inv.save()

    # Auto-classified tags — sync os:/os_family:/pkg:/arch: values
    # into Host.tags so target_tags filters and conditional template
    # branches have something to match. User-set tags are preserved;
    # only the colon-prefixed namespace we manage gets refreshed.
    _sync_host_auto_tags(host, inv_payload)


def _store_windows_updates(host, win):
    """How many Windows updates wait. A host that cannot count them does not say."""
    host.windows_updates = {
        key: int(win.get(key) or 0)
        for key in ("pending", "critical", "important", "reboot_required")
    }
    host.windows_updates_at = now()
    host.save(update_fields=["windows_updates", "windows_updates_at"])


def _store_engines(host, engines):
    """Which container engines run on the host."""
    clean = []
    for e in engines[:8]:
        if isinstance(e, dict) and e.get("kind") in ("docker", "podman"):
            clean.append({"kind": e["kind"], "version": str(e.get("version") or "")[:40],
                          "api_version": str(e.get("api_version") or "")[:10],
                          "rootless": bool(e.get("rootless")),
                          **({"uid": e["uid"]} if isinstance(e.get("uid"), int) else {})})
    host.container_engines = clean
    host.save(update_fields=["container_engines"])


def _store_containers(host, containers_payload):
    """Replace the host's containers with this snapshot. An empty list means none
    are left; a host without Docker does not send one."""
    rows = []
    for c in containers_payload:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "")[:200]
        if not name:
            continue
        rows.append(DockerContainer(
            host=host,
            container_id=str(c.get("container_id") or c.get("id") or "")[:64],
            name=name,
            image=str(c.get("image") or "")[:255],
            state=str(c.get("state") or "")[:20],
            status=str(c.get("status") or "")[:120],
            stack=str(c.get("stack") or "")[:200],
            service=str(c.get("service") or "")[:200],
            cpu_percent=_safe_float(c.get("cpu_percent")),
            mem_usage_bytes=_safe_int(c.get("mem_usage_bytes")),
            mem_limit_bytes=_safe_int(c.get("mem_limit_bytes")),
            mem_percent=_safe_float(c.get("mem_percent")),
            ports=c.get("ports") if isinstance(c.get("ports"), list) else [],
            image_id=str(c.get("image_id") or "")[:80],
            image_digest=str(c.get("image_digest") or "")[:300],
            restart_policy=str(c.get("restart_policy") or "")[:40],
            config_hash=str(c.get("config_hash") or "")[:80],
            networks=_edge_list(c.get("networks"), 16),
            mounts=_edge_list(c.get("mounts"), 32),
        ))
    if len(rows) > MAX_CONTAINERS_PER_CHECKIN:
        logger.warning(
            "host %s reported %d containers; keeping the first %d",
            host.hostname, len(rows), MAX_CONTAINERS_PER_CHECKIN)
        rows = rows[:MAX_CONTAINERS_PER_CHECKIN]
    with transaction.atomic():
        DockerContainer.objects.filter(host=host).delete()
        if rows:
            DockerContainer.objects.bulk_create(rows)
        host.docker_snapshot_at = now()
        host.save(update_fields=["docker_snapshot_at"])
        _sync_container_stacks(host, containers_payload)


def _store_reports(host, data):
    """Everything a check-in says about the machine, apart from its metrics.

    A kind the agent did not send keeps what is stored: the agent may be too
    old for it, on another system, or on a slower clock for that kind.
    """
    if isinstance(data.get("inventory"), dict):
        _store_inventory(host, data["inventory"])

    # Software list — replace-the-world per host, short-circuited by digest.
    # Never raises: a bad software list must not break a check-in.
    software_payload = data.get("software")
    if isinstance(software_payload, dict):
        from apps.software.ingest import ingest_software
        ingest_software(host, software_payload)

    if isinstance(data.get("windows_updates"), dict):
        _store_windows_updates(host, data["windows_updates"])

    # Security posture (103.1): absent keeps the stored snapshot; a section
    # that is present replaces its previous value. Merge rules live in the
    # ingest module, which re-applies the caps to untrusted input.
    if "security_posture" in data:
        from apps.hosts.security_posture import ingest_security_posture
        ingest_security_posture(host, data.get("security_posture"))
    # Local accounts are a whole-host snapshot. An absent key belongs to an old
    # agent and leaves the previous inventory alone; a present empty list is a
    # real report that the host has no accounts to show.
    if "accounts_inventory" in data:
        from apps.hosts.account_inventory import ingest_accounts
        ingest_accounts(host, data.get("accounts_inventory"))
    # Disk health (102.1), on the agent's own slow clock: absent keeps the last.
    if "storage_health" in data:
        from apps.hosts.storage_health import ingest_storage_health
        ingest_storage_health(host, data["storage_health"])

    if isinstance(data.get("container_engines"), list):
        _store_engines(host, data["container_engines"])
    # The per-update list comes only after a fresh scan; absent leaves the
    # stored rows alone (an old agent, or the cached summary).
    if "windows_update_list" in data:
        from apps.software.updates import ingest_windows_updates
        ingest_windows_updates(host, data.get("windows_update_list"))

    if isinstance(data.get("docker_containers"), list):
        _store_containers(host, data["docker_containers"])
    if isinstance(data.get("docker_resources"), dict):
        _ingest_docker_resources(host, data["docker_resources"])

    if isinstance(data.get("network"), dict):
        _ingest_network(host, data["network"])


def _checkin_answer(host):
    """The answer to an approved host: its tasks, and all it has to know, signed."""
    binding = _pq_binding(host)
    signed_pq = binding is not None
    tasks_payload = _hand_over_tasks(host, signed_pq=signed_pq)

    from apps.software.models import SoftwareSnapshot

    from apps.relays.models import signed_relay_list

    snapshot = SoftwareSnapshot.objects.filter(host=host).first()

    # #101: the service names this host must report as ``service/running``
    # points. Sent only to an agent that advertised the feature, so an old agent
    # never sees a key it would ignore, and a host that drops the feature stops
    # being watched. Absent otherwise rather than an empty list.
    service_watch = None
    if "service_watch" in (host.agent_features or []):
        from apps.services.requirements import requirements_for_host
        # The agent ignores a longer list whole, so the first 200 beat none.
        service_watch = sorted({r.name for r in requirements_for_host(host)})[:200]

    # Issue #100: each kind travels only to agents advertising its feature;
    # every other host must not see the key.
    from apps.alerts.logwatch import has_event_watch, has_log_watch, rules_for_host

    log_watch_rules = (rules_for_host(host)
                       if has_event_watch(host) or has_log_watch(host) else None)

    return Response(
        {
            "status": "ok",
            "public_key": get_public_key_b64(),
            # While a rotation is under way: the next key, signed by the
            # active one, which the agent checks before it holds the key.
            **({"key_rotation": statement}
               if (statement := rotation_statement(include_pq=signed_pq)) else {}),
            # The server's PQ key, bound to the Ed25519 key above by signature:
            # only for an agent that asked, so no peer sees a field it cannot read.
            **({"public_key_pq": binding} if signed_pq else {}),
            "tasks": tasks_payload,
            # Fallback connection points (QA-52), signed for this agent (QA-54b)
            # because a relay carries this response too: "relays" is the ordered
            # list, "direct" whether the dashboard itself still accepts agents,
            # and "relays_sig" what proves neither was written by the relay.
            **signed_relay_list(host.token_fingerprint, signed_pq=signed_pq),
            # Which signing key the server holds for this host (issue #66).
            **agent_keys.statement(host, signed_pq=signed_pq),
            # S9: the device checks this poller is handed, signed for this agent.
            **(signed_check_list(host, signed_pq=signed_pq) if host.agent_poller else {}),
            # S9 06b: the discovery scan this poller is handed, signed for it.
            **(signed_scan(host, signed_pq=signed_pq) if host.agent_poller else {}),
            # The agent resends its software list when this differs from its
            # own digest. "" when the server holds nothing for this host.
            "software_digest": snapshot.digest if snapshot else "",
            "agent_support": _agent_support(host.agent_version),
            **({"service_watch": service_watch} if service_watch is not None else {}),
            # Log watch rules (issue #100): absent, not empty, for hosts that
            # advertise neither event_watch nor log_watch.
            **({"log_watch_rules": log_watch_rules} if log_watch_rules is not None else {}),
            # apps.logs (logs.1): the ship rules + last cursors, only for
            # agents that advertised "log_ship".
            **_ship_response_keys(host),
        }
    )


@scoping.system_view(reason="agent API: the caller is a host, authenticated by its agent token")
@extend_schema(methods=["POST"], request=HostsCheckinBodySerializer,
               responses={200: HostsCheckinSerializer, 401: HostsErrorSerializer,
                          403: HostsErrorSerializer})
@api_view(["POST"])
@permission_classes([AllowAny])
def checkin(request):
    # A pending host checks in to reach the enrolment queue; rejected hosts
    # are answered just below.
    replayed = getattr(request, "vigil_replayed", False)
    host, err = authenticate_agent(request, allow_unapproved=True, allow_late=replayed,
                                   checkin=True)
    if err:
        return err

    if host.status == Host.Status.REJECTED:
        return Response(
            {"error": "Host enrollment has been rejected"},
            status=status.HTTP_403_FORBIDDEN,
        )

    data = request.data

    # A buffered check-in the relay is replaying after its uplink came back
    # (issue-86). Its reply goes to nobody, so dispatching here would sign and
    # expire tasks that never ran, and stamping last_checkin would call an
    # offline host online on news from whenever it was recorded. The samples
    # are still the host's own readings, so those are kept; nothing else about
    # the host changes. Only RelayGateMiddleware can set this, and only for a
    # request the dashboard's own link attested. `status` is "ok" rather than a
    # word of its own because that is what HostsCheckinSerializer documents.
    if replayed:
        # A host still awaiting approval stores no metrics live, so none here.
        if host.status == Host.Status.PENDING:
            return Response({"status": "pending", "tasks": []})
        if not request.vigil_limited:
            _ingest_metrics(host, data)
        return Response({"status": "ok", "tasks": []})

    if request.vigil_limited:
        return _limited_checkin(host, data)

    stored = _stored_values(host)

    _take_identity(request, host, data)
    machine_changed = bool(stored["machine_id"]) and host.machine_id != stored["machine_id"]
    if machine_changed and host.agent_pubkey and not request.vigil_signed_kid:
        # Whoever holds a copy of the token must not be able to take a signing
        # host out of service by claiming its machine changed.
        return Response({"error": "This host signs its requests; an unsigned one "
                                  "cannot change its machine ID"},
                        status=status.HTTP_401_UNAUTHORIZED)

    _take_mode(host, data)
    _take_agent_settings(host, data)
    _take_update_outcome(host, data)
    _take_features(host, data)
    if (refusal := _save_host(request, host, data, stored, machine_changed)) is not None:
        return refusal
    if host.agent_version != stored["agent_version"]:
        _recheck_version_alerts(host)

    _store_polled(host, data)

    # A rebuilt host's first check-in closes out its rebuild job: operator
    # tag applied, maintenance window cleared, playbook dispatched. No-op for
    # every other host. Never raises.
    from apps.reprovision.completion import complete_if_rebuilding

    complete_if_rebuilding(host)

    _store_reports(host, data)

    # Pending hosts must wait for admin approval before receiving tasks
    if host.status == Host.Status.PENDING:
        return Response({"status": "pending", "tasks": [],
                         **agent_keys.statement(host, signed_pq=_pq_binding(host) is not None)})

    _ingest_metrics(host, data)
    return _checkin_answer(host)


@extend_schema(methods=["GET"], responses=HostsTransportAckSerializer)
@extend_schema(methods=["POST"], request=HostsTransportAckBodySerializer,
               responses=HostsTransportAckSerializer)
@api_view(["GET", "POST"])
@permission_classes([IsAdmin])
def transport_ack(request):
    """Read or set the standing acknowledgement that this instance runs on
    plain HTTP.

    Admin-only, and it records who: this is a deliberate downgrade of the
    instance's security posture, not a preference. GET is safe for any admin
    to call; POST with {"acknowledged": true|false} sets or withdraws it.
    """
    ack = TransportAck.load()

    if request.method == "POST":
        wanted = bool(request.data.get("acknowledged"))
        ack.acknowledged = wanted
        # Cleared rather than kept on withdrawal — a stale name beside a
        # withdrawn acknowledgement reads as though it still stands.
        ack.acknowledged_by = request.user if wanted else None
        ack.acknowledged_at = now() if wanted else None
        ack.save()

    return Response({
        "acknowledged": ack.acknowledged,
        "acknowledged_by": ack.acknowledged_by.username if ack.acknowledged_by else "",
        "acknowledged_at": ack.acknowledged_at,
        # What the browser is talking over right now, so the pane can say
        # whether the acknowledgement is presently doing anything.
        "request_is_secure": request.is_secure(),
    })


@extend_schema(request=None, responses={200: HostsHostSerializer, 404: HostsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def host_poll(request, host_id):
    """Request an immediate check-in.

    Since agents are outbound-only, the server cannot push to them. This
    returns the current host status; the agent will pick up any queued tasks
    on its next scheduled check-in.
    """
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    return Response(HostSerializer(host).data)


@extend_schema(request=HostsCheckPendingTokenSerializer, responses={
    200: HostsCheckPendingSerializer, 400: HostsErrorSerializer,
    403: HostsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def check_pending(request):
    """Enrollment wizard: check whether a host with the given token has appeared.

    Returns:
      {"status": "waiting"}              — no host with that token yet
      {"status": "pending", "host": {…}} — host registered, awaiting approval
      {"status": "approved", "host": {…}} — host already approved
    """
    # Enrolment is an admin flow, and the answer describes a host (SEC-1).
    from apps.accounts.permissions import IsAdmin
    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Administrator access required."}, status=status.HTTP_403_FORBIDDEN)
    token = (request.data.get("token") or "").strip()
    if not token:
        return Response({"error": "token is required"}, status=status.HTTP_400_BAD_REQUEST)

    host = Host.objects.by_token(token).first()
    if host is None:
        return Response({"status": "waiting"})

    # The wizard's "replaces" hint must be honest in every branch: for a pending
    # host that is the host being approved, for one already approved it is the
    # record it would have moved onto.
    candidate = replacement_candidate(host)

    host_data = HostSerializer(host).data
    replaces = (
        None
        if candidate is None
        else {
            "id": str(candidate.id),
            "hostname": candidate.hostname,
            "last_checkin": candidate.last_checkin,
        }
    )
    if host.status == Host.Status.PENDING:
        return Response({"status": "pending", "host": host_data, "replaces": replaces})
    return Response({"status": "approved", "host": host_data, "replaces": replaces})
