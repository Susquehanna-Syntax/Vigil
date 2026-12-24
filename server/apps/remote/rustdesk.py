"""RustDesk: the self-hosted relay Vigil points its agents at (issue #97).

Vigil ships the RustDesk ID and relay server (``hbbs`` + ``hbbr``) as an
OPTIONAL compose service behind ``--profile rustdesk`` — see
``docs/rustdesk.md``. Phase 1 was this module's ``relay()``: where the agents
dial and the key their clients need. This phase adds the session broker — the
server side of one attended session: the one-time id and password, the end
user's consent, and the audit trail of both. The agent side arrives in phase 3
and the technician's dialog in phase 4.

Everything is read through ``apps.instance.config.setting()`` at call time,
so a change on the settings page takes effect without a restart — the same
reason the Greenbone and Jackil settings are read there rather than from
``django.conf.settings``.

The relay key is the *public* half of the pair hbbs generated; a RustDesk
client needs it to verify the relay, so it travels to the clients. It is
still registry ``SECRET`` kind: it is configuration, and configuration does
not appear in API responses or logs.

**The broker.** A RustDesk session is not Vigil carrying the pixels — the
relay is — so the server has exactly three jobs here: hand out one-time
credentials, decide what the agent is allowed to say happened, and write it
all down. ``RustdeskSession`` is therefore the authority on state in the same
way ``RemoteSession`` is: the agent reports, the server records. The password
leaves the server twice: in the create response, and in the wake ticket, where
it is encrypted to that one agent's key because relays carry the ticket. The
row keeps only its SHA-256.

**Ending.** While a session lasts the agent reports ``running`` every few
seconds, and the answer is the session's state here. That is how it learns that
a technician ended it; a host that was revoked gets a 401 or 403 instead. An
agent that hears neither stops by itself, and one that goes silent has its
session ended here.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import string
from datetime import timedelta
from typing import NamedTuple

from django.db.models import Q
from django.utils.timezone import now
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import can, is_admin_of
from apps.accounts.totp import require_totp_confirmation
from apps.hosts.agent_keys import seal_for
from apps.hosts.authentication import authenticate_agent
from apps.hosts.models import Host
from apps.instance.config import setting
from vigil import scoping

from . import bus
from .api_schema import (
    RemoteSessionErrorSerializer,
    RustdeskAgentStateSerializer,
    RustdeskOverviewSerializer,
    RustdeskSessionCreatedSerializer,
    RustdeskSessionStartSerializer,
    RustdeskSessionStatusSerializer,
)
from .models import RustdeskSession
from .tickets import make_ticket
from .views import MAX_ACTIVE_PER_USER, NO_TOTP, _admin_for, _audit, _has_totp, _host_scope, _refused

S = RustdeskSession.State


class Relay(NamedTuple):
    """Where the agents dial, and the key their clients need."""

    host: str
    key: str


def relay() -> Relay | None:
    """The configured relay, or ``None`` when there is nothing to offer.

    ``None`` whenever ``RUSTDESK_ENABLED`` is false — the component is off
    by default and a default install advertises no RustDesk endpoint or
    agent instruction. It is also ``None`` while the host or the key is
    still blank: half a relay is worse than none, because a client pointed
    at a host with no key cannot verify what it connected to.
    """
    if not setting("RUSTDESK_ENABLED"):
        return None
    host = (setting("RUSTDESK_RELAY_HOST") or "").strip()
    key = (setting("RUSTDESK_RELAY_KEY") or "").strip()
    if not host or not key:
        return None
    return Relay(host=host, key=key)


#: How long the end user has to answer. Accepting a RustDesk session is a click
#: on the machine being shared, not a workflow: ten minutes covers a technician
#: walking across the room to it, and nothing older than that should still be
#: openable.
CONSENT_WINDOW = timedelta(minutes=10)
#: Twelve alphanumeric characters: the shape of a RustDesk password, and long
#: enough that the brute force a nine-digit id invites is not worth starting.
PASSWORD_LENGTH = 12
PASSWORD_ALPHABET = string.ascii_letters + string.digits

_TERMINAL = frozenset({S.ENDED, S.REFUSED, S.EXPIRED, S.FAILED})

#: The machine. A state not listed as reachable is a 409: an agent reporting
#: "connected" before the end user consented is describing a screen that was
#: never authorised, and one reporting "ended" for a session that never
#: connected is describing something that never happened.
_TRANSITIONS: dict[str, frozenset] = {
    S.REQUESTED: frozenset({S.CONSENT_PENDING, S.EXPIRED, S.FAILED}),
    S.CONSENT_PENDING: frozenset({S.CONSENTED, S.REFUSED, S.ENDED,
                                  S.EXPIRED, S.FAILED}),
    S.CONSENTED: frozenset({S.CONNECTED, S.ENDED, S.EXPIRED, S.FAILED}),
    S.CONNECTED: frozenset({S.ENDED, S.FAILED}),
    S.ENDED: frozenset(), S.REFUSED: frozenset(),
    S.EXPIRED: frozenset(), S.FAILED: frozenset(),
}
#: The agent's narrower half of it. Its ``ended`` follows a consent: the end user
#: may change their mind before the technician connects. Before that their answer
#: is ``refused``, and cancelling is the technician's.
_AGENT_TRANSITIONS: dict[str, frozenset] = {
    S.CONSENT_PENDING: frozenset({S.CONSENTED, S.REFUSED, S.FAILED}),
    S.CONSENTED: frozenset({S.CONNECTED, S.ENDED, S.FAILED}),
    S.CONNECTED: frozenset({S.ENDED, S.FAILED}),
}
#: States the clock may still end: nothing is on screen yet, so an unanswered
#: session is not a connection being interrupted. A CONNECTED row is left alone
#: — the session is live and ends when the host or the technician says so.
_EXPIRABLE = (S.REQUESTED, S.CONSENT_PENDING, S.CONSENTED)
#: The states a session can still be hung up from: waiting, agreed, or live.
_ENDABLE = (S.CONSENT_PENDING, S.CONSENTED, S.CONNECTED)
#: Not a step: "still going", asked every few seconds to learn the state here.
RUNNING = "running"
#: An agent silent for this long has lost the session, whatever it was doing.
SILENT_AFTER = timedelta(minutes=3)
#: The agent's words for what happened, and the state each one means here.
AGENT_STATES = {"consented": S.CONSENTED, "refused": S.REFUSED,
                "connected": S.CONNECTED, "ended": S.ENDED, "failed": S.FAILED}
#: How many sessions the page lists.
LISTED = 100
#: The feature token an agent has to advertise before a session is offered on it.
FEATURE = "rustdesk"


def new_session_id() -> str:
    """A fresh one-time RustDesk id: nine digits, first one never zero.

    That is the shape of a RustDesk peer id — an id the client will not even
    accept as typed otherwise — and it is what the technician types into their
    client, so it has to be short enough to read out over a phone. Nine digits
    is 900 million values and these live for ten minutes: two live sessions
    colliding is rarer than the operator mistyping one, and the fix for both is
    to request again. Deliberately no "is this id taken" query — checking would
    mean reading every site's rows to answer a question about one.
    """
    return str(secrets.randbelow(900_000_000) + 100_000_000)


def new_password() -> str:
    """A fresh one-time password. ``secrets``, never ``random``: this is the
    only thing between a stranger and someone's desktop."""
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH))


def hashed(password: str) -> str:
    """What the row keeps, and all the row keeps.

    The server never checks a password: the client on the far end does, so the
    digest exists only so that reading the database does not hand out working
    desktop credentials. Against a 12-character random draw that is enough —
    there is nothing to derive it from and nothing to brute force back into."""
    return hashlib.sha256(password.encode()).hexdigest()


def _iso(moment) -> str | None:
    return moment.isoformat() if moment else None


def _row(session: RustdeskSession) -> dict:
    """The row as the API shows it: everything a dashboard needs, and not one
    character of the password."""
    return {
        "id": str(session.id),
        "host": str(session.host_id),
        "hostname": session.host.hostname,
        "username": getattr(session.requested_by, "username", ""),
        "state": session.state,
        "session_id": session.session_id,
        "created_at": _iso(session.created_at),
        "expires_at": _iso(session.expires_at),
        "ended_at": _iso(session.ended_at),
        "end_reason": session.end_reason,
    }


def _apply(session: RustdeskSession, to_state: str, *, reason: str = "",
           actor: str = "", user=None, action: str = "remote.rustdesk_transition") -> bool:
    """One guarded step of the machine, and the audit row for it.

    The update is written as a compare-and-set on the state the caller read, so
    two reports that arrive in the same instant cannot both win: the loser's
    filter matches no row and it gets the 409 its state deserves. Everything the
    session ends with — its moment and its reason — is written by the step that
    actually moved it, in the same statement.
    """
    if to_state not in _TRANSITIONS.get(session.state, frozenset()):
        return False
    fields = {"state": to_state}
    if to_state in _TERMINAL:
        fields["ended_at"] = now()
        fields["end_reason"] = (reason or actor or to_state)[:120]
    if not RustdeskSession.objects.filter(pk=session.pk, state=session.state).update(**fields):
        return False
    from_state, session.state = session.state, to_state
    for name, value in fields.items():
        if name != "state":
            setattr(session, name, value)
    # Attribution: the transition belongs to whoever asked for the session
    # unless somebody is acting on it now, in which case it is theirs.
    _audit(user if user is not None else session.requested_by, action,
           getattr(session.host, "hostname", "") or str(session.host_id),
           **{"session": str(session.pk), "from": from_state, "to": to_state,
              "reason": reason[:120], "actor": actor})
    return True


def _expire_if_due(session: RustdeskSession, moment=None) -> RustdeskSession:
    """The clock, applied on the spot: a row whose consent window closed is
    EXPIRED whether or not the beat has got round to it yet."""
    deadline = session.expires_at or now()
    if session.state in _EXPIRABLE and deadline <= (moment or now()):
        _apply(session, S.EXPIRED, reason="nobody answered in time", actor="expiry")
    return session


def expire_due(moment=None) -> int:
    """End every session whose consent window has closed, and every agreed one
    whose agent went silent. Returns how many.

    Beat calls this from ``remote.sweep_stale``; the views expire the row in
    front of them as they read it, so a session is never shown as waiting for
    consent after its password stopped working. The clock does not end a
    CONNECTED row: that is somebody's screen, and it ends when its agent says so
    or stops saying anything.
    """
    moment = moment or now()
    due = list(RustdeskSession.objects.filter(
        state__in=_EXPIRABLE, expires_at__lte=moment
    ).select_related("host", "requested_by"))
    silent = list(RustdeskSession.objects.filter(
        state__in=(S.CONSENTED, S.CONNECTED), seen_at__lt=moment - SILENT_AFTER,
    ).exclude(pk__in=[session.pk for session in due]).select_related("host", "requested_by"))
    return (sum(_apply(session, S.EXPIRED, reason="nobody answered in time", actor="expiry")
                for session in due)
            + sum(_apply(session, S.ENDED, reason="the agent stopped reporting", actor="expiry")
                  for session in silent))


def end_for_host(host, reason: str) -> None:
    """End every session on *host*. Its agent stops at its next report."""
    for session in RustdeskSession.objects.filter(
            host=host, state__in=_ENDABLE).select_related("host", "requested_by"):
        _apply(session, S.ENDED, reason=reason, actor="server")


def _not_ready() -> tuple[int, str, str] | None:
    """Why this install offers no session at all: (status, for the audit, for a person)."""
    if not setting("RUSTDESK_ENABLED"):
        return (409, "rustdesk is not enabled on this instance",
                "RustDesk remote control is not enabled on this instance.")
    if relay() is None:
        return (409, "the RustDesk relay is not configured",
                "Set the RustDesk relay address and its public key in Settings first.")
    return None


def _blocked(host) -> tuple[int, str, str] | None:
    """Why this host cannot have one, in the same shape."""
    if host.mode == Host.Mode.MONITOR:
        return 400, "host is in monitor mode", "This host is in monitor mode."
    if FEATURE not in (host.agent_features or []):
        # Same words the check-in refuses an unsupported task feature with, for
        # the same reason: the machine cannot do this until its agent is updated,
        # and nothing else will tell the operator that.
        return (409, "this agent does not understand the rustdesk feature",
                "This host does not offer RustDesk. It needs agent 2027.1 or later and "
                "remote_rustdesk turned on in its agent.yml.")
    if not host.agent_pubkey:
        return (409, "the agent has no signing key on file",
                "Vigil has no signing key for this host yet, so it cannot send the "
                "password safely. Try again after its next check-in.")
    return None


def option(host) -> dict:
    """The Connect menu's line about *host*, for someone who may open shells there."""
    blocked = _not_ready() or _blocked(host)
    return {"available": not blocked, "reason": blocked[2] if blocked else ""}


def _list(request) -> Response:
    """The Remote control page: the hosts this person could start on, and the
    sessions they asked for or, as an admin of the host's site, anyone did."""
    hosts = scoping.prime_site_ids(
        scoping.filter_by_site(Host.objects.order_by("hostname"), request.user))
    mine = Q(requested_by=request.user) | Q(
        host__in=[host.pk for host in hosts if is_admin_of(request.user, host)])
    sessions = RustdeskSession.objects.filter(mine).select_related("host", "requested_by")[:LISTED]
    not_ready, where = _not_ready(), relay()
    offered = []
    for host in hosts:
        if can(request.user, scoping.scope_of(host), "hosts", "shell"):
            blocked = _blocked(host)
            offline = host.status != Host.Status.ONLINE
            offered.append({"id": str(host.pk), "hostname": host.hostname,
                            "why": blocked[2] if blocked else "This host is offline." if offline else ""})
    return Response({
        "not_ready": not_ready[2] if not_ready else "",
        "relay": where.host if where else "",
        "hosts": offered,
        "sessions": [_row(_expire_if_due(session)) for session in sessions],
    })


def _visible(request, session_id) -> RustdeskSession | None:
    """The session when its host is one the caller can see; else None.

    ``RustdeskSession`` is site-scoped on ``host__``, so the boundary is in the
    query: a caller from another site reads 404 and learns nothing about a
    session that exists.
    """
    return (RustdeskSession.objects.filter(pk=session_id)
            .select_related("host", "requested_by").first())


@extend_schema(methods=["GET"], responses={200: RustdeskOverviewSerializer})
@extend_schema(methods=["POST"], request=RustdeskSessionStartSerializer,
               responses={201: RustdeskSessionCreatedSerializer,
                          400: RemoteSessionErrorSerializer,
                          403: RemoteSessionErrorSerializer,
                          404: RemoteSessionErrorSerializer,
                          409: RemoteSessionErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def rustdesk_session_collection(request):
    """GET: the Remote control page. POST: ask for an attended session on one host.

    The answer is the one-time id and password, and this response is the only
    time the server says the password out loud: the row holds its digest and the
    agent gets it inside the signed ticket. Nothing here opens a connection —
    the end user's Accept is what does that, and the agent is the only thing
    that may report it.
    """
    if request.method == "GET":
        return _list(request)
    data = request.data if isinstance(request.data, dict) else {}
    host, denied = _host_scope(request, data.get("host"))
    if denied is not None:
        return _refused(request, None, 404, "unknown host", {"error": "Not found"})
    if not can(request.user, scoping.scope_of(host), "hosts", "shell"):
        return _refused(request, host, 403, "no hosts:shell capability",
                        {"error": "Not permitted"}, kind=FEATURE)
    where = relay()
    if blocked := _not_ready() or _blocked(host):
        status, why, error = blocked
        return _refused(request, host, status, why, {"error": error}, kind=FEATURE)

    # What a shell takes, for what is a stranger's view of a desktop: a fresh
    # second factor, and no more sessions waiting or live than a shell allows.
    if not _has_totp(request.user):
        return _refused(request, host, 403, "user has no TOTP enrolled",
                        {"error": NO_TOTP}, kind=FEATURE)
    totp_error = require_totp_confirmation(request.user, data)
    if totp_error is not None:
        return _refused(request, host, 401, f"TOTP: {totp_error}",
                        {"error": totp_error}, kind=FEATURE)
    # Live ones, and waiting ones the clock has not ended yet.
    active = RustdeskSession.objects.filter(
        Q(state=S.CONNECTED) | Q(state__in=_EXPIRABLE, expires_at__gt=now()),
        requested_by=request.user).count()
    if active >= MAX_ACTIVE_PER_USER:
        return _refused(request, host, 429, f"{active} RustDesk sessions already open",
                        {"error": f"You already have {MAX_ACTIVE_PER_USER} RustDesk "
                                  f"sessions waiting or open. End one first."},
                        kind=FEATURE)

    password = new_password()
    session = RustdeskSession.objects.create(
        host=host, requested_by=request.user, state=S.REQUESTED,
        session_id=new_session_id(), password_hash=hashed(password),
        expires_at=now() + CONSENT_WINDOW)
    # The row moves first: from the moment the ticket is in the bus the agent
    # may answer it, and it can only be answered from CONSENT_PENDING. A push
    # that then fails leaves a row nobody was told about — expired by the
    # sweep, the same end as the reverse order, without the lost report.
    _apply(session, S.CONSENT_PENDING, reason="requested by the technician",
           actor=request.user.username, user=request.user,
           action="remote.rustdesk_requested")
    bus.push_sync(bus.WAKE_KEY.format(host_id=host.id),
                  make_ticket(session, {"rd_id": session.session_id,
                                        "rd_password_sealed": seal_for(host, password),
                                        "rd_relay": where.host, "rd_key": where.key,
                                        "rd_by": request.user.get_username()}))
    return Response({"password": password, **_row(session)}, status=201)


@extend_schema(responses={200: RustdeskSessionStatusSerializer,
                          404: RemoteSessionErrorSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def rustdesk_session_detail(request, session_id):
    """Where a session has got to. Safe to poll: no password, ever."""
    session = _visible(request, session_id)
    if session is None:
        return Response({"error": "Not found"}, status=404)
    return Response(_row(_expire_if_due(session)))


@extend_schema(request=None, responses={202: RustdeskSessionStatusSerializer,
                                        403: RemoteSessionErrorSerializer,
                                        404: RemoteSessionErrorSerializer,
                                        409: RemoteSessionErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def rustdesk_session_end(request, session_id):
    """Hang up: the technician's cancel or kill switch.

    The row's owner or an admin of its site, and only from a state that is
    still running or waiting. A session already ended needs no second ending,
    and pretending otherwise would write an audit row that did not happen.
    """
    session = _visible(request, session_id)
    if session is None:
        return Response({"error": "Not found"}, status=404)
    if session.requested_by_id != request.user.id and not _admin_for(request.user, session):
        return Response({"error": "Not permitted"}, status=403)
    _expire_if_due(session)
    if session.state not in _ENDABLE:
        return Response({"error": "This session has already ended."}, status=409)
    reason = f"ended by {request.user.username}"
    _apply(session, S.ENDED, reason=reason, actor=request.user.username,
           user=request.user)
    return Response(_row(session), status=202)


@scoping.system_view(reason="agent API: the caller is a host, authenticated by its agent token")
@extend_schema(request=RustdeskAgentStateSerializer,
               responses={200: RustdeskAgentStateSerializer,
                          400: RemoteSessionErrorSerializer,
                          401: RemoteSessionErrorSerializer,
                          404: RemoteSessionErrorSerializer,
                          409: RemoteSessionErrorSerializer})
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_rustdesk_state(request, session_id):
    """The agent's report of what happened on the machine.

    Allow-any plus the agent token, exactly as the other agent endpoints: the
    caller is a host, not a person, and the token is the whole of its identity.
    A session id alone is not access — the row is only ever looked up when it
    belongs to the host that is asking, so another agent cannot even learn that
    id exists.
    """
    host, err = authenticate_agent(request)
    if err is not None:
        return err
    session = (RustdeskSession.objects.filter(pk=session_id, host=host)
               .select_related("host", "requested_by").first())
    if session is None:
        return Response({"error": "Not found"}, status=404)
    _expire_if_due(session)
    data = request.data if isinstance(request.data, dict) else {}
    reported = str(data.get("state") or "")
    RustdeskSession.objects.filter(pk=session.pk).update(seen_at=now())
    if reported == RUNNING:
        return Response({"state": session.state})
    if reported not in AGENT_STATES:
        return Response({"error": f"unknown state {reported!r}"}, status=400)
    reason = str(data.get("reason") or "")[:120]
    to_state = AGENT_STATES[reported]
    moved = (to_state in _AGENT_TRANSITIONS.get(session.state, frozenset())
             and _apply(session, to_state, reason=reason, actor="agent"))
    if not moved:
        return Response({"error": f"a session in state {session.state!r} cannot "
                                  f"report {reported!r}"}, status=409)
    return Response({"state": session.state})
