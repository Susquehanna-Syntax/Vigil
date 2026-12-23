from datetime import timedelta

from django.contrib import auth
from django.contrib.auth import authenticate, get_user_model
from django.db import DatabaseError, transaction
from django.db.models import Q
from django.shortcuts import redirect, render
from django.utils.timezone import now
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import (
    api_view,
    permission_classes,
    throttle_classes,
)
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)

from .api_schema import (
    AccountsAssertOptionsSerializer,
    AccountsAssertRequestSerializer,
    AccountsCapabilitiesSerializer,
    AccountsDetailSerializer,
    AccountsErrorSerializer,
    AccountsKeyCreatedSerializer,
    AccountsKeyRowSerializer,
    AccountsKeyTokenSerializer,
    AccountsPersonalTokenCreateRequestSerializer,
    AccountsPersonalTokenCreatedSerializer,
    AccountsPersonalTokenRowSerializer,
    AccountsRegisterOptionsRequestSerializer,
    AccountsRegisterOptionsSerializer,
    AccountsRegisterRequestSerializer,
    AccountsRemoveKeyRequestSerializer,
    AccountsRenameKeyRequestSerializer,
    AccountsSessionRemainingSerializer,
    AccountsSettingsAccessSerializer,
    AccountsTotpCodeSerializer,
    AccountsTotpConfirmRequestSerializer,
    AccountsTotpEnrollStartSerializer,
    AccountsTotpEnrolledSerializer,
    AccountsTotpStatusSerializer,
    AccountsUpgradeSerializer,
    AccountsUserCreateSerializer,
    AccountsUserRowSerializer,
    AccountsUsersIndexSerializer,
)
from .api_tokens import PersonalTokenMintThrottle
from .models import (
    MAX_PERSONAL_TOKENS,
    PERSONAL_TOKEN_EXPIRY_DAYS,
    LoginAttempt,
    PersonalToken,
    UserProfile,
)
from .totp import (
    _clear_totp_attempts,
    _totp_attempt_allowed,
    generate_secret,
    generate_totp,
    has_second_factor,
    otpauth_uri,
    require_totp_confirmation,
    verify_totp,
)
from .webauthn_keys import (
    _clean_name,
    authentication_options,
    registration_options,
    relying_party,
    secure_context,
    unavailable_reason,
)

# ---------------------------------------------------------------------------
# Login rate limiting
# ---------------------------------------------------------------------------
# Sliding window over failed attempts. Per-username stops a targeted guess
# even when the attacker rotates IPs; per-IP stops spraying many usernames
# from one address. IP comes from REMOTE_ADDR only — never a forwarded
# header — matching how agent checkins derive it.
LOGIN_ATTEMPT_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_USERNAME = 5
MAX_FAILURES_PER_IP = 20


def _login_blocked(username: str, ip: str | None) -> bool:
    since = now() - LOGIN_ATTEMPT_WINDOW
    recent = LoginAttempt.objects.filter(created_at__gte=since)
    if username and recent.filter(username=username).count() >= MAX_FAILURES_PER_USERNAME:
        return True
    if ip and recent.filter(ip=ip).count() >= MAX_FAILURES_PER_IP:
        return True
    return False


def _record_login_failure(username: str, ip: str | None) -> None:
    LoginAttempt.objects.create(username=username[:150], ip=ip)
    # Opportunistic prune — failures only matter inside the window; keep a
    # day for operator forensics and drop the rest.
    LoginAttempt.objects.filter(created_at__lt=now() - timedelta(hours=24)).delete()


def _clear_login_failures(username: str) -> None:
    LoginAttempt.objects.filter(username=username).delete()


def _get_or_create_profile(user) -> UserProfile:
    profile, _ = UserProfile.objects.get_or_create(user=user)
    return profile


@extend_schema(methods=["GET"], responses=AccountsTotpStatusSerializer)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def totp_status(request):
    profile = _get_or_create_profile(request.user)
    _rp_id, origin = relying_party(request)
    return Response({
        "enrolled": bool(profile.totp_confirmed_at and profile.totp_secret),
        "pending": bool(profile.totp_secret and not profile.totp_confirmed_at),
        "keys": request.user.security_keys.count(),
        # The dialog offers a key only where the browser will run WebAuthn.
        "keys_possible": secure_context(origin),
        "keys_reason": unavailable_reason(origin),
    })


# ---------------------------------------------------------------------------
# Security keys and passkeys (QA-65)
# ---------------------------------------------------------------------------

def _key_audit(request, action: str, target: str) -> None:
    """Audit a mutation. Core must not hard-depend on apps_business."""
    try:
        from apps_business.audits.models import record
    except ImportError:
        return
    record(action, user=request.user, target=target)


def _key_row(key) -> dict:
    # Never the credential id or the public key: they are the authenticator's
    # identity, and nothing in the UI needs them.
    return {
        "id": key.id,
        "name": key.name,
        "created_at": key.created_at.isoformat() if key.created_at else None,
        "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
    }


@extend_schema(responses={200: AccountsKeyRowSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def security_keys_list(request):
    return Response([_key_row(key) for key in request.user.security_keys.all()])


@extend_schema(request=AccountsRegisterOptionsRequestSerializer,
               responses={200: AccountsRegisterOptionsSerializer,
                          400: AccountsErrorSerializer,
                          401: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def security_key_register_options(request):
    """Creation options — gated on the second factor the user already has.

    A stolen session must not be able to enroll the attacker's key and pass
    every gate after that, so adding a factor costs the existing one. The
    token a key hands back passes ``consume_totp``, which is what this reads.
    """
    if has_second_factor(request.user):
        error = require_totp_confirmation(request.user, request.data)
        if error is not None:
            return Response({"error": error}, status=401)
    _rp_id, origin = relying_party(request)
    if not secure_context(origin):
        return Response({"error": unavailable_reason(origin)}, status=400)
    return Response(registration_options(request))


@extend_schema(request=AccountsRegisterRequestSerializer,
               responses={201: AccountsKeyCreatedSerializer,
                          400: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def security_key_register(request):
    from .webauthn_keys import register as webauthn_register

    try:
        key = webauthn_register(request, request.data.get("name"),
                                request.data.get("credential"))
    except (ValueError, InvalidRegistrationResponse) as exc:
        return Response({"error": str(exc) or "That key could not be verified."}, status=400)
    _key_audit(request, "account.security_key_added", key.name)
    return Response({"id": key.id, "name": key.name}, status=201)


@extend_schema(methods=["PATCH"], request=AccountsRenameKeyRequestSerializer,
               responses={200: AccountsKeyRowSerializer,
                          400: AccountsErrorSerializer,
                          404: AccountsErrorSerializer})
@extend_schema(methods=["DELETE"], request=AccountsRemoveKeyRequestSerializer,
               responses={(204, "application/json"): None,
                          401: AccountsErrorSerializer,
                          404: AccountsErrorSerializer})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def security_key_detail(request, key_id):
    """Rename or remove one of the user's own keys; anybody else's is a 404.

    Removing a factor costs a factor, so that a stolen session cannot strip
    the user's keys and leave only the attacker's behind.
    """
    key = request.user.security_keys.filter(pk=key_id).first()
    if key is None:
        return Response({"error": "No such security key"}, status=404)

    if request.method == "PATCH":
        try:
            key.name = _clean_name(request.data.get("name"))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=400)
        key.save(update_fields=["name"])
        return Response(_key_row(key))

    error = require_totp_confirmation(request.user, request.data)
    if error is not None:
        return Response({"error": error}, status=401)
    name = key.name
    key.delete()
    _key_audit(request, "account.security_key_removed", name)
    return Response(status=204)


@extend_schema(request=None,
               responses={200: AccountsAssertOptionsSerializer,
                          400: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def security_key_assert_options(request):
    _rp_id, origin = relying_party(request)
    if not secure_context(origin):
        return Response({"error": unavailable_reason(origin)}, status=400)
    try:
        return Response(authentication_options(request))
    except ValueError as exc:
        return Response({"error": str(exc)}, status=400)


@extend_schema(request=AccountsAssertRequestSerializer,
               responses={200: AccountsKeyTokenSerializer,
                          400: AccountsErrorSerializer,
                          429: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def security_key_assert(request):
    """Verify an assertion and hand back the one-time token the prompt sends
    on as ``totp``. Guesses are recorded in TOTP's own counter, so a key and a
    code together get the same five tries before both are locked out."""
    from .webauthn_keys import authenticate as webauthn_authenticate

    if not _totp_attempt_allowed(request.user):
        return Response({"error": "Too many wrong confirmations — wait a few minutes and try again"},
                        status=429)
    try:
        token = webauthn_authenticate(request, request.data.get("credential"))
    except (ValueError, TypeError, InvalidAuthenticationResponse) as exc:
        # The failed guess is already recorded above; a verification failure is
        # an expected outcome here, not a server error.
        return Response({"error": str(exc) or "That key could not be verified."}, status=400)
    _clear_totp_attempts(request.user)
    return Response({"token": token})


# ---------------------------------------------------------------------------
# Personal read-only tokens: the account page's half (issue #109, phase 109.2)
# ---------------------------------------------------------------------------
# 109.1 made ``vpt_`` tokens authenticate read-only; this is where they are
# born and retired. Session auth only — the denylist refuses these endpoints to
# a token, because a standing grant that can mint or revoke grants is a grant
# that can widen itself. Every response here is built from a row, and the raw
# value exists in exactly two of them: create and regenerate.

#: The model column is 80; a name over it is a paste accident, not a label.
PERSONAL_TOKEN_NAME_MAX = PersonalToken._meta.get_field("name").max_length

#: DEL and the two characters that end a line without being a newline. C0 is
#: compared by code point, so only these three are spelled out.
_NAME_UNPRINTABLE = "\x7f\u2028\u2029"

_EXPIRY_HINT = (
    f"expires_in_days must be null or one of "
    f"{', '.join(str(d) for d in PERSONAL_TOKEN_EXPIRY_DAYS)}"
)

#: The choices as the ASCII decimal text a JSON string can spell them with. A
#: map rather than ``int(text)`` after ``text.isdigit()``: ``isdigit()`` is also
#: true for ``"¹⁰"`` and ``"⑨₀"``, which ``int()`` refuses, and ``int()`` reads
#: ``"٣٠"`` as thirty, which is a choice the caller never wrote down.
_EXPIRY_TEXT = {str(days): days for days in PERSONAL_TOKEN_EXPIRY_DAYS}


def _body(request) -> dict:
    """The submitted body as a mapping, or an empty one.

    A JSON array, string or number parses without complaint and has no fields,
    and ``request.data`` hands back whatever it parsed. Reading it as the empty
    body it effectively is keeps the missing-name answer a 400 on every path.
    """
    data = request.data
    return data if isinstance(data, dict) else {}


def _clean_token_name(raw):
    """Stripped, non-empty, within the column — or raise with the bound."""
    name = raw.strip() if isinstance(raw, str) else ""
    if not 1 <= len(name) <= PERSONAL_TOKEN_NAME_MAX:
        raise ValueError(
            f"Give the token a name of 1 to {PERSONAL_TOKEN_NAME_MAX} characters.")
    if any(ch < " " or ch in _NAME_UNPRINTABLE for ch in name):
        # A label is one line of printable text. A control byte is a paste
        # artifact, and the text column cannot keep a NUL at all: it fails in
        # the database, which is a worse answer than this one.
        raise ValueError("Give the token a name without any control characters.")
    return name


def _clean_expiry(value):
    """``(expires_at, error)`` for a submitted ``expires_in_days``.

    Only the offered choices, so the page and the server agree on what a token's
    lifetime is. An unrecognised value is a 400 rather than a silent "no
    expiry": a dashboard wired for thirty days that quietly gets an unlimited
    credential is the one outcome nobody would notice.
    """
    if value is None or value == "":
        return None, None
    if isinstance(value, bool):
        # ``True`` is an int in Python and a mistake here.
        return None, _EXPIRY_HINT
    if isinstance(value, str):
        text = value.strip()
        if text.lower() in ("null", "none"):
            return None, None
        value = _EXPIRY_TEXT.get(text)
        if value is None:
            return None, _EXPIRY_HINT
    if not isinstance(value, int) or value not in PERSONAL_TOKEN_EXPIRY_DAYS:
        return None, _EXPIRY_HINT
    return now() + timedelta(days=value), None


def _token_row(token) -> dict:
    """A list row: enough to recognise and retire a grant, nothing that could
    be used as one — no hash, no raw value, ever."""
    return {
        "id": str(token.id),
        "name": token.name,
        "prefix": token.prefix,
        "created_at": token.created_at.isoformat() if token.created_at else None,
        "last_used_at": token.last_used_at.isoformat() if token.last_used_at else None,
        "expires_at": token.expires_at.isoformat() if token.expires_at else None,
        "revoked_at": token.revoked_at.isoformat() if token.revoked_at else None,
    }


def _token_audit(request, action: str, token) -> None:
    """Audit one token change, naming it by its display handle.

    The prefix is the whole of the token that may be written down twice: the
    audit log is readable by more people, and kept far longer, than any list
    endpoint.
    """
    _key_audit(request, action, f"{token.name} (vpt_{token.prefix}…)")


def _live_token_pks(user) -> list:
    """The tokens that spend a slot in the cap, locked for the count.

    Retired and already-expired rows do not count: the cap is a limit on live
    grants, so revoking has to make room or an account that once held ten can
    never hold one again. Reading the ids rather than ``count()`` is what makes
    the ``SELECT … FOR UPDATE`` valid — an aggregate cannot take row locks.
    """
    return list(
        PersonalToken.objects.select_for_update()
        .filter(user=user, revoked_at__isnull=True)
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now()))
        .values_list("id", flat=True)
    )


def _mint_within_cap(request, *, name, expires_at, retire=None):
    """Mint, or ``None`` if that would put the account over the cap.

    One transaction, because regenerate retires and mints: revoking first is
    what lets an account at the cap rotate a token, and if the mint fails the
    retirement rolls back with it rather than leaving the owner with nothing.
    Locking the live rows during the count is what stops two tabs that both see
    nine tokens from each minting a tenth.
    """
    with transaction.atomic():
        if retire is not None:
            retire.revoked_at = now()
            retire.save(update_fields=["revoked_at"])
        if len(_live_token_pks(request.user)) >= MAX_PERSONAL_TOKENS:
            # Returning normally would commit the block, and a rotation refused
            # here would have retired the token it was replacing for nothing.
            transaction.set_rollback(True)
            return None
        return PersonalToken.mint(name=name, user=request.user, expires_at=expires_at)


@extend_schema(methods=["GET"], responses={
    200: AccountsPersonalTokenRowSerializer(many=True),
    401: AccountsErrorSerializer,
    403: AccountsErrorSerializer,
})
@extend_schema(methods=["POST"], request=AccountsPersonalTokenCreateRequestSerializer,
               responses={
    201: AccountsPersonalTokenCreatedSerializer,
    400: AccountsErrorSerializer,
    401: AccountsErrorSerializer,
    403: AccountsErrorSerializer,
    409: AccountsErrorSerializer,
    429: AccountsErrorSerializer,
})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
@throttle_classes([PersonalTokenMintThrottle])
def personal_token_index(request):
    """The account's tokens, or a new one.

    The raw value is in the 201 and nowhere else, ever: a list that carried it
    would be a list anyone who can open the page could copy, and the whole
    point of a token is that showing it is an event.
    """
    if request.method == "GET":
        return Response([_token_row(token)
                         for token in request.user.personal_tokens.all()])

    try:
        body = _body(request)
        name = _clean_token_name(body.get("name"))
    except ValueError as exc:
        return Response({"error": str(exc)}, status=400)
    expires_at, error = _clean_expiry(body.get("expires_in_days"))
    if error is not None:
        return Response({"error": error}, status=400)

    minted = _mint_within_cap(request, name=name, expires_at=expires_at)
    if minted is None:
        return Response(
            {"error": f"This account already holds {MAX_PERSONAL_TOKENS} active tokens. "
                      "Revoke one first."}, status=409)
    token, raw = minted
    _token_audit(request, "account.personal_token_created", token)
    return Response({**_token_row(token), "token": raw}, status=201)


@extend_schema(methods=["DELETE"], responses={
    (204, "application/json"): None,
    401: AccountsErrorSerializer,
    403: AccountsErrorSerializer,
    404: AccountsErrorSerializer,
})
@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
@throttle_classes([])
def personal_token_detail(request, token_id):
    """Revoke one of the account's own tokens; anybody else's is a 404.

    The row stays: ``revoked_at`` is what tells the owner this token is gone
    rather than having never existed, and a token deleted outright would take
    its name and its last-used date out of the account's history.
    """
    token = request.user.personal_tokens.filter(pk=token_id).first()
    if token is None:
        return Response({"error": "No such token"}, status=404)

    if token.revoked_at is None:
        token.revoked_at = now()
        token.save(update_fields=["revoked_at"])
        _token_audit(request, "account.personal_token_revoked", token)
    return Response(status=204)


@extend_schema(methods=["POST"], request=None, responses={
    201: AccountsPersonalTokenCreatedSerializer,
    401: AccountsErrorSerializer,
    403: AccountsErrorSerializer,
    404: AccountsErrorSerializer,
    409: AccountsErrorSerializer,
    429: AccountsErrorSerializer,
})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@throttle_classes([PersonalTokenMintThrottle])
def personal_token_regenerate(request, token_id):
    """Retire this token and hand back a replacement with the same name and the
    same expiry.

    The point is rotation without re-deciding anything: the dashboard keeps its
    label and its deadline, and only the secret changes. Anything already
    retired or expired is a 409 — re-issuing it would either undo a revoke the
    owner meant, or mint a token that is dead on arrival.
    """
    token = request.user.personal_tokens.filter(pk=token_id).first()
    if token is None:
        return Response({"error": "No such token"}, status=404)
    if not token.is_active:
        return Response(
            {"error": "That token is revoked or expired. Create a new one instead."},
            status=409)

    minted = _mint_within_cap(request, name=token.name, expires_at=token.expires_at,
                              retire=token)
    if minted is None:
        return Response(
            {"error": f"This account already holds {MAX_PERSONAL_TOKENS} active tokens."},
            status=409)
    fresh, raw = minted
    _token_audit(request, "account.personal_token_regenerated", fresh)
    return Response({**_token_row(fresh), "token": raw}, status=201)


#: Session key holding the id of the user whose ``totp_enroll_start`` was
#: gated by their existing second factor. Confirming a secret requires it, so
#: an unconfirmed secret cannot be confirmed from another session.
_TOTP_ENROLL_GATE = "accounts:totp_enroll_gate"


@extend_schema(methods=["POST"], request=AccountsRegisterOptionsRequestSerializer,
               responses={200: AccountsTotpEnrollStartSerializer,
                          400: AccountsErrorSerializer,
                          401: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def totp_enroll_start(request):
    """Generate a fresh secret and hand back the provisioning URI.

    Overwrites any pending (unconfirmed) secret so the user can re-scan a
    fresh QR code if they lose the first one. Refuses to clobber an already-
    confirmed secret — the user must ``disable`` first.
    """
    profile = _get_or_create_profile(request.user)
    if profile.totp_confirmed_at and profile.totp_secret:
        return Response({"error": "TOTP is already enrolled. Disable it first."}, status=400)

    # Adding a factor costs the one already held, as for security keys: a
    # stolen session must not be able to enrol the attacker's authenticator.
    if has_second_factor(request.user):
        error = require_totp_confirmation(request.user, request.data)
        if error is not None:
            return Response({"error": error}, status=401)
    request.session[_TOTP_ENROLL_GATE] = request.user.pk

    secret = generate_secret()
    profile.totp_secret = secret
    profile.totp_confirmed_at = None
    profile.save(update_fields=["totp_secret_encrypted", "totp_confirmed_at"])

    return Response({
        "secret": secret,
        "otpauth_uri": otpauth_uri(secret, request.user.get_username()),
    })


@extend_schema(methods=["POST"], request=AccountsTotpConfirmRequestSerializer,
               responses={200: AccountsTotpEnrolledSerializer,
                          400: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def totp_enroll_confirm(request):
    """Confirm a pending secret with the code from the app.

    Only the session that started enrollment can confirm it: ``start`` is what
    spends the existing factor (or, for a user with none, what means there was
    nothing to spend), and a secret set without one — in another browser, or
    left over from before this rule existed — is not yet paid for.
    """
    code = (request.data.get("code") or "").strip()
    profile = _get_or_create_profile(request.user)
    if request.session.get(_TOTP_ENROLL_GATE) != request.user.pk:
        return Response({"error": "Start enrollment again"}, status=400)
    if not profile.totp_secret:
        return Response({"error": "No enrollment in progress"}, status=400)
    if not verify_totp(profile.totp_secret, code):
        return Response({"error": "Invalid code — check your authenticator clock"}, status=400)
    profile.totp_confirmed_at = now()
    profile.save(update_fields=["totp_confirmed_at"])
    request.session.pop(_TOTP_ENROLL_GATE, None)
    return Response({"enrolled": True})


@extend_schema(methods=["POST"], request=AccountsTotpConfirmRequestSerializer,
               responses={200: AccountsTotpEnrolledSerializer,
                          400: AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def totp_disable(request):
    """Disable TOTP. Requires a valid current code to prove possession."""
    profile = _get_or_create_profile(request.user)
    code = (request.data.get("code") or "").strip()
    if not profile.totp_confirmed_at or not profile.totp_secret:
        return Response({"error": "TOTP is not enrolled"}, status=400)
    # Through consume_totp, not verify_totp: turning TOTP off is the strongest
    # thing a code unlocks (afterwards a new device can be enrolled), so it
    # gets the same attempt limit and replay check as every other gate.
    from .totp import consume_totp
    ok, err = consume_totp(request.user, code)
    if not ok:
        return Response({"error": err or "Invalid code"}, status=400)
    profile.refresh_from_db()
    profile.totp_secret = ""
    profile.totp_confirmed_at = None
    profile.save(update_fields=["totp_secret_encrypted", "totp_confirmed_at"])
    return Response({"enrolled": False})


# ---------------------------------------------------------------------------
# Setup / login / logout — HTML views
# ---------------------------------------------------------------------------

def _totp_qr_svg(uri: str) -> str:
    """The enrolment QR as inline SVG.

    Drawn server-side rather than by a browser library. The setup page is the
    first screen a new install shows, and it was fetching a QR generator from a
    CDN — so on an air-gapped deployment, the one deployment Vigil most wants
    to support, that screen rendered a broken image and left the operator to
    type the key by hand.

    Inline SVG rather than a data: URI so no img-src or base64 is involved, and
    the SVG factory rather than PNG so Pillow is not pulled in.
    """
    import io

    import qrcode
    import qrcode.image.svg

    code = qrcode.QRCode(
        version=None, box_size=10, border=2,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
    )
    code.add_data(uri)
    code.make(fit=True)
    buffer = io.BytesIO()
    code.make_image(image_factory=qrcode.image.svg.SvgPathImage).save(buffer)
    return buffer.getvalue().decode("utf-8")


def setup_view(request):
    """First-time admin registration with mandatory TOTP enrollment.

    Step 1 (no setup session): create the superuser account.
    Step 2 (setup session present): scan the TOTP QR and confirm a code.

    The account is created in step 1, but the browser is not logged in until a
    TOTP code is confirmed in step 2 — abandoning setup therefore leaves no
    authenticated session behind.
    """
    User = get_user_model()

    # Bounce completed users away from /setup/
    if User.objects.exists() and "setup_totp_secret" not in request.session:
        return redirect("dashboard") if request.user.is_authenticated else redirect("login")

    error = None

    # ── Step 2: TOTP confirmation ────────────────────────────────────────
    if "setup_totp_secret" in request.session:
        pending_user_id = request.session.get("setup_user_id")
        pending_user = (
            User.objects.filter(pk=pending_user_id).first() if pending_user_id else None
        )
        if pending_user is None:
            # Setup session lost track of its user — restart from step 1.
            request.session.pop("setup_totp_secret", None)
            request.session.pop("setup_user_id", None)
            return redirect("setup")

        secret = request.session["setup_totp_secret"]
        if request.method == "POST":
            code = request.POST.get("totp_code", "").strip()
            if verify_totp(secret, code):
                profile, _ = UserProfile.objects.get_or_create(user=pending_user)
                profile.totp_secret = secret
                profile.totp_confirmed_at = now()
                profile.save()
                # Log in only now that TOTP is confirmed.
                auth.login(
                    request,
                    pending_user,
                    backend="django.contrib.auth.backends.ModelBackend",
                )
                request.session.pop("setup_totp_secret", None)
                request.session.pop("setup_user_id", None)
                return redirect("dashboard")
            error = "Invalid code — check your authenticator clock"

        uri = otpauth_uri(secret, pending_user.get_username())
        return render(request, "setup.html", {
            "step": 2,
            "totp_secret": secret,
            "totp_uri": uri,
            "totp_qr_svg": _totp_qr_svg(uri),
            "error": error,
        })

    # ── Step 1: Account creation ─────────────────────────────────────────
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        confirm = request.POST.get("confirm", "")

        if not username or not password:
            error = "Username and password are required"
        elif password != confirm:
            error = "Passwords do not match"
        elif len(password) < 8:
            error = "Password must be at least 8 characters"
        else:
            user = User.objects.create_superuser(username=username, password=password)
            secret = generate_secret()
            request.session["setup_user_id"] = user.pk
            request.session["setup_totp_secret"] = secret
            uri = otpauth_uri(secret, username)
            return render(request, "setup.html", {
                "step": 2,
                "totp_secret": secret,
                "totp_uri": uri,
                "totp_qr_svg": _totp_qr_svg(uri),
            })

    return render(request, "setup.html", {"step": 1, "error": error})


def _branding():
    """Business branding for the pre-auth login page, or None.

    Imported lazily so the login page still renders if the Business app is
    absent from this build — branding is decoration, never a gate on signing in.
    """
    try:
        from apps_business.branding.models import BrandingConfig
    except ImportError:
        return None
    try:
        return BrandingConfig.load()
    except DatabaseError:
        return None


def login_view(request):
    User = get_user_model()
    if not User.objects.exists():
        return redirect("setup")
    if request.user.is_authenticated:
        return redirect("dashboard")

    error = None
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        ip = request.META.get("REMOTE_ADDR")

        if _login_blocked(username, ip):
            error = "Too many failed sign-in attempts. Try again in a few minutes."
            return render(
                request, "login.html",
                {"error": error, "branding": _branding()},
                status=429,
            )

        user = authenticate(request, username=username, password=password)
        if user is not None:
            _clear_login_failures(username)
            # Not signed in yet: the password is one factor, and every account
            # proves a second on /login/verify/ (see login_mfa).
            from .login_mfa import begin
            return begin(request, user, request.GET.get("next", "/"))

        _record_login_failure(username, ip)
        error = "Invalid username or password"

    from .login_mfa import passkeys_offered
    return render(request, "login.html", {"error": error, "branding": _branding(),
                                          "passkeys": passkeys_offered(request)})


def logout_view(request):
    auth.logout(request)
    return redirect("login")


@extend_schema(request=None, responses={200: AccountsSessionRemainingSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def session_activity(request):
    """The browser's heartbeat (QA-14). Sent only on real interaction.

    The middleware already refreshed ``last_active`` — this path is on the
    activity list — so the view just reports what that bought.
    """
    from .session_timeout import remaining
    return Response(remaining(request.session))


@extend_schema(responses={200: AccountsSessionRemainingSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def session_status(request):
    """Time left on the session, for the countdown. A background GET: checked,
    never refreshing, or an open tab would sit out the idle clock forever."""
    from .session_timeout import remaining
    return Response(remaining(request.session))


@extend_schema(methods=["POST"], request=None, responses={
    200: AccountsTotpCodeSerializer,
    # Not a DEBUG build: the helper answers it does not exist here.
    (404, "application/json"): AccountsErrorSerializer,
    # A user with no secret has no code to hand back.
    (400, "application/json"): AccountsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def totp_debug_code(request):
    """Return the current TOTP code for the authenticated user.

    DEBUG-only helper so local tests can confirm a deploy without pulling out
    a phone. Only available when DEBUG is on.
    """
    from django.conf import settings
    if not settings.DEBUG:
        return Response({"error": "Not available"}, status=404)
    profile = _get_or_create_profile(request.user)
    if not profile.totp_secret:
        return Response({"error": "No secret"}, status=400)
    return Response({"code": generate_totp(profile.totp_secret)})


# ---------------------------------------------------------------------------
# User + role management (seats are counted, never enforced — §6)
# ---------------------------------------------------------------------------

def _user_row(u):
    from vigil import scoping

    from .permissions import role_of
    return {
        "id": u.pk,
        "username": u.username,
        "email": u.email,
        "role": role_of(u),
        # Roles held per site (Sites button) replace the install-wide role, so
        # the page shows "By site" rather than a role that does not apply.
        "by_site": bool(scoping.site_roles_for(u)),
        "is_active": u.is_active,
        "date_joined": u.date_joined.isoformat(),
    }


@extend_schema(responses={200: AccountsCapabilitiesSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def capabilities_index(request):
    """The permission vocabulary, for the operator capability matrix UI.

    Served rather than duplicated in JavaScript: the frontend used to carry
    its own copy, which silently went stale the moment a new app was added to
    CAPABILITIES — the new verbs simply could not be granted through the UI.
    """
    from .permissions import CAPABILITIES

    def ordered(verbs):
        # "view" first, then alphabetical: frozensets have no order, and the
        # matrix should not reshuffle between requests.
        rest = sorted(v for v in verbs if v != "view")
        return (["view"] if "view" in verbs else []) + rest

    return Response({app: ordered(verbs) for app, verbs in
                     sorted(CAPABILITIES.items())})


@extend_schema(methods=["GET"], responses=AccountsSettingsAccessSerializer)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def settings_access_index(request):
    """Each settings page and how this user may use it (S1 04h): the
    settings UI hides and greys panes from this, and the server enforces the
    same map (permissions.SETTINGS_ACCESS)."""
    from .permissions import SETTINGS_ACCESS, settings_visibility
    return Response({page: settings_visibility(request.user, page) for page in SETTINGS_ACCESS})


@extend_schema(methods=["GET"], responses={
    200: AccountsUsersIndexSerializer,
    403: AccountsDetailSerializer,
})
@extend_schema(methods=["POST"], request=AccountsUserCreateSerializer, responses={
    201: AccountsUserRowSerializer,
    400: AccountsDetailSerializer,
    402: AccountsUpgradeSerializer,
    403: AccountsDetailSerializer,
})
@api_view(["GET", "POST"])
def users_index(request):
    from vigil import licensing

    from .permissions import IsAdmin, settings_allows
    if not IsAdmin().has_permission(request, None):
        return Response({"detail": IsAdmin.message}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (users).
    if not settings_allows(request.user, "users", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)

    User = get_user_model()
    if request.method == "GET":
        return Response({
            "seats_used": licensing.seats_used(),
            "seats_allowed": licensing.seats_allowed(),
            "users": [_user_row(u) for u in User.objects.order_by("date_joined")],
        })

    username = (request.data.get("username") or "").strip()
    password = request.data.get("password") or ""
    if not username or not password:
        return Response({"detail": "username and password are required"}, status=400)
    if User.objects.filter(username=username).exists():
        return Response({"detail": "username already exists"}, status=400)
    # Deliberately NO seat check here. Seat #5 on a 4-seat license works;
    # the banner (vigil.licensing.banners) is the entire enforcement (§6).
    user = User.objects.create_user(
        username=username, password=password,
        email=(request.data.get("email") or "").strip(),
    )
    role = request.data.get("role") or ""
    if role:
        resp = _apply_role(user, role)
        if resp is not None:
            user.delete()  # don't leave a half-created user behind a 402
            return resp
    return Response(_user_row(user), status=201)


@extend_schema(methods=["PATCH"], request=AccountsUserCreateSerializer, responses={
    200: AccountsUserRowSerializer,
    400: AccountsDetailSerializer,
    402: AccountsUpgradeSerializer,
    403: AccountsDetailSerializer,
    # A missing user is answered with an empty body.
    404: None,
})
@api_view(["PATCH"])
def user_role(request, user_id):
    from .permissions import IsAdmin, settings_allows
    if not IsAdmin().has_permission(request, None):
        return Response({"detail": IsAdmin.message}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (users).
    if not settings_allows(request.user, "users", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)
    User = get_user_model()
    try:
        user = User.objects.get(pk=user_id)
    except User.DoesNotExist:
        return Response(status=404)
    resp = _apply_role(user, request.data.get("role") or "")
    return resp if resp is not None else Response(_user_row(user))


@extend_schema(methods=["DELETE"], responses={
    # Success and a missing user are both answered with an empty body.
    204: None,
    400: AccountsDetailSerializer,
    403: AccountsDetailSerializer,
    404: None,
})
@api_view(["DELETE"])
def user_detail(request, user_id):
    """Delete a user. Admin-only, with four guards: you cannot delete your own
    account (that is what makes you an admin), only a superuser may delete a
    superuser, and neither the last superuser nor the last administrator can be
    deleted (either would lock the install out of settings and enrollment)."""
    from .models import Role
    from .permissions import OWNER, IsAdmin, role_of, settings_allows

    if not IsAdmin().has_permission(request, None):
        return Response({"detail": IsAdmin.message}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (users).
    if not settings_allows(request.user, "users", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)
    User = get_user_model()
    try:
        target = User.objects.get(pk=user_id)
    except User.DoesNotExist:
        return Response(status=404)
    if target.pk == request.user.pk:
        return Response({"detail": "You cannot delete your own account."}, status=400)

    # Every role that can reach settings and decide enrollments. OWNER is the
    # effective role of a superuser (docs/rbac.md §1.2), never a stored one, so
    # both guards below count it alongside ADMIN.
    admin_roles = (OWNER, Role.ADMIN)
    # Who would still be here if the target went: an inactive account is already
    # unable to sign in, so it never counts as someone left to log in as.
    keepable = list(User.objects.filter(is_active=True).exclude(pk=target.pk))

    if target.is_superuser and not request.user.is_superuser:
        return Response(
            {"detail": "Only a superuser can delete a superuser."}, status=403
        )
    if target.is_superuser and not any(u.is_superuser for u in keepable):
        return Response(
            {"detail": "Cannot delete the last superuser."}, status=400
        )
    # `keepable` is everyone but the target, so no administrator left in it
    # means the target was the last one.
    if (role_of(target) in admin_roles
            and not any(role_of(u) in admin_roles for u in keepable)):
        return Response(
            {"detail": "Cannot delete the last administrator."}, status=400
        )
    target.delete()
    return Response(status=204)


def _apply_role(user, role: str):
    """Set *role* on *user*'s profile. Returns an error Response or None.

    ADMIN and VIEWER are free (they ARE the free tier: 1 admin + 1 read-only).
    OPERATOR — a third kind of human authority — is the Business
    ``rbac_advanced`` feature. The gate is on GRANTING the role: existing
    operators keep working after a lapse (§6 — never lock a human out
    mid-incident).
    """
    from vigil import licensing

    from .models import Role

    if role not in Role.values:
        return Response({"detail": f"unknown role {role!r}"}, status=400)
    if role == Role.OPERATOR and not licensing.has_feature("rbac_advanced"):
        return Response(licensing.upgrade_body("rbac_advanced"), status=402)
    if role == Role.ADMIN:
        cap = licensing.admin_cap()
        if cap is not None:
            from .permissions import OWNER, role_of

            admin_roles = (OWNER, Role.ADMIN)
            User = type(user)
            already = sum(
                1 for u in User.objects.filter(is_active=True).exclude(pk=user.pk)
                if role_of(u) in admin_roles
            )
            # Existing Admins keep working — only a NEW one past the cap is
            # refused, and only on Free. Nothing here touches monitoring.
            if already >= cap and role_of(user) not in admin_roles:
                return Response(licensing.upgrade_body("admin_seats"), status=402)
    profile, _ = UserProfile.objects.get_or_create(user=user)
    profile.role = role
    profile.save(update_fields=["role"])
    # Keep is_staff in lockstep so Django admin and role_of() agree.
    user.is_staff = role == Role.ADMIN
    user.save(update_fields=["is_staff"])
    return None


# ---------------------------------------------------------------------------
# Profile picture (design branch)
# ---------------------------------------------------------------------------

from drf_spectacular.utils import inline_serializer  # noqa: E402
from rest_framework import serializers as drf_serializers  # noqa: E402

AVATAR_MAX_BYTES = 256 * 1024
_AVATAR_MAGIC = {"image/png": b"\x89PNG\r\n\x1a\n", "image/jpeg": b"\xff\xd8\xff", "image/webp": b"RIFF"}


def clean_avatar(data_uri: str) -> tuple[str, str | None]:
    """The data URI back if it is a real PNG, JPEG or WebP under the size
    limit, else an error. The bytes are checked, not just the label: an SVG or
    HTML file named image/png never reaches a page."""
    import base64
    import binascii
    import re

    m = re.fullmatch(r"data:(image/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=\s]+)", data_uri or "")
    if not m:
        return "", "Send a PNG, JPEG or WebP image."
    try:
        raw = base64.b64decode(m.group(2), validate=False)
    except (binascii.Error, ValueError):
        return "", "That image could not be read."
    if len(raw) > AVATAR_MAX_BYTES:
        return "", "Use an image under 256 KB."
    kind = m.group(1)
    if not raw.startswith(_AVATAR_MAGIC[kind]) or (kind == "image/webp" and raw[8:12] != b"WEBP"):
        return "", "That file is not the image type it says it is."
    return f"data:{kind};base64,{base64.b64encode(raw).decode()}", None


@extend_schema(methods=["GET", "DELETE"], request=None,
               responses={200: inline_serializer("AccountsAvatar", {"avatar": drf_serializers.CharField()})})
@extend_schema(methods=["PUT"],
               request=inline_serializer("AccountsAvatarWrite", {"avatar": drf_serializers.CharField(
                   help_text="A data: URI holding a PNG, JPEG or WebP image of at most 256 KB.")}),
               responses={200: inline_serializer("AccountsAvatarSet", {"avatar": drf_serializers.CharField()}),
                          400: inline_serializer("AccountsAvatarError", {"error": drf_serializers.CharField()})})
@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated])
def my_avatar(request):
    """Your own profile picture: read, set (a data: URI) or remove."""
    profile, _ = UserProfile.objects.get_or_create(user=request.user)
    if request.method == "GET":
        return Response({"avatar": profile.avatar})
    if request.method == "DELETE":
        profile.avatar = ""
        profile.save(update_fields=["avatar"])
        return Response({"avatar": ""})
    cleaned, error = clean_avatar(str(request.data.get("avatar") or ""))
    if error:
        return Response({"error": error}, status=400)
    profile.avatar = cleaned
    profile.save(update_fields=["avatar"])
    return Response({"avatar": cleaned})
