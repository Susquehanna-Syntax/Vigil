from rest_framework.response import Response

from .agent_signature import HEADER_META, verify_request
from .models import Host


def authenticate_agent(request, allow_unapproved: bool = False,
                       allow_late: bool = False, may_enrol: bool = False):
    """Validate a Bearer agent token, and its signature if it carries one.

    Returns (Host, None) on success or (None, error Response) on failure.

    Only an approved host passes unless *allow_unapproved*. Registering is open
    by design, so a token alone proves nothing until an admin approves the host:
    without this, a host nobody approved could fetch registry credentials and
    use every other agent endpoint. Check-in is the one caller that opts out,
    since a pending host has to check in to reach the enrolment queue.

    A request may also carry a signature made with the host's own Ed25519 key
    (issue #66). When it does, the signature must verify (401 otherwise). A request
    with no signature still passes for now; 66.4 refuses those except check-in
    and self-update. Verification reads the raw body, so it must run before
    anything parses ``request.data``. *allow_late* accepts a signature older than
    its window; only a relay's replayed check-in asks for that. *may_enrol* lets
    a host with no key on file be checked against the one its body brings: check-in
    asks for that, since it is where a host's first key is stored.
    """
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if not header.startswith("Bearer "):
        return None, Response({"error": "Agent token required"}, status=401)
    token = header[7:].strip()
    try:
        host = Host.objects.by_token(token).get()
    except Host.DoesNotExist:
        return None, Response({"error": "Invalid agent token"}, status=401)
    if request.META.get(HEADER_META) is not None:
        ok, reason = verify_request(request, host, allow_late=allow_late,
                                    may_enrol=may_enrol)
        if not ok:
            return None, Response({"error": reason}, status=401)
    if not allow_unapproved and host.status in (Host.Status.PENDING, Host.Status.REJECTED):
        return None, Response({"error": "This host has not been approved"}, status=403)
    return host, None
