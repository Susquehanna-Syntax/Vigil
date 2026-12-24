"""Django's SecurityMiddleware, with a redirect that cannot cut Vigil's own callers
off (#70)."""

from django.conf import settings
from django.middleware.security import SecurityMiddleware

from apps.relays.trust import from_link, is_agent_path

HEALTH_PATH = "/api/v1/health/"


class HttpsRedirectMiddleware(SecurityMiddleware):
    """Two callers always use plain HTTP inside the deployment: the container's
    health check and the relay link. They are never redirected.

    A redirect that VIGIL_TLS_MODE turned on, rather than VIGIL_SSL_REDIRECT, must
    also be safe on an install that never asked for one, so it leaves alone:

    - a request without ``X-Forwarded-Proto``. It came straight to the port, or
      through a proxy that does not send the header, where redirecting would loop;
    - agents. A redirected POST arrives as a GET, so they would go silent.
    """

    def process_request(self, request):
        if request.path == HEALTH_PATH or from_link(request):
            return None
        if not settings.VIGIL_HTTPS.redirect_asked_for and (
                "HTTP_X_FORWARDED_PROTO" not in request.META
                or is_agent_path(request.path)):
            return None
        return super().process_request(request)
