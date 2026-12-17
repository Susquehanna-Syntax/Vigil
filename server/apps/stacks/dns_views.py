"""DNS provider credentials (dom.2).

The token a DNS-01 route signs its challenges with is sealed at rest like an
env value (hosts.crypto) and shown in the clear exactly once per TOTP-reveal;
the list rows carry only booleans. The credential is PROTECT-linked from its
routes, so a row a live certificate still depends on refuses deletion.
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.hosts.crypto import encrypt_secret
from vigil import hooks, scoping

from .api_schema import (
    StacksDnsCredentialCreateSerializer,
    StacksDnsCredentialListSerializer,
    StacksDnsCredentialSerializer,
    StacksErrorSerializer,
    StacksRevealedDnsCredentialSerializer,
    StacksTotpSerializer,
)
from .models import DnsProviderCredential, StackDomain


def _cred_row(c: DnsProviderCredential) -> dict:
    return {"id": str(c.id), "name": c.name, "provider": c.provider,
            "has_token": bool(bytes(c.token_encrypted)),
            "has_secret": bool(bytes(c.secret_access_key_encrypted)),
            "access_key_id": c.access_key_id, "region": c.region,
            "site_id": str(c.site_id) if c.site_id else None,
            "created_at": c.created_at.isoformat()}


def _totp_denied(request):
    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, request.data):
        return Response({"detail": error, "needs_totp": True},
                        status=status.HTTP_401_UNAUTHORIZED)
    return None


@extend_schema(methods=["GET"], responses={200: StacksDnsCredentialListSerializer})
@extend_schema(methods=["POST"], request=StacksDnsCredentialCreateSerializer,
               responses={201: StacksDnsCredentialSerializer,
                          400: StacksErrorSerializer, 401: StacksErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def dns_credential_index(request):
    """List (never the secrets) or add a provider credential. Adding one asks
    for TOTP: it can mint and renew certificates for every name it is used
    with, which is the same power as owning those sites."""
    if request.method == "GET":
        return Response({"results": [_cred_row(c)
                                     for c in DnsProviderCredential.objects.all()]})
    site_id, denied = scoping.site_for_write(request.user, request.data.get("site_id"))
    if denied:
        return denied
    if denied := _totp_denied(request):
        return denied
    name = str(request.data.get("name") or "").strip()[:120]
    provider = str(request.data.get("provider") or "").strip().lower()
    token = str(request.data.get("token") or "")
    access_key_id = str(request.data.get("access_key_id") or "").strip()
    secret_access_key = str(request.data.get("secret_access_key") or "")
    region = str(request.data.get("region") or "").strip()
    if not name or provider not in DnsProviderCredential.Provider.values:
        return Response({"detail": f"name and a provider among "
                                   f"{list(DnsProviderCredential.Provider.values)} "
                                   f"are required"},
                        status=status.HTTP_400_BAD_REQUEST)
    if provider == DnsProviderCredential.Provider.ROUTE53:
        if not access_key_id or not secret_access_key.strip() or token.strip():
            return Response({"detail": "route53 needs an access key id and a secret "
                                       "access key — route53 uses the AWS keys, not "
                                       "an API token"},
                            status=status.HTTP_400_BAD_REQUEST)
    elif not token.strip():
        return Response({"detail": f"{provider} needs an API token"},
                        status=status.HTTP_400_BAD_REQUEST)
    if max(len(token), len(secret_access_key), len(access_key_id), len(region)) > 4096:
        return Response({"detail": "that is too long for a credential"},
                        status=status.HTTP_400_BAD_REQUEST)
    cred = DnsProviderCredential.objects.create(
        name=name, provider=provider,
        token_encrypted=encrypt_secret(token) if token else b"",
        access_key_id=access_key_id,
        secret_access_key_encrypted=encrypt_secret(secret_access_key) if secret_access_key else b"",
        region=region, created_by=request.user, site_id=site_id)
    hooks.emit("dns_credential_added", credential=cred, user=request.user)
    return Response(_cred_row(cred), status=status.HTTP_201_CREATED)


@extend_schema(methods=["DELETE"], request=StacksTotpSerializer,
               responses={204: None, 401: StacksErrorSerializer,
                          409: StacksErrorSerializer})
@api_view(["DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def dns_credential_detail(request, cred_id):
    """Drop a credential. Routes still using it refuse first (the FK is
    PROTECT as well): severing one would silently change how its
    certificate renews."""
    cred = get_object_or_404(DnsProviderCredential, pk=cred_id)
    if denied := scoping.write_denied(request.user, cred):
        return denied
    if denied := _totp_denied(request):
        return denied
    if StackDomain.objects.filter(dns_credential=cred).exists():
        return Response({"detail": "a route is still signed with this credential — "
                                   "re-add those routes without dns01 first"},
                        status=status.HTTP_409_CONFLICT)
    cred.delete()
    return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema(methods=["POST"], request=StacksTotpSerializer,
               responses={200: StacksRevealedDnsCredentialSerializer,
                          401: StacksErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def dns_credential_reveal(request, cred_id):
    """The credential in the clear, behind a fresh TOTP — the way back into a
    token an operator lost. The reveal itself is audited; what is audited is
    which credential, never its contents."""
    cred = get_object_or_404(DnsProviderCredential, pk=cred_id)
    if denied := scoping.write_denied(request.user, cred):
        return denied
    if denied := _totp_denied(request):
        return denied
    hooks.emit("dns_credential_revealed", credential=cred, user=request.user)
    return Response({"provider": cred.provider, "token": cred.token,
                     "access_key_id": cred.access_key_id,
                     "secret_access_key": cred.secret_access_key,
                     "region": cred.region})
