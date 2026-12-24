"""HTTPS in one setting (#70): ``VIGIL_TLS_MODE``.

Serving Vigil over HTTPS takes six variables that have to agree. The mode gives
all six a value, and any of them set on its own still wins. ``settings`` reads
the result once, as it loads.

``off``    plain HTTP on a trusted network
``proxy``  a proxy or tunnel ends TLS in front of Vigil, forwards plain HTTP and
           says so in ``X-Forwarded-Proto``

There is no mode for Vigil ending TLS itself: the shipped compose file has no
way to give it a certificate.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from django.core.exceptions import ImproperlyConfigured

#: Neither mode extends HSTS to subdomains or to browsers' preload lists: both
#: lock out hosts this install may not own. A day of HSTS, not the usual two
#: years, because a browser that saw it refuses plain HTTP for that long.
DEFAULTS = {
    "off": {"VIGIL_TRUST_PROXY": "false",
            "VIGIL_SECURE_COOKIES": "false",
            "VIGIL_SSL_REDIRECT": "false",
            "VIGIL_HSTS_SECONDS": "0",
            "VIGIL_HSTS_INCLUDE_SUBDOMAINS": "false",
            "VIGIL_HSTS_PRELOAD": "false"},
    "proxy": {"VIGIL_TRUST_PROXY": "true",
              "VIGIL_SECURE_COOKIES": "true",
              "VIGIL_SSL_REDIRECT": "true",
              "VIGIL_HSTS_SECONDS": "86400",
              "VIGIL_HSTS_INCLUDE_SUBDOMAINS": "false",
              "VIGIL_HSTS_PRELOAD": "false"},
}
KNOBS = tuple(DEFAULTS["off"])


def _on(value: str) -> bool:
    return value.lower() in ("true", "1", "yes")


@dataclass(frozen=True)
class Https:
    mode: str
    #: The variables somebody set, with what they set. Empty ones do not count:
    #: compose passes ``${VAR:-}`` for each of them.
    explicit: Mapping[str, str]

    def _value(self, name: str) -> str:
        return self.explicit.get(name) or DEFAULTS[self.mode][name]

    @property
    def trust_proxy(self) -> bool:
        return _on(self._value("VIGIL_TRUST_PROXY"))

    @property
    def secure_cookies(self) -> bool:
        return _on(self._value("VIGIL_SECURE_COOKIES"))

    @property
    def redirect(self) -> bool:
        """Whether to redirect to HTTPS at all. Without proxy trust Vigil cannot
        tell HTTPS from HTTP, so a redirect only the mode asked for stays off."""
        return _on(self._value("VIGIL_SSL_REDIRECT")) and (
            self.trust_proxy or self.redirect_asked_for)

    @property
    def redirect_asked_for(self) -> bool:
        return _on(self.explicit.get("VIGIL_SSL_REDIRECT", ""))

    @property
    def hsts_seconds(self) -> int:
        value = self._value("VIGIL_HSTS_SECONDS")
        try:
            return int(value)
        except ValueError:
            raise ImproperlyConfigured(
                f"VIGIL_HSTS_SECONDS={value!r} is not a number of seconds.") from None

    @property
    def hsts_include_subdomains(self) -> bool:
        return _on(self._value("VIGIL_HSTS_INCLUDE_SUBDOMAINS"))

    @property
    def hsts_preload(self) -> bool:
        return _on(self._value("VIGIL_HSTS_PRELOAD"))

    def warnings(self) -> list[str]:
        """Variables set against the mode in a way that hurts. Vigil still starts."""
        found = []
        if self.redirect_asked_for and not self.trust_proxy:
            found.append(
                "VIGIL_SSL_REDIRECT is on but VIGIL_TRUST_PROXY is off. Behind a proxy "
                "that ends TLS, Vigil then sees every request as plain HTTP and redirects "
                "it forever. Set VIGIL_TLS_MODE=proxy, or remove VIGIL_SSL_REDIRECT.")
        if self.mode == "off" and self.trust_proxy:
            found.append(
                "VIGIL_TRUST_PROXY is on while VIGIL_TLS_MODE is off. Vigil believes the "
                "X-Forwarded-* headers of anyone who can reach its port. If a proxy ends "
                "TLS in front of Vigil, set VIGIL_TLS_MODE=proxy; otherwise remove "
                "VIGIL_TRUST_PROXY.")
        return found

    def same_as_mode(self) -> str:
        """The mode that alone does what the variables set now do, or ``""``."""
        for mode in ("proxy", "off"):
            alone = Https(mode, {})
            if self.explicit and all(
                    getattr(self, field) == getattr(alone, field) for field in (
                        "trust_proxy", "secure_cookies", "redirect", "hsts_seconds",
                        "hsts_include_subdomains", "hsts_preload")):
                return mode
        return ""


def read(env: Mapping[str, str], public_url: str = "") -> Https:
    """The HTTPS settings in *env*. With no mode set, the public URL decides."""
    mode = env.get("VIGIL_TLS_MODE", "").strip().lower()
    if not mode:
        mode = "proxy" if public_url.lower().startswith("https://") else "off"
    if mode not in DEFAULTS:
        raise ImproperlyConfigured(
            f"VIGIL_TLS_MODE={mode!r} is not a TLS mode. Use off or proxy, or leave it "
            f"unset to follow VIGIL_PUBLIC_URL.")
    explicit = {name: env[name].strip() for name in KNOBS if env.get(name, "").strip()}
    return Https(mode, explicit)
