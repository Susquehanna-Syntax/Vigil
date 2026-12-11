"""The relay container's entry point: `python -m vigil_relay`."""

import logging
import ssl
import sys

from aiohttp import web

from . import __version__
from .app import make_app
from .config import Config, from_env

#: Key-exchange groups in preference order (pq.3): the hybrid ML-KEM first, with
#: the two curves every recent client can still do behind it.
_TLS_GROUPS = "X25519MLKEM768:X25519:secp256r1:secp384r1"

logger = logging.getLogger("vigil_relay.__main__")


def banner(cfg: Config) -> str:
    """The one line the container logs at start. Keys and hashes never appear here."""
    tls = "on" if cfg.tls_cert and cfg.tls_key else "off"
    return (f"vigil-relay {__version__} on :{cfg.port} (tls {tls}), "
            f"tenants: {','.join(sorted(cfg.tenants))}")


def _prefer_hybrid_groups(ctx) -> None:
    """Ask for the post-quantum key-exchange group first (pq.3).

    OpenSSL 3.5 already offers `X25519MLKEM768`; naming the list here only makes
    the preference explicit and unambiguous. Every failure is a reason to keep the
    defaults — an `ssl` that has no `set_groups`, an OpenSSL that has never heard
    of that group — because a relay that cannot set a preference should still be a
    relay, and a hybrid key exchange is an upgrade rather than a requirement."""
    if not hasattr(ctx, "set_groups"):
        return
    try:
        ctx.set_groups(_TLS_GROUPS)
    except (ValueError, ssl.SSLError) as exc:
        logger.info("keeping this build's default TLS groups (%s); it cannot offer "
                    "%s — upgrade OpenSSL to 3.5+ for a post-quantum key exchange",
                    exc, _TLS_GROUPS.split(":")[0])


def _ssl_context(cfg: Config):
    if cfg.tls_cert and cfg.tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg.tls_cert, cfg.tls_key)
        _prefer_hybrid_groups(ctx)
        return ctx
    return None


def main() -> None:
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr, format="%(message)s")
    cfg = from_env()
    print(banner(cfg), flush=True)
    web.run_app(make_app(cfg), port=cfg.port, ssl_context=_ssl_context(cfg), access_log=None)


if __name__ == "__main__":
    main()
