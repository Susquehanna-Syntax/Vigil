"""pq.3 item 4: the hybrid TLS group, preferred where the relay serves TLS itself.

The relay is the one place Vigil terminates TLS with its own hand, so it is the
one place that can say which key-exchange group to offer. The preference is a
polite one: an OpenSSL too old to know `X25519MLKEM768`, or a Python that does not
expose `set_groups` at all (neither is guaranteed — this build's own `ssl` has no
such method), keeps its defaults rather than losing its listener. The group is an
upgrade, never a requirement.

The context here is always a stub: a real one cannot be asked what it set without
an OpenSSL that can set it, and the point of these tests is the fallback.
"""

import logging
import unittest
from unittest import mock

from vigil_relay.__main__ import _prefer_hybrid_groups, _ssl_context
from vigil_relay.config import Config

GROUPS = "X25519MLKEM768:X25519:secp256r1:secp384r1"
LOGGER = "vigil_relay.__main__"


class _NoGroupsContext:
    """A context this build's `ssl` would hand back with no way to prefer a
    group: no `set_groups` attribute at all, so `hasattr` is what stops us."""

    def __init__(self):
        self.loaded = False

    def load_cert_chain(self, certfile, keyfile=None):
        self.loaded = True


class _StubContext:
    """Enough of `ssl.SSLContext` for these three lines of behaviour. The one
    shape it cannot stand for is "no set_groups" — see `_NoGroupsContext`."""

    def __init__(self, raises=None):
        self.loaded = False
        self.groups_set = None
        self._raises = raises

    def load_cert_chain(self, certfile, keyfile=None):
        self.loaded = True

    def set_groups(self, groups):
        if self._raises is not None:
            raise self._raises
        self.groups_set = groups


def _config(**overrides):
    fields = {"tenants": {"default": "0" * 64}, "queue_dir": "/tmp",
              "request_timeout": 5.0, "tls_cert": "/tls/c.pem", "tls_key": "/tls/k.pem"}
    fields.update(overrides)
    return Config(**fields)


class PreferGroupsTests(unittest.TestCase):
    def setUp(self):
        log = logging.getLogger(LOGGER)
        self._level = log.level
        log.setLevel(logging.INFO)
        self.addCleanup(setattr, log, "level", self._level)

    def test_the_hybrid_group_is_preferred_first(self):
        stub = _StubContext()
        _prefer_hybrid_groups(stub)
        self.assertEqual(stub.groups_set, GROUPS)
        self.assertTrue(stub.groups_set.startswith("X25519MLKEM768"))

    def test_a_python_without_set_groups_is_left_alone_silently(self):
        """The attribute itself is missing — which is what this interpreter's
        `ssl` module looks like. No log, no exception, defaults kept."""
        stub = _NoGroupsContext()
        with self.assertNoLogs(LOGGER, level="INFO"):
            _prefer_hybrid_groups(stub)   # returns quietly: no log, nothing raised
        self.assertFalse(hasattr(stub, "set_groups"),
                         "the stub is meant to look like a build without it")

    def test_an_openssl_that_rejects_the_group_keeps_its_defaults(self):
        """`set_groups` answers ValueError for a name it has never heard of. The
        relay must still listen with the curve list it was built with, and say
        once in the log why it did not get the hybrid one."""
        stub = _StubContext(raises=ValueError("unknown group name"))
        with self.assertLogs(LOGGER, level="INFO") as logs:
            _prefer_hybrid_groups(stub)
        self.assertIsNone(stub.groups_set)
        self.assertIn("X25519MLKEM768", " ".join(logs.output))

    def test_an_ssl_error_from_the_group_call_is_equally_benign(self):
        stub = _StubContext(raises=__import__("ssl").SSLError("not supported"))
        with self.assertLogs(LOGGER, level="INFO"):
            _prefer_hybrid_groups(stub)
        self.assertIsNone(stub.groups_set)


class SslContextTests(unittest.TestCase):
    """The context the relay is served with: a real one when TLS is configured,
    its groups preferred if this build can prefer them, and nothing at all when
    there is no certificate to serve."""

    def test_the_stub_is_handed_the_group_and_returned(self):
        stub = _StubContext()
        with mock.patch("vigil_relay.__main__.ssl.SSLContext", return_value=stub):
            ctx = _ssl_context(_config())
        self.assertIs(ctx, stub)
        self.assertTrue(stub.loaded)
        self.assertEqual(stub.groups_set, GROUPS)

    def test_a_build_that_cannot_prefer_groups_still_gets_its_context(self):
        """Exactly today's interpreter: no `set_groups` anywhere on the context."""
        plain = _NoGroupsContext()
        with mock.patch("vigil_relay.__main__.ssl.SSLContext", return_value=plain):
            ctx = _ssl_context(_config())
        self.assertIs(ctx, plain)
        self.assertTrue(plain.loaded)

    def test_a_real_context_of_this_build_returns_without_complaining(self):
        """The fallback is not only a stub's problem: with a real key pair and no
        `set_groups` to call, the listener still comes up."""
        import ssl

        if hasattr(ssl.SSLContext, "set_groups"):
            self.skipTest("this build can set groups; nothing to fall back from")
        cert, key = _self_signed_pair()
        cfg = _config(tls_cert=str(cert), tls_key=str(key))
        ctx = _ssl_context(cfg)
        self.assertIsInstance(ctx, ssl.SSLContext)

    def test_no_certificate_means_no_context_at_all(self):
        self.assertIsNone(_ssl_context(_config(tls_cert="", tls_key="")))


def _self_signed_pair():
    """A throwaway certificate to load a real context with — no network, and the
    key lives in a temp directory the interpreter's exit cleans up."""
    import datetime
    import tempfile
    from pathlib import Path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "relay-test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.UTC))
            .not_valid_after(datetime.datetime.now(datetime.UTC)
                             + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    directory = Path(tempfile.mkdtemp(prefix="vigil-relay-tls-"))
    cert_path = directory / "c.pem"
    key_path = directory / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return cert_path, key_path


if __name__ == "__main__":
    unittest.main()
