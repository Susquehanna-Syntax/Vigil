"""The one definition of an inline script's identity.

Byte-identical copy in server/apps/tasks/scripthash.py (phase 06b adds it and a sync test).
The agent, the `vigil-agent allow-script` CLI and the task editor must all compute the same
hash, or an approved script is refused.

The approval binds the ``shell`` param to the body: the same text run by two
shells can take two different paths, so what the host owner reviewed must be
the shell too. An approval made before 2027.1 is the body-only form
(``legacy_hash``). 2027.1 agents still accept it for any shell, with a
deprecation warning, so mixed fleets keep working; the next release drops it.
"""
import hashlib

PREFIX = "sha256:"


def normalise(body: str) -> str:
    """CRLF → LF, then exactly one trailing newline."""
    return body.replace("\r\n", "\n").rstrip("\n") + "\n"


def script_hash(body: str, shell: str = "") -> str:
    """Hash of a body as approved for one shell.

    No ``shell`` gives the body-only form; see ``legacy_hash``.
    """
    preimage = normalise(body) if not shell else f"shell:{shell}\n" + normalise(body)
    return PREFIX + hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def legacy_hash(body: str) -> str:
    """Body-only hash: the pre-2027.1 approval form, and what 2026.x agents check."""
    return script_hash(body, "")
