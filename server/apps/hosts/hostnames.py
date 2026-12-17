"""What Vigil accepts as a host's name.

RFC 1123 names (letters, digits, hyphens; dot-separated labels of 1–63
characters, at most 253 in all, no label starting or ending with a hyphen),
plus underscores, which Windows computer names may contain. Nothing else:
the name ends up inside installer answer files and .rdp files.
"""

import re

_LABEL = re.compile(r"\A[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\Z")


def is_valid_hostname(value) -> bool:
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    name = value.removesuffix(".")
    return bool(name) and all(_LABEL.match(label) for label in name.split("."))


def safe_hostname(host) -> str:
    """The host's name if valid, otherwise a stand-in derived from its id."""
    if is_valid_hostname(host.hostname):
        return host.hostname
    return f"host-{str(host.pk).replace('-', '')[:12]}"
