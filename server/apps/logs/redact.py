"""One-way scrubbing of likely secrets, applied before a log line is stored.

The agent can be pointed at any file on any host; whatever lives there —
database passwords on a command line, registry tokens in an application
trace, a private key mid-rotation — arrives here. This is not a compliance
filter and can never be complete: it removes the shapes that actually show
up in real logs, and everything else stays the operator's problem. Matching
is label-based (what a secret looks like next to its name), so ordinary log
text passes through untouched.
"""
import re

REPLACEMENT = "***"

_SECRET_NAME = (r"(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|"
                r"secret[_-]?key|access[_-]?key|private[_-]?key)")

#: A field or variable whose name ends in one of the words above: DB_PASSWORD,
#: client_secret, x-auth-token. "tokens" and "password reset" are not.
_NAMED = re.compile(rf"(?i)(?:^|.*[\W_]){_SECRET_NAME}$", re.S)


def _sub_keyvalue(match: re.Match) -> str:
    value = match.group("val")
    for quote in ('\\"', '"', "'"):
        if value.startswith(quote):
            closing = quote if len(value) > len(quote) and value.endswith(quote) else ""
            return f"{match.group('head')}{quote}{REPLACEMENT}{closing}"
    return f"{match.group('head')}{REPLACEMENT}"


_RULES = [
    # PEM private key material: keep the markers, drop everything between them.
    # A block cut off before its end marker is dropped to the end of the text.
    (re.compile(r"(-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----)[\s\S]*?"
                r"(?:(-----END [A-Z ]{0,40}PRIVATE KEY-----)|\Z)"),
     lambda m: f"{m.group(1)}\n{REPLACEMENT}" + (f"\n{m.group(2)}" if m.group(2) else "")),
    # HTTP header, plain or as a JSON member.
    (re.compile(r"""(?i)\b(Authorization\\?["']?\s*[:=]\s*\\?["']?(?:Bearer|Basic|Token)\s+)[^\s"'\\]+"""),
     lambda m: f"{m.group(1)}{REPLACEMENT}"),
    # name=value, name: value, "name": "value" and the same inside an escaped
    # JSON string. A quoted value is taken to its closing quote.
    (re.compile(rf"""(?i)(?P<head>(?<!\w)[\w.-]{{0,64}}?(?<![^\W_]){_SECRET_NAME}\b\\?["']?\s*[=:]\s*)"""
                r"""(?P<val>\\"(?:(?!\\").)*(?:\\")?|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^\s"']\S*)"""),
     _sub_keyvalue),
    # scheme://user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,20}://[^\s:/@]{0,64}:)[^\s/@]+(?=@)"),
     lambda m: f"{m.group(1)}{REPLACEMENT}"),
    # AWS-style long access keys.
    (re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), lambda m: REPLACEMENT),
    # A Vigil enrollment token is minted as secrets.token_urlsafe(32): exactly
    # 43 urlsafe characters, and it travels in installer URLs and answer paths
    # with no label to key on. Requiring both cases and a digit keeps long
    # names (a container, a unit) readable; a minted token always has them.
    (re.compile(r"(?<![\w-])(?=[\w-]*[a-z])(?=[\w-]*[A-Z])(?=[\w-]*[0-9])[A-Za-z0-9_-]{43}(?![\w-])"),
     lambda m: REPLACEMENT),
]


def redact(text) -> str:
    """Return *text* with recognised secret shapes replaced by ``***``."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    for pattern, replace in _RULES:
        text = pattern.sub(replace, text)
    return text


def names_a_secret(name: str) -> bool:
    """Would a value under this field name be one to hide?"""
    return bool(_NAMED.match(name[:200]))
