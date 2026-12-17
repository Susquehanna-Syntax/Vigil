"""Server half of the 103.1 security-posture snapshot.

The agent caps what it sends, but the wire is untrusted input: the caps and
the shapes are enforced again here. The three sections merge independently —
an omitted section means "this agent cannot know" (wrong OS, failing probe),
so the previous report for it stays; only a reported section is replaced.

Nulls are data: `enabled: null` is "registered but we cannot read its state"
and renders as unknown. Coercing it to false would turn an unanswered
question into a wrong security answer.
"""

from django.utils import timezone

#: Same ceilings as the collector, re-applied because a host may be lying.
_MAX_MEMBERS = 50
_MAX_VOLUMES = 20
_MAX_PRODUCTS = 20
_STR_LEN = 120
_MAX_COUNT = 100_000


def ingest_security_posture(host, raw) -> bool:
    """Merge a reported snapshot into the host; True when anything was stored.

    A payload with no usable section stores nothing and does not re-stamp
    ``security_posture_at``: an empty probe round must not make a month-old
    snapshot look fresh.
    """
    if not isinstance(raw, dict):
        return False
    sections = (("av", _clean_av),
                ("encryption", _clean_encryption),
                ("local_admins", _clean_local_admins))
    clean = {}
    for key, cleaner in sections:
        value = cleaner(raw.get(key))
        if value is not None:
            clean[key] = value
    if not clean:
        return False
    stored = dict(host.security_posture) if isinstance(host.security_posture, dict) else {}
    stored.update(clean)
    # Only known keys ever reach the dict: a stored snapshot is rebuilt from
    # these three sections on every write, never merged with stray keys.
    stored = {key: stored[key] for key, _ in sections if key in stored}
    host.security_posture = stored
    host.security_posture_at = timezone.now()
    host.save(update_fields=["security_posture", "security_posture_at"])
    return True


def _text(value) -> str:
    return str(value if value is not None else "").strip()[:_STR_LEN]


def _clean_av(raw):
    if not isinstance(raw, dict):
        return None
    clean: dict = {}
    products = raw.get("products")
    if isinstance(products, list):
        kept = []
        for item in products:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("name"))
            if not name:
                continue
            enabled = item.get("enabled")
            kept.append({"name": name,
                         "enabled": enabled if isinstance(enabled, bool) else None})
            if len(kept) >= _MAX_PRODUCTS:
                break
        clean["products"] = kept
    defender = raw.get("defender")
    if isinstance(defender, dict):
        age = defender.get("signature_age_days")
        clean["defender"] = {
            "signature_age_days": (age if isinstance(age, int)
                                   and not isinstance(age, bool) and age >= 0 else None),
            "signature_updated_at": _text(defender.get("signature_updated_at")) or None,
        }
    return clean or None


def _clean_encryption(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("volumes"), list):
        return None
    kept = []
    for item in raw["volumes"]:
        if not isinstance(item, dict):
            continue
        protected = item.get("protected")
        kept.append({"mount": _text(item.get("mount")),
                     "method": _text(item.get("method")),
                     "protected": protected if isinstance(protected, bool) else None})
        if len(kept) >= _MAX_VOLUMES:
            break
    return {"volumes": kept}


def _clean_local_admins(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("members"), list):
        return None
    members: list[str] = []
    for entry in raw["members"]:
        name = _text(entry if isinstance(entry, str) else "")
        if name and name not in members:
            members.append(name)
        if len(members) >= _MAX_MEMBERS:
            break
    # count is derived, not trusted: an agent claiming 400 admins while sending
    # 3 names reports 3. Only a full list may stand for a longer one, because
    # "50" for a host with 80 administrators is a wrong answer.
    count = len(members)
    claimed = raw.get("count")
    if count == _MAX_MEMBERS and isinstance(claimed, int) and not isinstance(claimed, bool):
        count = min(max(count, claimed), _MAX_COUNT)
    return {"group": _text(raw.get("group")), "members": members, "count": count}
