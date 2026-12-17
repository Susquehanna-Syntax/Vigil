"""Server half of the 103.1 security-posture snapshot.

The agent caps what it sends, but the wire is untrusted input: the caps and
the shapes are enforced again here. The three sections merge independently —
an omitted section means "this agent cannot know" (wrong OS, failing probe),
so the previous report for it stays; only a reported section is replaced.

Nulls are data: `enabled: null` is "registered but we cannot read its state"
and renders as unknown. Coercing it to false would turn an unanswered
question into a wrong security answer.
"""

from datetime import timedelta

from django.utils import timezone
from django.utils.dateparse import parse_datetime

#: Same ceilings as the collector, re-applied because a host may be lying.
_MAX_MEMBERS = 50
_MAX_VOLUMES = 20
_MAX_PRODUCTS = 20
_STR_LEN = 120
_MAX_COUNT = 100_000

#: The agent's posture refresh interval (its main loop re-probes hourly); the
#: server accepts a snapshot as evidence for twice that, so one missed round
#: does not turn a compliant fleet into an unevaluable one.
POSTURE_REFRESH_SECONDS = 3600
POSTURE_FRESH_SECONDS = 2 * POSTURE_REFRESH_SECONDS

#: The checks a SecurityRequirement can require, and the three values of
#: ``source_key = f"security:{check}:{host.id}"`` (apps.alerts.tasks).
SECURITY_CHECKS = ("av", "encryption", "admins")


def source_key(check: str, host_id) -> str:
    return f"security:{check}:{host_id}"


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
    at = timezone.now()
    # When each section arrived: one that stops coming must not look fresh
    # because the others still do.
    seen = {**_section_times(host), **{key: at.isoformat() for key in clean}}
    stored.update(clean)
    # Only known keys ever reach the dict: a stored snapshot is rebuilt from
    # these three sections on every write, never merged with stray keys.
    stored = {key: stored[key] for key, _ in sections if key in stored}
    stored["reported_at"] = {key: seen[key] for key in stored if key in seen}
    host.security_posture = stored
    host.security_posture_at = at
    host.save(update_fields=["security_posture", "security_posture_at"])
    return True


def _section_times(host) -> dict:
    """{section: ISO time it last arrived}. A snapshot stored before the times
    were kept has the one time for all of it."""
    posture = host.security_posture if isinstance(host.security_posture, dict) else {}
    times = posture.get("reported_at")
    if isinstance(times, dict):
        return times
    at = host.security_posture_at
    return {key: at.isoformat() for key in posture} if at else {}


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


# ── reading a stored snapshot against a requirement (103.2) ──────────────────
#
# The same three-way split the drawer makes (apps.hosts.security_posture was
# built for it): not reported, unknown, and a definite answer. Only a definite
# answer decides a requirement — the *_violation functions answer None for an
# unanswered question, which neither pages nor closes an alert — and
# a stale or absent snapshot raises nothing *and resolves nothing*: yesterday's
# unprotected volume is still unprotected until the host says otherwise.


def fresh_posture(host):
    """The sections of the host's posture that arrived recently, maybe none.

    Never reported and stale answer the same way here: no evidence, so the
    evaluator must not decide anything from them."""
    posture = host.security_posture
    if not isinstance(posture, dict):
        return {}
    since = timezone.now() - timedelta(seconds=POSTURE_FRESH_SECONDS)
    times = _section_times(host)
    return {key: value for key, value in posture.items()
            if (at := parse_datetime(str(times.get(key) or ""))) and at > since}


def _av_section(posture) -> dict:
    av = posture.get("av")
    return av if isinstance(av, dict) else {}


def _signature_age(posture):
    defender = _av_section(posture).get("defender")
    if not isinstance(defender, dict):
        return None
    age = defender.get("signature_age_days")
    if isinstance(age, bool) or not isinstance(age, int) or age < 0:
        return None
    return age


def judged_signature_age(posture):
    """Defender's signature age when it says something about the host's
    protection. Windows goes on reporting it after another antivirus took over
    and Defender switched itself off; that age is nobody's problem."""
    products = _av_section(posture).get("products")
    on = [str(p.get("name") or "").lower() for p in (products if isinstance(products, list) else [])
          if isinstance(p, dict) and p.get("enabled") is True]
    if on and not any("defender" in name for name in on):
        return None
    return _signature_age(posture)


def av_violation(posture, max_signature_age_days) -> bool | None:
    """AV known off (or none registered), or signatures older than the cap.

    Mirrors the drawer's ordering: any product on is on; else any unknown
    keeps the question open. A missing av section is "not reported".
    """
    products = _av_section(posture).get("products")
    on = None
    if isinstance(products, list):
        states = [p.get("enabled") for p in products if isinstance(p, dict)]
        on = True in states or (None if None in states else False)
        if on is False:
            return True
    age = judged_signature_age(posture)
    if age is not None and age > max_signature_age_days:
        return True
    return False if on else None


def encryption_violation(posture) -> bool | None:
    """At least one reported volume known unprotected. No volumes at all is
    nothing to encrypt, and an unknown one is an unanswered question."""
    enc = posture.get("encryption")
    volumes = enc.get("volumes") if isinstance(enc, dict) else None
    if not isinstance(volumes, list):
        return None
    states = [v.get("protected") for v in volumes if isinstance(v, dict)]
    return True if False in states else None if None in states else False


def admin_count(posture):
    """The drawer's number: the count the agent sent, at least as large as
    the names on it. None when the host never counted its admins."""
    admins = posture.get("local_admins")
    if not isinstance(admins, dict) or not isinstance(admins.get("members"), list):
        return None
    count = admins.get("count")
    if isinstance(count, bool) or not isinstance(count, int):
        count = 0
    return max(count, len(admins["members"]))


def admins_violation(posture, max_local_admins) -> bool | None:
    count = admin_count(posture)
    return None if count is None else count > max_local_admins


def posture_csv_row(posture) -> dict:
    """The five posture cells of the fleet CSV, worded as the drawer means
    them: "not reported" shows as blank cells (and not_reported for av_on),
    an unanswered question inside a snapshot shows as unknown."""
    out = {"av_on": "not_reported", "signature_age_days": "",
           "encrypted_volumes": "", "total_volumes": "", "admin_count": ""}
    if not isinstance(posture, dict):
        return out
    av = posture.get("av")
    if isinstance(av, dict):
        products = av.get("products")
        if isinstance(products, list):
            states = [p.get("enabled") for p in products if isinstance(p, dict)]
            # "none registered" and "off" are the same answer for a questionnaire:
            # no antivirus is running.
            out["av_on"] = ("true" if True in states
                            else "unknown" if None in states else "false")
        else:
            # An av section that carries no product list (a Defender-only
            # report): the AV state is unknown, exactly as the drawer draws it.
            out["av_on"] = "unknown"
        age = _signature_age(posture)
        if age is not None:
            out["signature_age_days"] = str(age)
    enc = posture.get("encryption")
    if isinstance(enc, dict) and isinstance(enc.get("volumes"), list):
        out["encrypted_volumes"] = str(sum(1 for v in enc["volumes"]
                                           if isinstance(v, dict) and v.get("protected") is True))
        out["total_volumes"] = str(len(enc["volumes"]))
    count = admin_count(posture)
    if count is not None:
        out["admin_count"] = str(count)
    return out
