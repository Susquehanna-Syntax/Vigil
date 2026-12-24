import re

from rest_framework import serializers

from .models import Alert, AlertRule, LogWatchRule

# Same bounds the agent re-checks every pushed rule against
# (agent/vigil_agent/collector/eventlog.py and collector/logwatch.py).
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_CHANNEL_RE = re.compile(r"^[A-Za-z0-9 _./-]{1,120}$")
#: An event provider's name; the agent's _PROVIDER_RE, character for character.
_PROVIDER_RE = re.compile(r"^[A-Za-z0-9 _.()/-]{1,120}$")
_KNOWN_LOGS = ("System", "Application", "Security")

#: One site (and the global scope) holds at most this many rules; the agent
#: caps its list at the same number, see logwatch.MAX_PUSHED_RULES.
MAX_RULES_PER_SCOPE = 20

_EVENTLOG_KEYS = {"log", "levels", "event_ids", "provider", "window_minutes"}
_LOGWATCH_KEYS = {"unit", "pattern", "window_minutes"}
_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@-]+$")
_MAX_LOGWATCH_PATTERN = 200


def _canonical_log(log):
    """The log's own name, or None. Windows names logs case-insensitively and
    ignores the spaces around one, so "security " is the Security log and must
    meet the same gate; a known log always comes back spelled as Windows does."""
    if not isinstance(log, str):
        return None
    log = log.strip()
    for known in _KNOWN_LOGS:
        if log.casefold() == known.casefold():
            return known
    return log if _CHANNEL_RE.fullmatch(log) else None


def _plain_int(value, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _validate_logwatch_params(raw):
    if unknown := set(raw) - _LOGWATCH_KEYS:
        raise serializers.ValidationError(
            f"Unknown logwatch params: {', '.join(sorted(unknown))}.")
    unit = raw.get("unit")
    if unit is not None and not (
            isinstance(unit, str) and _UNIT_RE.fullmatch(unit)):
        raise serializers.ValidationError(
            "unit must contain only letters, digits, dot, underscore, @ and dash, or be omitted.")
    pattern = raw.get("pattern")
    if not isinstance(pattern, str) or len(pattern) > _MAX_LOGWATCH_PATTERN:
        raise serializers.ValidationError(
            f"pattern must be a string of at most {_MAX_LOGWATCH_PATTERN} characters.")
    try:
        re.compile(pattern)
    except (re.error, OverflowError, RecursionError) as exc:
        raise serializers.ValidationError(f"pattern is not a valid Python regex: {exc}") from exc
    window = raw.get("window_minutes", 10)
    if not _plain_int(window, 1, 1440):
        raise serializers.ValidationError(
            "window_minutes must be a whole number from 1 to 1440.")
    return {"unit": unit, "pattern": pattern, "window_minutes": window}


class LogWatchRuleSerializer(serializers.Serializer):
    """Create/update payload for a LogWatchRule (issue #100). `site_id` is
    not a field here: the view resolves it through scoping.site_for_write.
    `params` comes back normalized to the full shape for the selected kind
    that the agent validates, so what the check-in hands out never depends on
    what a browser happened to omit."""

    name = serializers.CharField(max_length=60)
    kind = serializers.CharField(max_length=20)
    target_tags = serializers.ListField(
        child=serializers.CharField(max_length=100), required=False)
    enabled = serializers.BooleanField(required=False)
    params = serializers.JSONField(required=False)

    def validate_name(self, value):
        name = value.strip()
        if not name or not _NAME_RE.fullmatch(name):
            raise serializers.ValidationError(
                "Name may contain letters, digits, dots, underscores and dashes only.")
        return name

    def validate_kind(self, value):
        if value not in (LogWatchRule.Kind.EVENTLOG, LogWatchRule.Kind.LOGWATCH):
            raise serializers.ValidationError(
                "kind must be 'eventlog' or 'logwatch'.")
        return value

    def validate_target_tags(self, value):
        tags = [str(tag) for tag in value]
        if any(not tag.strip() for tag in tags):
            raise serializers.ValidationError("Tags must not be empty.")
        return tags

    def validate_params(self, raw):
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise serializers.ValidationError("params must be an object.")
        if self.initial_data.get("kind") == LogWatchRule.Kind.LOGWATCH:
            return _validate_logwatch_params(raw)
        if unknown := set(raw) - _EVENTLOG_KEYS:
            raise serializers.ValidationError(
                f"Unknown eventlog params: {', '.join(sorted(unknown))}.")

        log = _canonical_log(raw.get("log"))
        if log is None:
            raise serializers.ValidationError(
                "log must be System, Application, Security or a channel name "
                "(letters, digits, space, underscore, dot, slash and dash).")

        levels = raw.get("levels", [1, 2])
        if not (isinstance(levels, list) and levels
                and all(_plain_int(level, 1, 5) for level in levels)):
            raise serializers.ValidationError(
                "levels must be a list of whole numbers from 1 to 5.")

        event_ids = raw.get("event_ids")
        if event_ids is not None and not (
                isinstance(event_ids, list)
                and all(_plain_int(eid, 1, 2**31 - 1) for eid in event_ids)):
            raise serializers.ValidationError(
                "event_ids must be a list of whole event id numbers.")

        provider = raw.get("provider")
        if provider is not None and not (
                isinstance(provider, str) and _PROVIDER_RE.fullmatch(provider)):
            raise serializers.ValidationError(
                "provider must be an event provider name of 1 to 120 letters, digits, "
                "spaces and . _ ( ) / -, or omitted.")

        window = raw.get("window_minutes", 60)
        if not _plain_int(window, 1, 1440):
            raise serializers.ValidationError(
                "window_minutes must be a whole number from 1 to 1440.")

        return {"log": log, "levels": list(levels), "event_ids": event_ids,
                "provider": provider, "window_minutes": window}

    def validate(self, attrs):
        if attrs.get("kind") == LogWatchRule.Kind.LOGWATCH and "params" not in attrs:
            raise serializers.ValidationError({"params": "pattern is required."})
        return attrs


class AlertRuleSerializer(serializers.ModelSerializer):
    class Meta:
        model = AlertRule
        fields = ["id", "name", "category", "metric", "operator", "threshold", "severity"]
        read_only_fields = fields


class AlertSerializer(serializers.ModelSerializer):
    host_hostname = serializers.CharField(source="host.hostname", read_only=True)
    rule = AlertRuleSerializer(read_only=True)

    class Meta:
        model = Alert
        fields = [
            "id",
            "host",
            "host_hostname",
            "rule",
            "state",
            "severity",
            "message",
            "metric_value",
            "fired_at",
            "acknowledged_at",
            "acknowledged_until",
            "resolved_at",
            "fix_context",
        ]
        read_only_fields = fields