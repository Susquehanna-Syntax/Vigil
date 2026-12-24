"""The actions the builder offers, each with the fields its form shows.

Nothing is written here per action: the fields, hints and example values are the
ones the wiki's Built-in Actions page is made of. A new action in the registry
gets its card and its form by itself.
"""

from __future__ import annotations

from functools import lru_cache

import yaml

from apps.aisuggest.prompt import HIDDEN_ACTIONS
from apps.tasks.registry import ACTION_REGISTRY, SERVER_ONLY_ACTIONS
from apps.tasks.spec._common import _APP_ENSURE_STATES, _APP_SOURCE_CHOICES, _CUSTOM_KINDS, _SCRIPT_SHELLS
from apps.tasks.wiki_actions.groups import GROUPS
from apps.tasks.wiki_actions.params import ACTION_PARAM_EXAMPLES, ACTION_PARAM_NOTES, PARAM_EXAMPLES, PARAM_NOTES

#: Actions that only make sense inside the feature that sends them.
NOT_OFFERED = HIDDEN_ACTIONS | SERVER_ONLY_ACTIONS | {
    "edge_apply", "stack_remove", "fetch_file", "upload_file", "container_logs"}

#: Fields with a fixed set of answers, by (action, name) or, where the name always
#: means the same, by name. Each is what the agent or the server accepts.
_LID = ["sleep", "hibernate", "shutdown", "nothing"]
_CHOICES = {
    ("app_ensure", "state"): sorted(_APP_ENSURE_STATES),
    ("app_install_custom", "kind"): sorted(_CUSTOM_KINDS),
    ("execute_script", "shell"): sorted(_SCRIPT_SHELLS),
    ("add_firewall_rule", "action"): ["allow", "deny"],
    ("remove_firewall_rule", "action"): ["allow", "deny"],
    ("raise_alert", "severity"): ["info", "warning", "critical"],
    ("jackil_ticket", "priority"): ["low", "medium", "high", "critical"],
    ("jackil_resolve", "status"): ["resolved", "closed"],
    ("hunt_file", "scope"): ["targeted", "full"],
    ("hunt_content", "scope"): ["targeted", "full"],
    ("hunt_service", "state"): ["running", "stopped"],
    ("hunt_registry", "view"): ["64", "32"],
    ("run_trivy_scan", "scope"): ["os", "fs", "config"],
    ("set_lid_action", "ac"): _LID, ("set_lid_action", "dc"): _LID,
    ("set_power_plan", "plan"): ["balanced", "high_performance", "power_saver"],
    "direction": ["incoming", "outgoing"],
    "policy": ["allow", "deny", "reject"],
    "protocol": ["tcp", "udp"],
    "start_mode": ["enabled", "disabled"],
    "return": ["lines", "match", "text"],
    "severity_floor": ["low", "moderate", "important", "critical"],
    "expect": ["active", "inactive"],
}
#: Fields that are yes or no, though their example value does not show it.
_YESNO = {"all", "volumes", "forget", "unpin", "hash"}
_NUMBERS = {"min_size", "max_size", "max_file_size", "health_wait_seconds"}
#: Fields that hold more than one line.
_LONG = {"script", "content", "config"}

#: Example values for a form where the wiki has none, or one that only works in YAML.
_EXAMPLES = {
    "app": "firefox", "url": "https://example.com/agent.deb", "sha256": "64 letters and digits",
    "message": "The disk was cleaned up",
}


def offered(action: str) -> bool:
    return action in ACTION_REGISTRY and action not in NOT_OFFERED


def _example(action: str, name: str):
    text = ACTION_PARAM_EXAMPLES.get((action, name)) or _EXAMPLES.get(name) or PARAM_EXAMPLES.get(name, "")
    try:
        return yaml.safe_load(text) if text else ""
    except yaml.YAMLError:
        return text


def _field(action: str, name: str, required: bool) -> dict:
    example = _example(action, name)
    choices = _CHOICES.get((action, name)) or _CHOICES.get(name)
    if name == "source" and action.startswith("app_"):
        choices = sorted(_APP_SOURCE_CHOICES)
    if choices:
        kind = "choice"
    elif isinstance(example, bool) or name in _YESNO:
        kind = "yesno"
    elif isinstance(example, int) or name in _NUMBERS:
        kind = "number"
    else:
        kind = "long" if name in _LONG else "text"
    return {"name": name, "label": name.replace("_", " ").capitalize(), "required": required, "kind": kind,
            "choices": choices or [], "hint": ACTION_PARAM_NOTES.get((action, name)) or PARAM_NOTES.get(name, ""),
            "example": "" if kind in ("choice", "yesno") else str(example)}


@lru_cache(maxsize=1)
def cards() -> list[dict]:
    """Every action somebody can put in a plan, in the wiki's order."""
    out = []
    for _key, group, actions in GROUPS:
        for action in actions:
            if not offered(action):
                continue
            spec = ACTION_REGISTRY[action]
            out.append({
                "action": action, "label": spec["label"], "group": group, "risk": spec["risk"],
                "form": [_field(action, name, True) for name in spec["required"]]
                        + [_field(action, name, False) for name in spec["optional"]],
                "outputs": sorted(spec.get("outputs") or {}),
            })
    return out


def typed(action: str, params: dict) -> dict:
    """*params* as the action wants them: a form sends "30" and "true", and leaves
    out nothing, so empty fields are dropped here."""
    kinds = {field["name"]: field["kind"] for card in cards() if card["action"] == action
             for field in card["form"]}
    out = {}
    for name, value in params.items():
        if value is None or value == "":
            continue
        kind = kinds.get(name)
        if kind == "number" and isinstance(value, str) and value.strip().lstrip("-").isdigit():
            value = int(value)
        elif kind == "yesno" and value in ("true", "false"):
            value = value == "true"
        out[name] = value
    return out
