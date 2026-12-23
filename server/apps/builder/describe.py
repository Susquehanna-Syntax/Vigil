"""A draft from a sentence, written by the AI provider set up in Vigil.

The model's answer is only ever a draft: it goes through the same checks as a task
somebody typed, and nothing runs until a person has seen it and switched it on.
"""

from __future__ import annotations

from apps.aisuggest.models import AiProvider
from apps.aisuggest.prompt import repair_prompt, system_prompt
from apps.aisuggest.providers import ProviderError, provider_for
from apps.aisuggest.views import _extract_suggestions

from .cards import offered
from .plan import PlanError

_ASK = """Somebody describes, in their own words, what they want done on a group of machines
(possibly Linux, macOS and Windows together). Write exactly ONE task that does it, with one action
for each thing to do, in order. Give it a short name that says what is true afterwards. Leave out
which machines and when: that is chosen elsewhere.

What they want:
"""


def providers():
    return [p for p in AiProvider.objects.filter(enabled=True) if p.configured]


def _plain(actions: list) -> bool:
    """Whether each action stands alone, so that it can be a step with a form."""
    return all(offered(a.get("type", "")) and not ({"if", "when", "collect"} & set(a))
               and "${{" not in str(a.get("params")) for a in actions)


def as_steps(suggestion: dict) -> list[dict]:
    """The steps of one suggested task: one for each action when they can stand
    alone, or the whole task as text when they lean on each other."""
    import yaml

    raw = yaml.safe_load(suggestion["yaml"])
    actions = raw.get("actions") or []
    if raw.get("inputs") or raw.get("relevant") or not _plain(actions):
        return [{"kind": "yaml", "yaml": suggestion["yaml"], "name": raw["name"],
                 "risk": suggestion["risk"], "run": "worked"}]
    return [{"kind": "action", "action": a["type"], "params": a.get("params") or {}, "run": "worked"}
            for a in actions]


def draft(text: str, provider_id=None) -> tuple[dict, str]:
    """``(plan, note)`` for *text*. Raises PlanError when nothing usable came back."""
    options = providers()
    provider = next((p for p in options if provider_id in (None, p.pk)), None)
    if provider is None:
        raise PlanError("No AI provider is set up. An admin can add one in Settings, under AI.")
    client, prompt = provider_for(provider), _ASK + text
    try:
        found = _extract_suggestions(client.complete(system_prompt(), prompt))
        if not found["suggestions"] and found["rejected"]:
            found = _extract_suggestions(
                client.complete(system_prompt(), repair_prompt(prompt, found["rejected"][:1])))
    except ProviderError as exc:
        raise PlanError(f"{provider.name} did not answer: {exc}") from exc
    if not found["suggestions"]:
        raise PlanError(found["note"] or f"{provider.name} gave no answer Vigil can use. Try other words, "
                                         "or pick the tasks yourself.")
    best = found["suggestions"][0]
    return ({"name": best["parsed"]["name"], "description": text[:4000], "steps": as_steps(best)},
            f"Drafted by {provider.name}. Check each step before you switch it on.")
