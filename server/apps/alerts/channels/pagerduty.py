"""PagerDuty (https://pagerduty.com), on-call paging.

Vigil posts to one Events API v2 address, and the *routing key* of an Events
integration says which service it is for. The key is the whole credential, so
it is a ``secret`` setting. An alert's id is the dedup key: a re-send updates
the incident the alert opened, and its resolved notice closes it."""
from . import ChannelType, Field, Message, post, register
from .text import headline

#: PagerDuty's single Events API v2 endpoint.
API = "https://events.pagerduty.com/v2/enqueue"

#: PagerDuty refuses a longer summary.
MAX_SUMMARY = 1024


@register
class PagerDuty(ChannelType):
    kind = "pagerduty"
    label = "PagerDuty"
    fields = (
        Field("routing_key", "Routing key", kind="secret",
              help="The Integration key of an Events API v2 integration on your "
                   "PagerDuty service (Integrations > Events API v2)."),
    )

    def send(self, config: dict, message: Message) -> None:
        for one in message.parts or (message,):
            post(API, json={"routing_key": config["routing_key"], **_event(one)})


def _event(message: Message) -> dict:
    if message.event == "resolved":
        return {"event_action": "resolve", "dedup_key": message.alert_id}
    details = {"text": message.text, "site": message.site, "rule": message.rule,
               "value": message.value}
    event = {"event_action": "trigger",
             "payload": {"summary": headline(message)[:MAX_SUMMARY],
                         # Vigil's three severities are words PagerDuty knows.
                         "severity": message.severity,
                         "source": message.host or "Vigil",
                         "custom_details": {k: v for k, v in details.items()
                                            if v not in ("", None)}}}
    if message.alert_id:
        event["dedup_key"] = message.alert_id
    elif message.event == "test":
        # One incident however often "Send test" is pressed.
        event["dedup_key"] = "vigil-test"
    if message.link:
        event["links"] = [{"href": message.link, "text": "Open in Vigil"}]
    return event
