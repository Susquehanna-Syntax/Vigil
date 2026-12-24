"""Opsgenie, Atlassian's on-call paging, which Atlassian shuts down on
5 April 2027.

Vigil opens and closes alerts through the Alerts API. The alert's id is the
Opsgenie *alias*: a re-send updates the alert it opened, and its resolved
notice closes it. The API key goes in the Authorization header, never the URL.
Opsgenie keeps its US and EU accounts apart, so the region picks the server."""
from urllib.parse import quote

from . import ChannelType, Field, Message, post, register
from .text import facts, headline

#: The Alerts API address of each region.
API = {"us": "https://api.opsgenie.com/v2/alerts",
       "eu": "https://api.eu.opsgenie.com/v2/alerts"}

#: Message.severity as Opsgenie's priority (P1 pages loudest).
PRIORITY = {"critical": "P1", "warning": "P3", "info": "P5"}

#: Opsgenie's own limits.
MAX_MESSAGE = 130
MAX_DESCRIPTION = 15000


@register
class Opsgenie(ChannelType):
    kind = "opsgenie"
    label = "Opsgenie"
    fields = (
        Field("api_key", "API key", kind="secret",
              help="From an API integration in Opsgenie. Atlassian shuts Opsgenie "
                   "down on 5 April 2027; plan to move before then."),
        Field("region", "Region", kind="choice", choices=("us", "eu"), default="us",
              help="Choose eu if you sign in at app.eu.opsgenie.com."),
    )

    def send(self, config: dict, message: Message) -> None:
        api = API[config["region"]]
        headers = {"Authorization": f"GenieKey {config['api_key']}"}
        for one in message.parts or (message,):
            if one.event == "resolved":
                alias = quote(one.alert_id, safe="")
                post(f"{api}/{alias}/close?identifierType=alias", json={}, headers=headers)
            else:
                post(api, json=_alert(one), headers=headers)


def _alert(message: Message) -> dict:
    lines = ([message.text] if message.text else []) + facts(message)
    alert = {"message": headline(message)[:MAX_MESSAGE],
             "description": "\n".join(lines)[:MAX_DESCRIPTION],
             "priority": PRIORITY.get(message.severity, "P5"),
             "details": {"severity": message.severity}}
    if message.host:
        alert["entity"] = message.host
    if message.link:
        alert["details"]["link"] = message.link
    if message.alert_id:
        alert["alias"] = message.alert_id
    elif message.event == "test":
        # One alert however often "Send test" is pressed.
        alert["alias"] = "vigil-test"
    return alert
