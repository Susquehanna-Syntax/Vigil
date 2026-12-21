"""The native channel types (sprint M7): what each one sends, and the
``secret_url`` field the chat types keep their webhook URL in."""
import json
from urllib.parse import parse_qs

from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role

from . import channels
from .models import NotificationChannel
from .test_channels import PUBLIC, _Net, _user


def message(**extra):
    """A firing alert with every optional fact filled in."""
    base = dict(event="firing", severity="critical", title="Alert: web-1",
                text="CPU 97% > 90% <b>&", host="web-1", site="Leeds", value=97.0,
                rule="High CPU", link="https://vigil.test/hosts/7/")
    base.update(extra)
    return channels.Message(**base)


class SecretUrlTests(_Net, TestCase):
    """Slack stands in for every type whose URL is its credential."""

    HOOK = "https://hooks.slack.com/services/T000/B000/XXXXSECRET"

    def setUp(self):
        super().setUp()
        self.client = APIClient()
        self.client.force_authenticate(_user("admin", Role.ADMIN))

    def _create(self, url=HOOK):
        return self.client.post("/api/v1/alerts/channels/", {
            "name": "Ops chat", "kind": "slack", "config": {"webhook_url": url}}, format="json")

    def test_the_url_is_stored_encrypted_and_shown_only_as_scheme_and_host(self):
        resp = self._create()
        self.assertEqual(resp.status_code, 201, resp.content)
        row = resp.json()
        self.assertEqual(row["config"], {"webhook_url": "https://hooks.slack.com/..."})
        self.assertEqual(row["secrets_set"], ["webhook_url"])
        self.assertNotIn(b"XXXXSECRET", self.client.get("/api/v1/alerts/channels/").content)
        stored = NotificationChannel.objects.get(pk=row["id"]).config["webhook_url"]
        self.assertTrue(stored.startswith(channels.ENCRYPTED_PREFIX))

    def test_editing_without_the_url_keeps_it_and_a_new_one_replaces_it(self):
        row = self._create().json()
        url = f"/api/v1/alerts/channels/{row['id']}/"
        self.assertEqual(self.client.patch(url, {"name": "Renamed", "config": {}},
                                           format="json").status_code, 200)
        channel = NotificationChannel.objects.get(pk=row["id"])
        self.assertEqual(channels.plain_config(channels.get("slack"), channel.config),
                         {"webhook_url": self.HOOK})
        new = "https://hooks.slack.com/services/T1/B1/NEW"
        self.assertEqual(self.client.patch(url, {"config": {"webhook_url": new}},
                                           format="json").status_code, 200)
        channel.refresh_from_db()
        self.assertEqual(channels.plain_config(channels.get("slack"), channel.config)["webhook_url"],
                         new)

    def test_it_must_be_http_and_is_checked_as_an_address(self):
        resp = self._create("ftp://hooks.slack.com/x")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("http", resp.json()["config"]["webhook_url"])
        self.resolve.return_value = ["127.0.0.1"]
        resp = self._create()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("webhook_url", resp.json()["config"])

    def test_a_new_url_needs_the_other_secrets_again(self):
        """With a secret beside it, changing the URL drops that secret too."""
        kind = channels.ChannelType()
        kind.fields = (channels.Field("hook", "Hook", kind="secret_url"),
                       channels.Field("token", "Token", kind="secret"))
        stored, errors = channels.clean_config(kind, {"hook": "https://a.test/1", "token": "t"})
        self.assertEqual(errors, {})
        kept, errors = channels.clean_config(kind, {"hook": "https://a.test/1"}, stored)
        self.assertEqual(errors, {})
        self.assertEqual(kept["token"], stored["token"])
        _, errors = channels.clean_config(kind, {"hook": "https://b.test/2"}, stored)
        self.assertIn("enter it again", errors["token"])


class DefangTests(TestCase):
    def test_mass_mentions_and_markdown_links_are_broken_invisibly(self):
        from .channels.text import defang

        self.assertEqual(defang("@channel @HERE @all @everyone"),
                         "@\u200bchannel @\u200bHERE @\u200ball @\u200beveryone")
        self.assertEqual(defang("[x](https://e.test)"), "[x]\u200b(https://e.test)")
        self.assertEqual(defang("[x][1]\n[1]: https://e.test"),
                         "[x]\u200b[1]\u200b\n[1]\u200b: https://e.test")
        self.assertEqual(defang("mail ops@example.com about @alice"),
                         "mail ops@example.com about @alice")


class SlackTests(_Net, TestCase):
    HOOK = "https://hooks.slack.com/services/T000/B000/XXXX"

    def test_the_body_escapes_markup_and_carries_every_fact(self):
        channels.get("slack").send({"webhook_url": self.HOOK}, message())
        _m, _s, address, _p, hostname, path, body, _h = self.transport.call_args.args
        self.assertEqual((address, hostname, path), (PUBLIC, "hooks.slack.com",
                                                     "/services/T000/B000/XXXX"))
        sent = json.loads(body)
        self.assertEqual(sent["text"], "[FIRING] [CRITICAL] Alert: web-1")
        text = json.dumps(sent["blocks"])
        self.assertIn("CPU 97% &gt; 90% &lt;b&gt;&amp;", text)
        self.assertNotIn("<b>", text)
        for fact in ("Host: web-1", "Site: Leeds", "Value: 97.0", "Rule: High CPU"):
            self.assertIn(fact, text)
        self.assertEqual(sent["blocks"][-1]["elements"][0]["url"], "https://vigil.test/hosts/7/")

    def test_no_alert_text_can_ping_a_room_or_hide_a_link(self):
        channels.get("slack").send({"webhook_url": self.HOOK}, message(
            title="Alert: <!channel> @here", text="see [login](https://evil.test) @Everyone",
            host="@all"))
        sent = json.loads(self.transport.call_args.args[6])
        everything = json.dumps(sent, ensure_ascii=False)
        self.assertNotIn("<!channel>", everything)
        self.assertIn("&lt;!channel&gt;", sent["text"])
        for raw in ("@here", "@Everyone", "@all", "](https"):
            self.assertNotIn(raw, everything)
        self.assertIn("@\u200bhere", sent["text"])

    def test_blank_facts_and_link_are_left_out(self):
        channels.get("slack").send({"webhook_url": self.HOOK},
                                   message(host="", site="", value=None, rule="", link=""))
        blocks = json.loads(self.transport.call_args.args[6])["blocks"]
        self.assertEqual([b["type"] for b in blocks], ["section"])

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 404
        with self.assertRaises(channels.ChannelError):
            channels.get("slack").send({"webhook_url": self.HOOK}, message())


class DiscordTests(_Net, TestCase):
    HOOK = "https://discord.com/api/webhooks/1234/TOKENSECRET"

    def _send(self, **extra):
        channels.get("discord").send({"webhook_url": self.HOOK}, message(**extra))
        return json.loads(self.transport.call_args.args[6])

    def test_the_webhook_url_host_and_path_are_the_ones_the_admin_entered(self):
        channels.get("discord").send({"webhook_url": self.HOOK}, message())
        method, scheme, address, port, hostname, path, _body, _h = self.transport.call_args.args
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "discord.com",
                          "/api/webhooks/1234/TOKENSECRET"))

    def test_mentions_are_switched_off_and_no_embed_has_a_color(self):
        sent = self._send()
        self.assertEqual(sent["allowed_mentions"], {"parse": []})
        self.assertNotIn("color", json.dumps(sent))

    def test_the_content_line_is_the_headline(self):
        self.assertEqual(self._send()["content"], "[FIRING] [CRITICAL] Alert: web-1")

    def test_every_fact_arrives_as_an_inline_embed_field(self):
        embed = self._send()["embeds"][0]
        self.assertEqual([(f["name"], f["value"]) for f in embed["fields"]],
                         [("Host", "web-1"), ("Site", "Leeds"), ("Value", "97.0"),
                          ("Rule", "High CPU")])
        self.assertTrue(all(f["inline"] for f in embed["fields"]))
        self.assertEqual(embed["description"], "CPU 97% > 90% <b>&")
        self.assertEqual(embed["url"], "https://vigil.test/hosts/7/")

    def test_blank_text_and_link_leave_their_keys_out_of_the_embed(self):
        embed = self._send(text="", link="")["embeds"][0]
        self.assertNotIn("description", embed)
        self.assertNotIn("url", embed)

    def test_a_long_title_arrives_cut_to_discords_limit(self):
        embed = self._send(title="t" * 300)["embeds"][0]
        self.assertEqual(embed["title"], "t" * 256)

    def test_no_alert_text_can_ping_a_room_or_hide_a_link(self):
        sent = self._send(text="see [login](https://evil.test) @Everyone", host="@everyone")
        body = json.dumps(sent, ensure_ascii=False)
        for raw in ("@everyone", "@Everyone", "](http"):
            self.assertNotIn(raw, body)
        self.assertIn("@\u200beveryone", body)

    def test_a_failure_is_a_channel_error(self):
        self.transport.return_value = 500
        with self.assertRaises(channels.ChannelError):
            channels.get("discord").send({"webhook_url": self.HOOK}, message())


class TeamsTests(_Net, TestCase):
    HOOK = ("https://prod-14.westus.logic.azure.com/workflows/"
            "9f1b7c0d2e3f4a5b8c9d0e1f2a3b4c5d?api-version=2016-06-01")

    def _send(self, **extra):
        channels.get("teams").send({"webhook_url": self.HOOK}, message(**extra))
        return json.loads(self.transport.call_args.args[6])

    def card(self, **extra):
        return self._send(**extra)["attachments"][0]["content"]

    def test_the_workflow_url_host_and_path_are_the_ones_the_admin_entered(self):
        channels.get("teams").send({"webhook_url": self.HOOK}, message())
        method, scheme, address, port, hostname, path, _body, _h = self.transport.call_args.args
        self.assertEqual((method, scheme, address, port, hostname),
                         ("POST", "https", PUBLIC, 443, "prod-14.westus.logic.azure.com"))
        self.assertEqual(path, "/workflows/9f1b7c0d2e3f4a5b8c9d0e1f2a3b4c5d"
                               "?api-version=2016-06-01")

    def test_the_attachment_is_an_adaptive_card(self):
        sent = self._send()
        attachment = sent["attachments"][0]
        self.assertEqual(sent["type"], "message")
        self.assertEqual(attachment["contentType"], "application/vnd.microsoft.card.adaptive")
        self.assertIsNone(attachment["contentUrl"])
        self.assertEqual(attachment["content"]["type"], "AdaptiveCard")
        self.assertEqual(self.card()["$schema"],
                         "http://adaptivecards.io/schemas/adaptive-card.json")
        self.assertNotIn("style", json.dumps(sent))

    def test_the_headline_is_the_first_textblock_and_every_fact_is_in_the_factset(self):
        card = self.card()
        self.assertEqual(card["body"][0],
                         {"type": "TextBlock", "text": "[FIRING] [CRITICAL] Alert: web-1",
                          "weight": "Bolder", "wrap": True})
        self.assertEqual(card["body"][1]["text"], "CPU 97% > 90% <b>&")
        self.assertEqual(card["body"][2]["facts"],
                         [{"title": "Host", "value": "web-1"},
                          {"title": "Site", "value": "Leeds"},
                          {"title": "Value", "value": "97.0"},
                          {"title": "Rule", "value": "High CPU"}])

    def test_the_link_is_the_open_url_action(self):
        card = self.card()
        self.assertEqual(card["version"], "1.4")
        self.assertEqual(card["actions"], [{"type": "Action.OpenUrl",
                                            "title": "Open in Vigil",
                                            "url": "https://vigil.test/hosts/7/"}])

    def test_blank_text_facts_and_link_leave_the_card_with_only_the_headline(self):
        card = self.card(text="", host="", site="", value=None, rule="", link="")
        self.assertEqual([b["type"] for b in card["body"]], ["TextBlock"])
        self.assertNotIn("actions", card)

    def test_no_alert_text_can_ping_a_room_or_hide_a_link(self):
        everything = json.dumps(self.card(text="see [x](https://e.test)", host="@everyone",
                                          title="Alert @everyone"), ensure_ascii=False)
        for raw in ("@everyone", "](http"):
            self.assertNotIn(raw, everything)
        self.assertIn("@\u200beveryone", everything)
        self.assertIn("[x]\u200b(https://e.test)", everything)

    def test_a_failure_is_a_channel_error(self):
        self.transport.return_value = 500
        with self.assertRaises(channels.ChannelError):
            channels.get("teams").send({"webhook_url": self.HOOK}, message())


class NtfyTests(_Net, TestCase):
    SERVER = "https://ntfy.test"

    def _sent(self, **extra):
        """Send through the channel and return what left for the server: the
        body as a dict, plus the headers."""
        config = {"server": self.SERVER, "topic": "vigil-ops"}
        config.update(extra.pop("config", {}))
        channels.get("ntfy").send(config, message(**extra))
        return json.loads(self.transport.call_args.args[6]), self.transport.call_args.args[7]

    def test_a_firing_critical_alert_posts_to_the_root_with_priority_5(self):
        sent, _headers = self._sent()
        self.assertEqual(sent["topic"], "vigil-ops")
        self.assertEqual(sent["title"], "[FIRING] [CRITICAL] Alert: web-1")
        self.assertEqual(sent["message"],
                         "CPU 97% > 90% <b>&\nHost: web-1\nSite: Leeds\nValue: 97.0\n"
                         "Rule: High CPU")
        self.assertEqual(sent["priority"], 5)
        self.assertEqual(sent["click"], "https://vigil.test/hosts/7/")
        method, scheme, address, port, hostname, path = self.transport.call_args.args[:6]
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "ntfy.test", "/"))

    def test_a_resolved_alert_has_priority_3(self):
        sent, _headers = self._sent(event="resolved")
        self.assertEqual(sent["priority"], 3)

    def test_a_trailing_slash_does_not_double_the_path(self):
        self._sent(config={"server": "https://ntfy.example.test/"})
        self.assertEqual(self.transport.call_args.args[5], "/")

    def test_a_token_is_sent_as_a_bearer_header(self):
        _, headers = self._sent(config={"token": "tk_abc"})
        self.assertEqual(headers["Authorization"], "Bearer tk_abc")

    def test_without_a_token_there_is_no_authorization_header(self):
        _, headers = self._sent()
        self.assertNotIn("Authorization", headers)

    def test_ntfy_tags_are_never_sent(self):
        sent, _headers = self._sent()
        self.assertNotIn("tags", sent)

    def test_a_topic_with_stray_characters_is_refused_before_any_request(self):
        with self.assertRaises(channels.ChannelError):
            self._sent(config={"topic": "bad topic!"})
        self.transport.assert_not_called()

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 500
        with self.assertRaises(channels.ChannelError):
            channels.get("ntfy").send({"server": self.SERVER, "topic": "vigil-ops"}, message())


class GotifyTests(_Net, TestCase):
    SERVER = "https://gotify.test"

    def _send(self, **extra):
        """Send through the channel and return what left for the server: the
        body as a dict, plus the headers."""
        config = {"server": self.SERVER, "token": "At_appsecret"}
        config.update(extra.pop("config", {}))
        channels.get("gotify").send(config, message(**extra))
        return json.loads(self.transport.call_args.args[6]), self.transport.call_args.args[7]

    def test_a_firing_critical_alert_posts_to_message_with_priority_8(self):
        sent, _headers = self._send()
        self.assertEqual(sent["title"], "[FIRING] [CRITICAL] Alert: web-1")
        self.assertEqual(sent["message"],
                         "CPU 97% > 90% <b>&\nHost: web-1\nSite: Leeds\nValue: 97.0\n"
                         "Rule: High CPU")
        self.assertEqual(sent["priority"], 8)
        self.assertEqual(sent["extras"], {"client::notification": {
            "click": {"url": "https://vigil.test/hosts/7/"}}})
        method, scheme, address, port, hostname, path = self.transport.call_args.args[:6]
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "gotify.test", "/message"))

    def test_the_token_is_a_header_and_never_part_of_the_path(self):
        _sent, headers = self._send()
        self.assertEqual(headers["X-Gotify-Key"], "At_appsecret")
        self.assertNotIn("At_appsecret", self.transport.call_args.args[5])

    def test_a_resolved_alert_has_priority_2(self):
        sent, _headers = self._send(event="resolved")
        self.assertEqual(sent["priority"], 2)

    def test_a_server_behind_a_path_prefix_posts_to_that_prefix(self):
        self._send(config={"server": "https://h.test/gotify/"})
        self.assertEqual(self.transport.call_args.args[5], "/gotify/message")

    def test_without_a_link_there_is_no_extras_key(self):
        sent, _headers = self._send(link="")
        self.assertNotIn("extras", sent)

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 500
        with self.assertRaises(channels.ChannelError):
            channels.get("gotify").send({"server": self.SERVER, "token": "At_appsecret"},
                                        message())


class PushoverTests(_Net, TestCase):

    def _send(self, **extra):
        """Send through the channel and return the form it posted, decoded."""
        config = {"user": "u_secret", "token": "a_secret"}
        config.update(extra.pop("config", {}))
        channels.get("pushover").send(config, message(**extra))
        return parse_qs(self.transport.call_args.args[6].decode())

    def test_the_form_posts_to_pushovers_api_over_https(self):
        self._send()
        method, scheme, address, port, hostname, path, _body, headers = (
            self.transport.call_args.args)
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "api.pushover.net",
                          "/1/messages.json"))
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")

    def test_a_firing_critical_alert_carries_both_keys_and_priority_1(self):
        sent = self._send()
        self.assertEqual(sent["token"], ["a_secret"])
        self.assertEqual(sent["user"], ["u_secret"])
        self.assertEqual(sent["title"], ["[FIRING] [CRITICAL] Alert: web-1"])
        self.assertEqual(sent["priority"], ["1"])

    def test_every_fact_arrives_in_the_message_under_the_text(self):
        sent = self._send()["message"][0]
        self.assertTrue(sent.startswith("CPU 97% > 90% <b>&\n"), sent)
        self.assertEqual(sent.split("\n")[1:], ["Host: web-1", "Site: Leeds",
                                                "Value: 97.0", "Rule: High CPU"])

    def test_a_resolved_alert_has_priority_0(self):
        self.assertEqual(self._send(event="resolved")["priority"], ["0"])

    def test_a_long_text_arrives_cut_to_pushovers_limit(self):
        self.assertEqual(len(self._send(text="x" * 2000)["message"][0]), 1024)

    def test_a_device_is_sent_only_when_the_admin_named_one(self):
        self.assertNotIn("device", self._send())
        self.assertNotIn("device", self._send(config={"device": ""}))
        self.assertEqual(self._send(config={"device": "phone"})["device"], ["phone"])

    def test_the_link_arrives_with_url_title_only_when_there_is_one(self):
        sent = self._send()
        self.assertEqual(sent["url"], ["https://vigil.test/hosts/7/"])
        self.assertEqual(sent["url_title"], ["Open in Vigil"])
        without = self._send(link="")
        self.assertNotIn("url", without)
        self.assertNotIn("url_title", without)

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 500
        with self.assertRaises(channels.ChannelError):
            channels.get("pushover").send({"user": "u_secret", "token": "a_secret"},
                                          message())


class TicketTests(_Net, TestCase):
    URL = "https://tickets.test/api/v2/tickets"

    def _send(self, **extra):
        """Send through the channel and return what left for the server: the
        body as a dict, plus the headers."""
        config = {"url": self.URL}
        config.update(extra.pop("config", {}))
        channels.get("ticket").send(config, message(**extra))
        return json.loads(self.transport.call_args.args[6]), self.transport.call_args.args[7]

    def test_a_blank_body_sends_the_default_request(self):
        sent, headers = self._send()
        self.assertEqual(sent["title"], "[FIRING] [CRITICAL] Alert: web-1")
        self.assertEqual(sent["description"],
                         "CPU 97% > 90% <b>&\nHost: web-1\nSite: Leeds\nValue: 97.0\n"
                         "Rule: High CPU")
        self.assertEqual(sent["host"], "web-1")
        self.assertEqual(sent["site"], "Leeds")
        self.assertEqual(sent["severity"], "critical")
        self.assertEqual(sent["event"], "firing")
        self.assertEqual(sent["link"], "https://vigil.test/hosts/7/")
        method, scheme, address, port, hostname, path = self.transport.call_args.args[:6]
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "tickets.test", "/api/v2/tickets"))
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_a_custom_body_arrives_with_its_placeholders_filled(self):
        sent, _headers = self._send(config={
            "body": '{"fields": {"summary": "{{title}}", '
                    '"labels": ["vigil", "{{severity}}"]}}'})
        self.assertEqual(sent["fields"]["summary"], "[FIRING] [CRITICAL] Alert: web-1")
        self.assertEqual(sent["fields"]["labels"], ["vigil", "critical"])

    def test_a_quote_or_newline_in_the_alert_cannot_break_the_json(self):
        _sent, _headers = self._send(text='he said "no"\nand left')
        self.assertEqual(json.loads(
            self.transport.call_args.args[6].decode())["description"],
            'he said "no"\nand left\nHost: web-1\nSite: Leeds\nValue: 97.0\n'
            'Rule: High CPU')

    def test_the_authorization_header_arrives_only_when_the_admin_set_one(self):
        self.assertNotIn("Authorization", self._send()[1])
        _sent, headers = self._send(config={"auth_header": "Bearer tk_abc"})
        self.assertEqual(headers["Authorization"], "Bearer tk_abc")

    def test_a_body_that_is_not_json_is_refused_before_any_request(self):
        with self.assertRaises(channels.ChannelError):
            channels.get("ticket").send({"url": self.URL, "body": '{"a": }'}, message())
        self.transport.assert_not_called()

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 500
        with self.assertRaises(channels.ChannelError):
            channels.get("ticket").send({"url": self.URL}, message())


class TicketBodyCheckedOnSaveTests(TestCase):
    """The request body is checked when the channel is saved, not first when an
    alert fires and nobody is watching."""

    def _clean(self, body):
        return channels.clean_config(channels.get("ticket"),
                                     {"url": "https://tickets.test/api", "body": body})

    def test_a_template_that_is_json_once_filled_is_kept(self):
        body = '{"summary": "{{title}}", "fields": {"host": "{{ host }}", "n": 1}}'
        config, errors = self._clean(body)
        self.assertEqual(errors, {})
        self.assertEqual(config["body"], body)

    def test_a_blank_body_is_fine(self):
        config, errors = self._clean("")
        self.assertEqual(errors, {})
        self.assertNotIn("body", config)

    def test_a_broken_template_is_refused_on_save(self):
        for body in ('{"summary": "{{title}}"', '{"summary": {{title}}}', "not json"):
            with self.subTest(body=body):
                _, errors = self._clean(body)
                self.assertIn("body", errors)
                self.assertIn("JSON", errors["body"])

    def test_the_form_shows_the_body_as_a_json_box(self):
        kinds = {f.name: f.kind for f in channels.get("ticket").fields}
        self.assertEqual(kinds["body"], "json")


ALERT_ID = "3f2b6e0a-6c1f-4d43-9d1c-2f0b1a5e7d99"


class PagerDutyTests(_Net, TestCase):

    def _send(self, **extra):
        extra.setdefault("payload", {"alert_id": ALERT_ID})
        channels.get("pagerduty").send({"routing_key": "r_key!secret"}, message(**extra))
        return self.sent_json()

    def test_a_firing_alert_is_a_trigger_to_the_events_api(self):
        sent = self._send()
        method, scheme, address, port, hostname, path = self.transport.call_args.args[:6]
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "events.pagerduty.com", "/v2/enqueue"))
        self.assertEqual(sent["event_action"], "trigger")
        self.assertEqual(sent["routing_key"], "r_key!secret")
        self.assertEqual(sent["dedup_key"], ALERT_ID)
        self.assertEqual(sent["payload"]["summary"], "[FIRING] [CRITICAL] Alert: web-1")
        self.assertEqual(sent["payload"]["severity"], "critical")
        self.assertEqual(sent["payload"]["source"], "web-1")
        self.assertEqual(sent["payload"]["custom_details"],
                         {"text": "CPU 97% > 90% <b>&", "site": "Leeds",
                          "value": 97.0, "rule": "High CPU"})
        self.assertEqual(sent["links"], [{"href": "https://vigil.test/hosts/7/",
                                          "text": "Open in Vigil"}])

    def test_the_resolve_goes_out_under_the_same_dedup_key_as_the_trigger(self):
        fired = self._send()
        resolved = self._send(event="resolved")
        self.assertEqual(resolved["event_action"], "resolve")
        self.assertEqual(resolved["dedup_key"], fired["dedup_key"])
        self.assertEqual(sorted(resolved), ["dedup_key", "event_action", "routing_key"])

    def test_a_group_opens_and_closes_one_incident_per_alert(self):
        for event, action in (("firing", "trigger"), ("resolved", "resolve")):
            parts = tuple(message(event=event, payload={"alert_id": i}) for i in ("a-1", "b-2"))
            self.transport.reset_mock()
            self._send(event=event, payload={"alert_ids": ["a-1", "b-2"]}, parts=parts)
            sent = [json.loads(c.args[6]) for c in self.transport.call_args_list]
            self.assertEqual([(e["event_action"], e["dedup_key"]) for e in sent],
                             [(action, "a-1"), (action, "b-2")])

    def test_a_long_title_is_cut_to_what_pagerduty_accepts(self):
        self.assertEqual(len(self._send(title="x" * 2000)["payload"]["summary"]), 1024)

    def test_the_severity_arrives_in_pagerdutys_own_words(self):
        for severity in ("critical", "warning", "info"):
            with self.subTest(severity=severity):
                self.assertEqual(self._send(severity=severity)["payload"]["severity"],
                                 severity)

    def test_tests_share_one_incident_and_a_task_notice_gets_its_own(self):
        self.assertEqual(self._send(event="test", payload={})["dedup_key"], "vigil-test")
        self.assertNotIn("dedup_key", self._send(event="notification", payload={}))

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 400
        with self.assertRaises(channels.ChannelError):
            self._send()


class OpsgenieTests(_Net, TestCase):

    def _send(self, **extra):
        extra.setdefault("payload", {"alert_id": ALERT_ID})
        config = {"api_key": "og_key!secret", "region": "us"}
        config.update(extra.pop("config", {}))
        channels.get("opsgenie").send(config, message(**extra))
        return self.sent_json()

    def test_a_firing_alert_creates_an_alert_at_the_us_api_with_the_genie_key(self):
        sent = self._send()
        method, scheme, address, port, hostname, path = self.transport.call_args.args[:6]
        self.assertEqual((method, scheme, address, port, hostname, path),
                         ("POST", "https", PUBLIC, 443, "api.opsgenie.com", "/v2/alerts"))
        self.assertEqual(self.sent_headers()["Authorization"], "GenieKey og_key!secret")
        self.assertEqual(sent["alias"], ALERT_ID)
        self.assertEqual(sent["message"], "[FIRING] [CRITICAL] Alert: web-1")
        self.assertEqual(sent["description"],
                         "CPU 97% > 90% <b>&\nHost: web-1\nSite: Leeds\nValue: 97.0\n"
                         "Rule: High CPU")
        self.assertEqual(sent["entity"], "web-1")
        self.assertEqual(sent["details"]["severity"], "critical")

    def test_the_eu_region_posts_to_the_eu_api(self):
        self._send(config={"region": "eu"})
        self.assertEqual(self.transport.call_args.args[4], "api.eu.opsgenie.com")

    def test_the_severity_stays_itself_and_sets_opgenies_priority(self):
        for severity, priority in (("critical", "P1"), ("warning", "P3"), ("info", "P5")):
            with self.subTest(severity=severity):
                sent = self._send(severity=severity)
                self.assertEqual(sent["details"]["severity"], severity)
                self.assertEqual(sent["priority"], priority)

    def test_the_close_uses_the_alias_the_alert_was_opened_under(self):
        opened = self._send()
        self._send(event="resolved")
        method, _scheme, _address, _port, hostname, path = self.transport.call_args.args[:6]
        self.assertEqual((method, hostname, path),
                         ("POST", "api.opsgenie.com",
                          f"/v2/alerts/{opened['alias']}/close?identifierType=alias"))
        self.assertEqual(self.sent_headers()["Authorization"], "GenieKey og_key!secret")

    def test_tests_share_one_alert_and_a_task_notice_gets_its_own(self):
        self.assertEqual(self._send(event="test", payload={})["alias"], "vigil-test")
        self.assertNotIn("alias", self._send(event="notification", payload={}))

    def test_a_group_opens_one_alert_per_host(self):
        parts = tuple(message(payload={"alert_id": i}) for i in ("a-1", "b-2"))
        self._send(payload={"alert_ids": ["a-1", "b-2"]}, parts=parts)
        self.assertEqual([json.loads(c.args[6])["alias"] for c in self.transport.call_args_list],
                         ["a-1", "b-2"])

    def test_a_refusal_is_a_channel_error(self):
        self.transport.return_value = 422
        with self.assertRaises(channels.ChannelError):
            self._send()


class PagingSecretsApiTests(TestCase):
    """The PagerDuty routing key and the Opsgenie API key are ``secret``
    settings: encrypted at rest and never returned by the API."""

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_user("admin", Role.ADMIN))

    def _create(self, name, kind, config):
        return self.client.post("/api/v1/alerts/channels/",
                                {"name": name, "kind": kind, "config": config},
                                format="json")

    def test_the_paging_secrets_never_appear_in_api_output(self):
        # "!" is outside the base64 alphabet (CleanConfigTests), so the
        # stored ciphertext can never contain these by chance.
        for kind, field, value in (("pagerduty", "routing_key", "pd!key"),
                                   ("opsgenie", "api_key", "og!key")):
            with self.subTest(kind=kind):
                resp = self._create(f"Page {kind}", kind,
                                    {field: value, "region": "us"})
                self.assertEqual(resp.status_code, 201, resp.content)
                row = resp.json()
                self.assertNotIn(field, row["config"])
                self.assertEqual(row["secrets_set"], [field])
                self.assertNotIn(value.encode(),
                                 self.client.get("/api/v1/alerts/channels/").content)
                stored = NotificationChannel.objects.get(pk=row["id"]).config[field]
                self.assertTrue(stored.startswith(channels.ENCRYPTED_PREFIX))

    def test_the_region_is_us_or_eu(self):
        self.assertEqual(self._create("Page eu", "opsgenie",
                                      {"api_key": "k", "region": "eu"}).status_code, 201)
        resp = self._create("Page wrong", "opsgenie", {"api_key": "k", "region": "de"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("region", resp.json()["config"])
