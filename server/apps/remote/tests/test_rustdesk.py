"""The RustDesk relay (issue #97) is instance configuration, read at call time."""

import os
from unittest import mock

from django.test import TestCase, override_settings

from apps.instance import config

from ..rustdesk import relay

BLANK = {"RUSTDESK_ENABLED": False, "RUSTDESK_RELAY_HOST": "", "RUSTDESK_RELAY_KEY": ""}


class RustDeskRelayTests(TestCase):
    def setUp(self):
        config.invalidate()

    def tearDown(self):
        config.invalidate()

    @override_settings(**BLANK)
    def test_off_offers_no_endpoint(self):
        """The switch, not the data, decides: a stored host while the feature
        is off must not reach an agent or the UI."""
        config.write("RUSTDESK_RELAY_HOST", "rustdesk.example.com")
        config.write("RUSTDESK_RELAY_KEY", "abcd1234")
        self.assertIsNone(relay())

    @override_settings(**BLANK)
    def test_on_with_an_incomplete_relay_offers_nothing(self):
        """Half a relay is worse than none: a client pointed at a host with no
        key cannot verify it, so an incomplete config answers like off."""
        config.write("RUSTDESK_ENABLED", True)
        config.write("RUSTDESK_RELAY_HOST", "rustdesk.example.com")
        self.assertIsNone(relay())
        config.write("RUSTDESK_RELAY_KEY", "abcd1234")
        self.assertIsNotNone(relay())

    @override_settings(**BLANK)
    def test_stored_values_are_read_at_call_time(self):
        """Changed on the settings page, used by the next reader — no restart.
        This is why the module asks config, not django.conf.settings."""
        config.write("RUSTDESK_ENABLED", True)
        config.write("RUSTDESK_RELAY_HOST", "old.example.com")
        config.write("RUSTDESK_RELAY_KEY", "key-one")
        self.assertEqual(relay().host, "old.example.com")
        self.assertEqual(relay().key, "key-one")
        config.write("RUSTDESK_RELAY_HOST", "new.example.com")
        self.assertEqual(relay().host, "new.example.com")

    @override_settings(RUSTDESK_ENABLED=True, RUSTDESK_RELAY_HOST="gitops.example.com",
                       RUSTDESK_RELAY_KEY="relay-key")
    def test_an_environment_value_still_wins(self):
        """A GitOps install that sets RUSTDESK_RELAY_HOST in .env must not be
        overridden by a row typed into the form — the registry's precedence
        ladder, seen through the relay reader."""
        config.write("RUSTDESK_RELAY_HOST", "ui.example.com")
        with mock.patch.dict(os.environ, {"RUSTDESK_RELAY_HOST": "gitops.example.com"}):
            self.assertEqual(relay().host, "gitops.example.com")
        self.assertEqual(relay().host, "ui.example.com")
