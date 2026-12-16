"""``HostSerializer.agent_supported`` — the window's verdict on a host (67.2).

The UI distinguishes two flavours of "not supported" by ``agent_version``:
below the window says "Update required", never-reported says "version
unknown". Both come off this one computed field, and it stays out of every
write — it is derived from the reported version, never set.
"""
from pathlib import Path

from django.test import TestCase, override_settings

from apps.hosts.models import Host
from apps.hosts.serializers import HostSerializer

CARDS_JS = (Path(__file__).resolve().parents[2]
            / "static" / "js" / "vigil-host-cards.js").read_text(encoding="utf-8")
UTILS_JS = (Path(__file__).resolve().parents[2]
            / "static" / "js" / "vigil-utils.js").read_text(encoding="utf-8")


def _host(version):
    return Host.objects.create(
        hostname=f"h-{version or 'none'}", agent_token=str(version).ljust(32, "t")[:32],
        status=Host.Status.ONLINE, mode=Host.Mode.MONITOR, agent_version=version)


class AgentSupportedFieldTests(TestCase):

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0")
    def test_a_host_that_never_reported_a_version_is_unsupported(self):
        self.assertIs(HostSerializer(_host("")).data["agent_supported"], False)

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0")
    def test_below_the_window_is_unsupported(self):
        self.assertIs(HostSerializer(_host("2026.9.0")).data["agent_supported"], False)

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0")
    def test_at_the_minimum_is_supported(self):
        # The boundary is inclusive, so the flag flips below it, not at it.
        self.assertIs(HostSerializer(_host("2026.15.0")).data["agent_supported"], True)

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0")
    def test_ahead_of_the_server_is_supported(self):
        # A server rollback must not brand a fleet ahead of itself unsupported.
        self.assertIs(HostSerializer(_host("2027.1.0")).data["agent_supported"], True)

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="")
    def test_no_declared_window_supports_everything(self):
        # An empty setting means no window is declared, which flags nobody —
        # a host whose version we do not know included.
        self.assertIs(HostSerializer(_host("2026.1.0")).data["agent_supported"], True)
        self.assertIs(HostSerializer(_host("")).data["agent_supported"], True)

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="")
    def test_the_state_text_for_an_unknown_version_is_version_unknown(self):
        """No version means the card and the drawer say "version unknown", never
        "Update required" — the field alone cannot tell a reader which of the two
        it is looking at, and that distinction is this phase's whole UI state.
        ``agentSupportState`` in vigil-utils.js is the one place the words live."""
        self.assertIn("t('version unknown')", UTILS_JS)
        self.assertIn("t('Update required')", UTILS_JS)
        # The card markup and the drawer both take their wording from there, so
        # neither can drift into saying something else about the same host.
        self.assertIn("agentSupportState(", CARDS_JS)

    @override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0")
    def test_the_verdict_cannot_be_written(self):
        """Every field of HostSerializer is read-only, the new one included: a
        POST cannot claim its agent is supported."""
        writable = HostSerializer()
        self.assertTrue([f for f in writable.fields.values() if not f.read_only] == [],
                        [name for name, f in writable.fields.items() if not f.read_only])
        # A list response carries it next to agent_outdated.
        data = HostSerializer(_host("2026.9.0")).data
        self.assertIn("agent_outdated", data)
        self.assertIn("agent_supported", data)
