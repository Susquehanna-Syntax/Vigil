"""What a check-in's feature lists leave on the host.

Every decision about what a host may be sent reads this list, so losing it is
losing the newer signatures, service watch and live Docker all at once.
"""
from django.test import TestCase
from rest_framework.test import APIClient

from apps.hosts.models import Host


class AgentFeatureListTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="features-1", agent_token="f" * 43,
                                        status=Host.Status.ONLINE)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")

    def stored(self, **lists):
        resp = self.client.post("/api/v1/checkin", {"hostname": "features-1", **lists}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        return self.host.agent_features

    def test_more_than_twenty_features_are_all_kept(self):
        names = [f"feature-{n}" for n in range(23)]
        self.assertEqual(self.stored(features=names), names)

    def test_the_second_list_is_added_to_the_first(self):
        self.assertEqual(self.stored(features=["signed_v2", "relevant"],
                                     features_more=["relevant", "signed_pq"]),
                         ["signed_v2", "relevant", "signed_pq"])

    def test_the_host_list_says_who_can_follow_a_log(self):
        from apps.hosts.serializers import HostSerializer

        self.assertFalse(HostSerializer(self.host).data["live_logs"])
        self.stored(features=["log_tail"])
        self.assertTrue(HostSerializer(self.host).data["live_logs"])

    def test_a_corrupt_list_grants_nothing(self):
        self.assertEqual(self.stored(features=["relevant", 7], features_more="signed_pq"), [])
        self.assertEqual(self.stored(features=["x"] * 65), [])
