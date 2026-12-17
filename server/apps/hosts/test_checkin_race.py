"""Approving a host while it checks in, on a database that runs both at once."""
import threading
import time
from unittest import skipUnless

from django.contrib.auth.models import AnonymousUser
from django.db import close_old_connections, connection
from django.test import TransactionTestCase
from rest_framework.test import APIClient, APIRequestFactory

from apps.hosts.models import Host
from apps.hosts.views.hosts import _approve_host


@skipUnless(connection.vendor == "postgresql", "needs row locks")
class ApproveDuringCheckinTests(TransactionTestCase):
    def test_an_approved_host_stays_approved(self):
        for n in range(60):
            token = f"race-token-{n:04d}-0123456789"
            host = Host.objects.create(hostname=f"race-{n}", agent_token=token,
                                       status=Host.Status.PENDING)
            start = threading.Barrier(2)

            def check_in(token=token, start=start, n=n):
                client = APIClient()
                client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
                start.wait()
                client.post("/api/v1/checkin", {"hostname": f"race-{n}", "mode": "managed"},
                            format="json")
                close_old_connections()
                connection.close()

            agent = threading.Thread(target=check_in)
            agent.start()
            request = APIRequestFactory().post("/")
            request.user = AnonymousUser()
            start.wait()
            time.sleep(n * 0.0003)   # sweep the approval across the check-in
            _approve_host(request, host, approved_by=None)
            agent.join()
            host.refresh_from_db()
            self.assertEqual(host.status, Host.Status.ONLINE, f"round {n}")
