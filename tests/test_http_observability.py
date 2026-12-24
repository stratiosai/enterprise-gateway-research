from datetime import timedelta
from unittest import TestCase
from uuid import uuid4

from http_observability import verify
from scenario import utc


class HttpObservabilityTest(TestCase):
    def setUp(self):
        self.now = utc()
        start, finish = self.now - timedelta(minutes=3), self.now - timedelta(minutes=1)
        gateway = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-fixture/providers/Microsoft.ApiManagement/service/fixture"
        runtime = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-team/providers/Microsoft.App/containerApps/team-app"
        allowed, denied = str(uuid4()), str(uuid4())
        self.binding = {"api_id": gateway + "/apis/status", "backend_resource_id": runtime, "url": "https://fixture.example/status/ping",
                        "operation": "ping", "revision": "1", "method": "GET", "started_utc": start.isoformat(),
                        "finished_utc": finish.isoformat(), "requests": {"allowed": allowed, "denied": denied}}
        row = {"resource_id": gateway, "api": "status", "operation": "ping", "revision": "1", "method": "GET",
               "url": self.binding["url"], "utc": finish.isoformat()}
        self.packet = {
            "gateway": [row | {"request_id": allowed, "status": 200, "backend_status": 200},
                        row | {"request_id": denied, "status": 403, "backend_status": None}],
            "backend": [{"resource_id": runtime, "request_id": allowed, "status": 200, "utc": start.isoformat()}],
            "coverage": {"backend_resource_id": runtime, "query_start_utc": start.isoformat(),
                         "query_end_utc": finish.isoformat(), "observed_at": self.now.isoformat(),
                         "pagination_complete": True, "sampling_disabled": True, "row_count": 1,
                         "requested_ids": [allowed, denied]},
        }

    def test_matches_http_ids_and_independent_backend(self):
        result = verify(self.binding, self.packet, self.now)
        self.assertTrue(result["allow_joined"])
        self.assertEqual(result["denied_backend_events"], 0)

    def test_rejects_incomplete_query_and_denied_backend_event(self):
        coverage = self.packet["coverage"]
        coverage["sampling_disabled"] = False
        with self.assertRaisesRegex(ValueError, "full unsampled window"):
            verify(self.binding, self.packet, self.now)
        coverage["sampling_disabled"] = True
        self.packet["backend"][0]["request_id"] = self.binding["requests"]["denied"]
        with self.assertRaisesRegex(ValueError, "independently match"):
            verify(self.binding, self.packet, self.now)
