import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts.github_status_observer import (
    STATUS_URL, collect_status, observations_from_status_payload,
)
from scripts.universal_observability import read_ledger


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


class GitHubStatusObserverTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone.utc)

    def test_records_actions_status_and_relevant_incidents(self):
        payload = {
            "status": {"description": "All Systems Operational", "indicator": "none"},
            "components": [
                {"name": "API", "status": "operational"},
                {"name": "Actions", "status": "degraded_performance",
                 "updated_at": "2026-12-14T17:59:00Z"},
            ],
            "incidents": [
                {"name": "Actions degradation", "status": "investigating",
                 "impact": "major", "updated_at": "2026-12-14T17:59:00Z",
                 "components": [{"name": "Actions"}]},
                {"name": "Webhook delay", "status": "investigating",
                 "components": [{"name": "Webhooks"}]},
            ],
        }
        records = observations_from_status_payload(payload, now=self.now)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["value"]["component_status"], "degraded_performance")
        self.assertEqual(records[1]["value"]["reported_count"], 1)
        self.assertEqual(records[1]["value"]["incidents"][0]["name"], "Actions degradation")

    def test_missing_actions_component_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "Actions component"):
            observations_from_status_payload({"components": [{"name": "API"}]}, now=self.now)

    def test_read_only_fetch_persists_status(self):
        payload = {"status": {"description": "All Systems Operational"},
                   "components": [{"name": "Actions", "status": "operational"}],
                   "incidents": []}
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "ledger.jsonl")
            def opener(request, timeout):
                self.assertEqual(request.get_method(), "GET")
                self.assertEqual(request.full_url, STATUS_URL)
                self.assertEqual(timeout, 15)
                return FakeResponse(payload)
            result = collect_status(path, now=self.now, opener=opener)
            self.assertEqual(result["status"], "observed")
            self.assertEqual(len(read_ledger(path)), 2)


if __name__ == "__main__":
    unittest.main()
