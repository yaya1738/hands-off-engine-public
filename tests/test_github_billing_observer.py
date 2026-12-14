import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts.github_billing_observer import (
    billing_observations_from_payload, collect_billing_summary,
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


class GitHubBillingObserverTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone.utc)

    def test_filters_to_actions_and_preserves_unknown_quota(self):
        payload = {"timePeriod": {"year": 2026}, "usageItems": [
            {"product": "Actions", "sku": "actions_linux", "unitType": "minutes",
             "grossQuantity": 300, "netQuantity": 300, "grossAmount": 2.4,
             "netAmount": 2.4, "pricePerUnit": 0.008, "repositoryName": "private/repo"},
            {"product": "Packages", "sku": "storage", "grossQuantity": 99},
        ]}
        records = billing_observations_from_payload(
            payload, username="owner", year=2026, month=12, now=self.now
        )
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["value"]["reported_actions_items"], 1)
        self.assertNotIn("repositoryName", records[0]["value"]["items"][0])
        self.assertEqual(records[1]["status"], "unavailable")
        self.assertEqual(records[1]["metric"], "billing.actions_remaining_quota")

    def test_no_actions_line_items_is_not_claimed_as_zero(self):
        records = billing_observations_from_payload(
            {"usageItems": []}, username="owner", year=2026, month=12, now=self.now
        )
        self.assertEqual(records[0]["value"]["reported_actions_items"], 0)
        self.assertIn("not proof of zero", records[0]["value"]["note"])

    def test_invalid_period_rejected_before_request(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "ledger.jsonl")
            with self.assertRaisesRegex(ValueError, "month is invalid"):
                collect_billing_summary("owner", path, token="test-token", month=13, now=self.now)

    def test_missing_token_records_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "ledger.jsonl")
            result = collect_billing_summary("owner", path, token="", now=self.now)
            self.assertEqual(result["status"], "unavailable")
            entries = read_ledger(path)
            self.assertEqual(entries[0]["status"], "unavailable")
            self.assertEqual(entries[1]["metric"], "billing.actions_remaining_quota")
            self.assertEqual(entries[1]["status"], "unavailable")

    def test_read_only_fetch_stores_summary(self):
        payload = {"usageItems": [{
            "product": "Actions", "sku": "actions_linux",
            "unitType": "minutes", "grossQuantity": 120,
            "netQuantity": 120, "grossAmount": 0, "netAmount": 0,
        }]}
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "ledger.jsonl")
            def opener(request, timeout):
                self.assertEqual(request.get_method(), "GET")
                self.assertIn("Authorization", request.headers)
                self.assertIn("product=Actions", request.full_url)
                self.assertEqual(timeout, 20)
                return FakeResponse(payload)
            result = collect_billing_summary(
                "owner", path, token="test-token", now=self.now, opener=opener
            )
            self.assertEqual(result["status"], "observed")
            entries = read_ledger(path)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0]["value"]["items"][0]["grossQuantity"], 120)
            self.assertEqual(entries[1]["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
