import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts.github_actions_observer import observations_from_payload, collect_and_store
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


class GitHubActionsObserverTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone.utc)

    def test_allowlists_run_metadata_and_emits_heartbeat(self):
        payload = {"workflow_runs": [{
            "id": 123, "run_attempt": 2, "name": "CI", "status": "completed",
            "conclusion": "failure", "head_branch": "main", "head_sha": "a" * 40,
            "created_at": "2026-12-14T17:59:00Z",
            "updated_at": "2026-12-14T18:00:00Z",
            "token": "must-not-be-copied",
        }]}
        records = observations_from_payload(payload, repository="owner/repo", now=self.now)
        self.assertEqual(len(records), 2)
        run = records[0]
        self.assertEqual(run["value"]["id"], 123)
        self.assertNotIn("token", run["value"])
        self.assertEqual(run["value"]["conclusion"], "failure")
        self.assertEqual(records[1]["metric"], "collector.last_poll")
        self.assertEqual(records[1]["value"]["runs_seen"], 1)

    def test_malformed_run_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "invalid run id"):
            observations_from_payload({"workflow_runs": [{"status": "queued"}]},
                                       repository="owner/repo", now=self.now)

    def test_empty_response_still_records_successful_poll(self):
        records = observations_from_payload({"workflow_runs": []},
                                             repository="owner/repo", now=self.now)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["value"]["runs_seen"], 0)

    def test_missing_token_is_persisted_as_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "ledger.jsonl")
            result = collect_and_store("owner/repo", path, token="", now=self.now)
            self.assertEqual(result["status"], "unavailable")
            self.assertEqual(read_ledger(path)[0]["status"], "unavailable")

    def test_read_only_fetch_stores_observations(self):
        payload = {"workflow_runs": [{"id": 456, "status": "queued", "run_attempt": 1}]}
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "ledger.jsonl")
            def opener(request, timeout):
                self.assertEqual(request.get_method(), "GET")
                self.assertIn("Authorization", request.headers)
                self.assertEqual(timeout, 20)
                return FakeResponse(payload)
            result = collect_and_store(
                "owner/repo", path, token="test-token", now=self.now, opener=opener
            )
            self.assertEqual(result["status"], "observed")
            entries = read_ledger(path)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0]["value"]["id"], 456)


if __name__ == "__main__":
    unittest.main()
