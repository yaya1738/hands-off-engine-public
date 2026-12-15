import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts.universal_observability import (
    append_observation, current_state, read_ledger, validate_observation,
)


def observation(observation_id="obs-1", **changes):
    item = {
        "schema_version": 1,
        "observation_id": observation_id,
        "system": "github",
        "metric": "actions.runner_status",
        "value": "queued",
        "status": "observed",
        "source": {"kind": "api", "name": "github-actions-runs", "reference": "run/123"},
        "observed_at": "2026-12-14T17:00:00Z",
        "recorded_at": "2026-12-14T17:00:01Z",
        "verified_at": "2026-12-14T17:00:01Z",
        "expires_at": "2026-12-14T17:10:00Z",
        "confidence": "high",
        "tags": ["read-only"],
    }
    item.update(changes)
    return item


class UniversalObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "private" / "observations.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def test_append_and_rebuild_latest_state(self):
        append_observation(self.path, observation())
        append_observation(self.path, observation(
            "obs-2", value="in_progress", recorded_at="2026-12-14T17:01:00Z"
        ))
        self.assertEqual(len(read_ledger(self.path)), 2)
        state = current_state(
            self.path, now=datetime(2026, 12, 14, 17, 2, tzinfo=timezone.utc)
        )
        self.assertEqual(state["github/actions.runner_status"]["value"], "in_progress")
        self.assertEqual(state["github/actions.runner_status"]["status"], "observed")

    def test_expired_value_becomes_stale_not_zero(self):
        append_observation(self.path, observation())
        state = current_state(
            self.path, now=datetime(2026, 12, 14, 18, tzinfo=timezone.utc)
        )
        self.assertEqual(state["github/actions.runner_status"]["status"], "stale")
        self.assertEqual(state["github/actions.runner_status"]["value"], "queued")

    def test_unavailable_is_preserved_without_zero_coercion(self):
        item = observation(
            status="unavailable", reason="endpoint not exposed",
            verified_at=None, expires_at=None,
        )
        item.pop("value")
        validate_observation(item)
        append_observation(self.path, item)
        state = current_state(self.path)
        self.assertEqual(state["github/actions.runner_status"]["status"], "unavailable")
        self.assertEqual(state["github/actions.runner_status"]["reason"], "endpoint not exposed")

    def test_duplicate_id_rejected(self):
        append_observation(self.path, observation())
        with self.assertRaisesRegex(ValueError, "duplicate"):
            append_observation(self.path, observation())

    def test_secret_like_fields_rejected(self):
        item = observation(value={"status": "ok", "access_token": "never-store"})
        with self.assertRaisesRegex(ValueError, "secret-like"):
            append_observation(self.path, item)

    def test_secret_like_keys_rejected_outside_value(self):
        cases = [
            {"source": {"kind": "api", "name": "collector",
                        "reference": "https://example.invalid/?apiKey=secret-value"}},
            {"reason": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"},
            {"blocking_issue": "client_secret=abcdefghijklmnop"},
            {"tags": ["safe", "ghp_abcdefghijklmnopqrstuvwxyz1234567890"]},
        ]
        for change in cases:
            with self.subTest(change=change):
                item = observation()
                item.update(change)
                with self.assertRaisesRegex(ValueError, "secret-like|credential-like"):
                    validate_observation(item)

    def test_deeply_nested_value_rejected(self):
        value = "leaf"
        for _ in range(14):
            value = [value]
        with self.assertRaisesRegex(ValueError, "nesting depth"):
            validate_observation(observation(value=value))

    def test_non_finite_numbers_rejected(self):
        with self.assertRaises(ValueError):
            validate_observation(observation(value=float("nan")))

    def test_corruption_fails_closed(self):
        append_observation(self.path, observation())
        self.path.write_text(self.path.read_text() + json.dumps({"tampered": True}) + chr(10))
        with self.assertRaisesRegex(ValueError, "integrity failure"):
            read_ledger(self.path)

    def test_ledger_file_permissions_are_owner_only(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("")
        self.path.chmod(0o644)
        append_observation(self.path, observation())
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_naive_timestamps_rejected(self):
        item = observation(observed_at="2026-12-14T17:00:00")
        with self.assertRaisesRegex(ValueError, "timezone"):
            validate_observation(item)


if __name__ == "__main__":
    unittest.main()
