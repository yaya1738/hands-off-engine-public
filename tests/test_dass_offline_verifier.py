import base64
import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from pathlib import Path
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tools.dass_offline_verifier import (
    ANCHOR_DOMAIN, EXPORT_DOMAIN, PRODUCER_DOMAIN, RECEIPT_DOMAIN,
    canonical_json, failed_stage, main as verifier_main, make_check_report, parse_json_bytes, parse_timestamp, verify, VerificationError,
)

def b64(value):
    return base64.b64encode(value).decode("ascii")

def public_b64(key):
    return b64(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ))

def signed(key, domain, value):
    return b64(key.sign(domain + canonical_json(value)))

class OfflineVerifierTests(unittest.TestCase):
    def setUp(self):
        self.export_key = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.producer_key = Ed25519PrivateKey.generate()
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.runtime = "a" * 32
        self.anchor_id = "11111111-1111-4111-8111-111111111111"
        self.observation = "22222222-2222-4222-8222-222222222222"
        self.run_id = "12345"
        self.revision = "b" * 40
        self.schedule = (self.now - timedelta(seconds=680)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.trust = {
            "trust_protocol": "hands-off-engine.dass-witness.trust.v1",
            "export_key_id": "export-test-v1",
            "witness_key_id": "witness-test-v1",
            "runtime_id": self.runtime,
            "source_revision": self.revision,
            "keys": {
                "export": public_b64(self.export_key),
                "witness": public_b64(self.witness_key),
                "producer": public_b64(self.producer_key),
            },
            "policy": {
                "policy_id": "dass-witness-policy-45s-v1",
                "interval_seconds": 45,
                "max_lateness_seconds": 5,
                "max_gap_seconds": 50,
                "minimum_samples": 15,
                "minimum_elapsed_seconds": 600,
                "maximum_evidence_age_seconds": 3600,
            },
        }
        self.bundle = self.make_bundle()

    def make_bundle(self):
        anchor = {
            "protocol": "hands-off-engine.dass-witness.schedule-anchor.v2",
            "anchor_id": self.anchor_id,
            "runtime_id": self.runtime,
            "observation_id": self.observation,
            "policy_id": self.trust["policy"]["policy_id"],
            "run_id": self.run_id,
            "source_revision": self.revision,
            "guard_generation": 7,
            "schedule_anchor": self.schedule,
            "interval_seconds": 45,
            "max_lateness_seconds": 5,
            "witness_created_at": self.schedule,
            "witness_key_id": "witness-test-v1",
        }
        anchor_signature = signed(self.witness_key, ANCHOR_DOMAIN, anchor)
        rows = []
        previous = "0" * 64
        for seq in range(1, 16):
            observed = self.now - timedelta(seconds=(15 - seq) * 45 + 5)
            timestamp = observed.strftime("%Y-%m-%dT%H:%M:%SZ")
            payload = {
                "protocol": "hands-off-engine.dass-witness.heartbeat.v2",
                "anchor_id": self.anchor_id,
                "observation_id": self.observation,
                "policy_id": self.trust["policy"]["policy_id"],
                "schedule_anchor": self.schedule,
                "run_id": self.run_id,
                "runtime_id": self.runtime,
                "sequence": seq,
                "source_revision": self.revision,
                "guard_generation": 7,
                "sample_id": f"{self.run_id}:{self.runtime}:{seq}",
                "previous_sample_sha256": previous,
                "producer_timestamp": timestamp,
            }
            digest = __import__("hashlib").sha256(canonical_json(payload)).hexdigest()
            receipt = {
                "accepted": True,
                "anchor_id": self.anchor_id,
                "observation_id": self.observation,
                "policy_id": self.trust["policy"]["policy_id"],
                "schedule_anchor": self.schedule,
                "sequence": seq,
                "sample_sha256": digest,
                "sample_id": payload["sample_id"],
                "runtime_id": self.runtime,
                "witness_record_id": f"record-{seq}",
                "witness_timestamp": timestamp,
            }
            rows.append({
                "id": f"record-{seq}",
                "runtime_id": self.runtime,
                "sequence": seq,
                "sample_id": payload["sample_id"],
                "sample_sha256": digest,
                "previous_sample_sha256": payload["previous_sample_sha256"],
                "accepted_at": timestamp,
                "observation_id": self.observation,
                "policy_id": self.trust["policy"]["policy_id"],
                "schedule_anchor": self.schedule,
                "anchor_id": self.anchor_id,
                "payload": payload,
                "producer_signature": signed(self.producer_key, PRODUCER_DOMAIN, payload),
                "receipt": receipt,
                "witness_signature": signed(self.witness_key, RECEIPT_DOMAIN, receipt),
            })
            previous = digest
        metadata = {
            "export_protocol": "hands-off-engine.dass-witness.export.v1",
            "export_id": "export-test-1",
            "export_key_id": "export-test-v1",
            "anchor_id": self.anchor_id,
            "anchor_envelope": anchor,
            "anchor_signature": anchor_signature,
            "anchor_key_id": "witness-test-v1",
            "anchor_sha256": __import__("hashlib").sha256(canonical_json(anchor)).hexdigest(),
            "snapshot_id": "snapshot-test-1",
            "snapshot_at": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "runtime_id": self.runtime,
            "observation_id": self.observation,
            "policy_id": self.trust["policy"]["policy_id"],
            "schedule_anchor": self.schedule,
            "sample_count": len(rows),
            "first_sequence": 1,
            "last_sequence": len(rows),
            "first_witness_timestamp": rows[0]["receipt"]["witness_timestamp"],
            "last_witness_timestamp": rows[-1]["receipt"]["witness_timestamp"],
            "head_sample_sha256": previous,
            "rows_sha256": __import__("hashlib").sha256(canonical_json(rows)).hexdigest(),
        }
        return {"metadata": metadata, "rows": rows,
                "signature": signed(self.export_key, EXPORT_DOMAIN, metadata)}

    def test_snapshot_timestamp_must_be_strict_utc(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["metadata"]["snapshot_at"] = self.now.isoformat()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "metadata_snapshot_timestamp_invalid"):
            verify(bundle, self.trust)

    def test_anchor_creation_timestamp_must_be_strict_utc(self):
        bundle = copy.deepcopy(self.bundle)
        anchor = bundle["metadata"]["anchor_envelope"]
        anchor["witness_created_at"] = self.now.isoformat()
        bundle["metadata"]["anchor_signature"] = signed(self.witness_key, ANCHOR_DOMAIN, anchor)
        bundle["metadata"]["anchor_sha256"] = hashlib.sha256(canonical_json(anchor)).hexdigest()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "anchor_witness_created_at_timestamp_invalid"):
            verify(bundle, self.trust)

    def test_anchor_must_precede_first_witness_receipt(self):
        bundle = copy.deepcopy(self.bundle)
        anchor = bundle["metadata"]["anchor_envelope"]
        anchor["witness_created_at"] = self.now.strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["metadata"]["anchor_signature"] = signed(self.witness_key, ANCHOR_DOMAIN, anchor)
        bundle["metadata"]["anchor_sha256"] = hashlib.sha256(canonical_json(anchor)).hexdigest()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "anchor_created_after_first_receipt"):
            verify(bundle, self.trust)

    def test_anchor_must_strictly_precede_first_witness_receipt(self):
        bundle = copy.deepcopy(self.bundle)
        anchor = bundle["metadata"]["anchor_envelope"]
        anchor["witness_created_at"] = bundle["rows"][0]["receipt"]["witness_timestamp"]
        bundle["metadata"]["anchor_signature"] = signed(self.witness_key, ANCHOR_DOMAIN, anchor)
        bundle["metadata"]["anchor_sha256"] = hashlib.sha256(canonical_json(anchor)).hexdigest()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "anchor_created_after_first_receipt"):
            verify(bundle, self.trust)

    def test_snapshot_must_not_precede_last_witness_receipt(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["metadata"]["snapshot_at"] = (
            datetime.strptime(
                bundle["metadata"]["last_witness_timestamp"], "%Y-%m-%dT%H:%M:%SZ"
            ) - timedelta(seconds=1)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "snapshot_before_last_witness"):
            verify(bundle, self.trust)

    def test_snapshot_within_120_second_clock_skew_is_accepted(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["metadata"]["snapshot_at"] = (
            datetime.now(timezone.utc) + timedelta(seconds=90)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        result = verify(bundle, self.trust)
        self.assertEqual(result["status"], "PASS")

    def test_snapshot_must_not_be_in_the_future(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["metadata"]["snapshot_at"] = (
            datetime.now(timezone.utc) + timedelta(minutes=5)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "snapshot_stale_or_future"):
            verify(bundle, self.trust)

    def test_snapshot_must_be_within_pinned_evidence_freshness(self):
        bundle = copy.deepcopy(self.bundle)
        trust = copy.deepcopy(self.trust)
        # Keep snapshot chronology valid while making the signed evidence stale:
        # the final receipt is already at least five seconds old in this fixture.
        trust["policy"]["maximum_evidence_age_seconds"] = 1
        bundle["metadata"]["snapshot_at"] = bundle["metadata"]["last_witness_timestamp"]
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "snapshot_stale_or_future"):
            verify(bundle, trust)

    def test_valid_synthetic_bundle_passes_without_authority(self):
        result = verify(self.bundle, self.trust)
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["authorizes_execution"])
        self.assertEqual(result["sample_count"], 15)

    def test_guard_generation_must_be_a_nonnegative_integer_in_anchor_and_payload(self):
        bundle = copy.deepcopy(self.bundle)
        anchor = bundle["metadata"]["anchor_envelope"]
        anchor["guard_generation"] = True
        bundle["metadata"]["anchor_signature"] = signed(
            self.witness_key, ANCHOR_DOMAIN, anchor
        )
        bundle["metadata"]["anchor_sha256"] = hashlib.sha256(
            canonical_json(anchor)
        ).hexdigest()
        for row in bundle["rows"]:
            row["payload"]["guard_generation"] = True
            row["producer_signature"] = signed(
                self.producer_key, PRODUCER_DOMAIN, row["payload"]
            )
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "anchor_guard_generation_invalid"
        ):
            verify(bundle, self.trust)

    def test_anchor_run_id_must_be_canonical_positive_decimal_string(self):
        for invalid_run_id in (0, "0", "01", "1.0", True):
            with self.subTest(run_id=invalid_run_id):
                bundle = copy.deepcopy(self.bundle)
                anchor = bundle["metadata"]["anchor_envelope"]
                anchor["run_id"] = invalid_run_id
                bundle["metadata"]["anchor_signature"] = signed(
                    self.witness_key, ANCHOR_DOMAIN, anchor
                )
                bundle["metadata"]["anchor_sha256"] = hashlib.sha256(
                    canonical_json(anchor)
                ).hexdigest()
                bundle["signature"] = signed(
                    self.export_key, EXPORT_DOMAIN, bundle["metadata"]
                )
                with self.assertRaisesRegex(
                    VerificationError, "anchor_run_id_invalid"
                ):
                    verify(bundle, self.trust)

    def test_mutated_payload_is_rejected(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["rows"][3]["payload"]["guard_generation"] = 8
        with self.assertRaises(VerificationError):
            verify(bundle, self.trust)

    def test_wrong_export_key_is_rejected(self):
        trust = copy.deepcopy(self.trust)
        trust["keys"]["export"] = public_b64(Ed25519PrivateKey.generate())
        with self.assertRaises(VerificationError):
            verify(self.bundle, trust)

    def test_trust_rejects_reused_signing_key_material(self):
        trust = copy.deepcopy(self.trust)
        trust["keys"]["witness"] = trust["keys"]["producer"]
        with self.assertRaisesRegex(VerificationError, "trust_public_key_reuse"):
            verify(self.bundle, trust)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(VerificationError):
            parse_json_bytes(b'{"x":1,"x":2}', 100)

    def test_float_values_are_rejected(self):
        with self.assertRaises(VerificationError):
            parse_json_bytes(b'{"x":1.5}', 100)

    def test_missing_sample_is_rejected(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["rows"].pop(4)
        with self.assertRaises(VerificationError):
            verify(bundle, self.trust)

    def test_boolean_row_sequence_is_rejected_even_when_signed(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["rows"][0]["sequence"] = True
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(VerificationError, "row_1_sequence_invalid"):
            verify(bundle, self.trust)

    def test_boolean_metadata_sequence_is_rejected_even_when_signed(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["metadata"]["first_sequence"] = True
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(VerificationError, "first_sequence_invalid"):
            verify(bundle, self.trust)

    def test_boolean_payload_sequence_is_rejected_even_when_signed(self):
        bundle = copy.deepcopy(self.bundle)
        row = bundle["rows"][0]
        row["payload"]["sequence"] = True
        digest = hashlib.sha256(canonical_json(row["payload"])).hexdigest()
        row["sample_sha256"] = digest
        row["producer_signature"] = signed(
            self.producer_key, PRODUCER_DOMAIN, row["payload"]
        )
        row["receipt"]["sample_sha256"] = digest
        row["witness_signature"] = signed(
            self.witness_key, RECEIPT_DOMAIN, row["receipt"]
        )
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "row_1_payload_sequence_invalid"
        ):
            verify(bundle, self.trust)

    def test_boolean_receipt_sequence_is_rejected_even_when_signed(self):
        bundle = copy.deepcopy(self.bundle)
        row = bundle["rows"][0]
        row["receipt"]["sequence"] = True
        row["witness_signature"] = signed(
            self.witness_key, RECEIPT_DOMAIN, row["receipt"]
        )
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "row_1_receipt_sequence_invalid"
        ):
            verify(bundle, self.trust)

    def test_unaccepted_witness_receipt_is_rejected(self):
        bundle = copy.deepcopy(self.bundle)
        row = bundle["rows"][0]
        row["receipt"]["accepted"] = False
        row["witness_signature"] = signed(self.witness_key, RECEIPT_DOMAIN, row["receipt"])
        bundle["metadata"]["rows_sha256"] = __import__("hashlib").sha256(canonical_json(bundle["rows"])).hexdigest()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "receipt_not_accepted"):
            verify(bundle, self.trust)

    def test_receipt_observation_binding_is_enforced(self):
        bundle = copy.deepcopy(self.bundle)
        row = bundle["rows"][0]
        row["receipt"]["observation_id"] = "wrong-observation"
        # Preserve a valid independent receipt signature so verification reaches
        # the semantic observation binding instead of failing at signature validation.
        row["witness_signature"] = signed(self.witness_key, RECEIPT_DOMAIN, row["receipt"])
        bundle["metadata"]["rows_sha256"] = __import__("hashlib").sha256(canonical_json(bundle["rows"])).hexdigest()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "row_1_receipt_observation_id_mismatch"):
            verify(bundle, self.trust)

    def test_deeply_nested_json_is_rejected(self):
        raw = (b"[" * 70) + b"0" + (b"]" * 70)
        with self.assertRaisesRegex(VerificationError, "json_structure_limit_exceeded"):
            parse_json_bytes(raw, 1000)

    def test_extreme_json_nesting_fails_closed_without_recursion_error(self):
        raw = (b"[" * 1500) + b"0" + (b"]" * 1500)
        with self.assertRaises(VerificationError):
            parse_json_bytes(raw, 10_000)

    def test_json_node_limit_is_enforced(self):
        raw = b"[" + (b"0," * 200_000) + b"0]"
        with self.assertRaisesRegex(VerificationError, "json_structure_limit_exceeded"):
            parse_json_bytes(raw, 1_000_000)

    def test_runtime_identity_must_be_pinned_by_external_trust(self):
        trust = copy.deepcopy(self.trust)
        trust["runtime_id"] = "c" * 32
        with self.assertRaisesRegex(VerificationError, "runtime_id_not_pinned"):
            verify(self.bundle, trust)

    def test_source_revision_must_be_pinned_by_external_trust(self):
        trust = copy.deepcopy(self.trust)
        trust["source_revision"] = "d" * 40
        with self.assertRaisesRegex(VerificationError, "source_revision_not_pinned"):
            verify(self.bundle, trust)

    def test_source_revision_must_match_signed_anchor(self):
        bundle = copy.deepcopy(self.bundle)
        anchor = bundle["metadata"]["anchor_envelope"]
        anchor["source_revision"] = "d" * 40
        bundle["metadata"]["anchor_signature"] = signed(self.witness_key, ANCHOR_DOMAIN, anchor)
        bundle["metadata"]["anchor_sha256"] = __import__("hashlib").sha256(canonical_json(anchor)).hexdigest()
        bundle["signature"] = signed(self.export_key, EXPORT_DOMAIN, bundle["metadata"])
        with self.assertRaisesRegex(VerificationError, "source_revision_not_pinned"):
            verify(bundle, self.trust)

    def test_snapshot_must_not_precede_latest_database_acceptance_time(self):
        bundle = copy.deepcopy(self.bundle)
        latest = bundle["rows"][-1]
        latest["accepted_at"] = (self.now - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["metadata"]["snapshot_at"] = (self.now - timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(canonical_json(bundle["rows"])).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "snapshot_before_last_accepted_at"
        ):
            verify(bundle, self.trust)

    def test_snapshot_must_follow_maximum_acceptance_time_not_just_last_row(self):
        bundle = copy.deepcopy(self.bundle)
        penultimate = bundle["rows"][-2]
        latest = bundle["rows"][-1]
        penultimate_witness = parse_timestamp(
            penultimate["receipt"]["witness_timestamp"], "penultimate"
        )
        latest_witness = parse_timestamp(
            latest["receipt"]["witness_timestamp"], "latest"
        )
        penultimate["accepted_at"] = (
            penultimate_witness + timedelta(seconds=120)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        latest["accepted_at"] = (
            latest_witness - timedelta(seconds=120)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["metadata"]["snapshot_at"] = (
            latest_witness + timedelta(seconds=1)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "snapshot_before_last_accepted_at"
        ):
            verify(bundle, self.trust)

    def test_timestamp_requires_canonical_utc_seconds(self):
        for value in (
            "2026-12-15 05:10:14Z",
            "2026-12-15T05:10:14.000Z",
            "2026-12-15T05:10:14+00:00",
            "2026-12-15T05:10:14+01:00",
        ):
            with self.subTest(value=value):
                with self.assertRaises(VerificationError):
                    parse_timestamp(value, "test")

    def test_calendar_invalid_timestamp_is_rejected(self):
        with self.assertRaises(VerificationError):
            parse_timestamp("2026-02-30T05:10:14Z", "test")

    def test_malformed_runtime_pin_is_rejected(self):
        trust = copy.deepcopy(self.trust)
        trust["runtime_id"] = "not-a-32-character-hex-runtime"
        with self.assertRaisesRegex(VerificationError, "runtime_id_pin_invalid"):
            verify(self.bundle, trust)

    def test_malformed_source_revision_pin_is_rejected(self):
        trust = copy.deepcopy(self.trust)
        trust["source_revision"] = "not-a-git-sha"
        with self.assertRaisesRegex(VerificationError, "source_revision_pin_invalid"):
            verify(self.bundle, trust)


    def test_policy_id_must_be_explicit_in_external_trust(self):
        trust = copy.deepcopy(self.trust)
        del trust["policy"]["policy_id"]
        with self.assertRaisesRegex(VerificationError, "policy_id_missing"):
            verify(self.bundle, trust)

    def test_export_and_witness_key_ids_must_be_explicit(self):
        for field, code in (("export_key_id", "export_key_id_missing"),
                            ("witness_key_id", "witness_key_id_missing")):
            with self.subTest(field=field):
                trust = copy.deepcopy(self.trust)
                trust[field] = ""
                with self.assertRaisesRegex(VerificationError, code):
                    verify(self.bundle, trust)

    def test_trust_protocol_must_be_explicit_and_supported(self):
        trust = copy.deepcopy(self.trust)
        trust["trust_protocol"] = "unknown"
        with self.assertRaisesRegex(VerificationError, "trust_protocol_mismatch"):
            verify(self.bundle, trust)

    def test_policy_rejects_boolean_interval(self):
        trust = copy.deepcopy(self.trust)
        trust["policy"]["interval_seconds"] = True
        with self.assertRaisesRegex(VerificationError, "policy_interval_seconds_invalid"):
            verify(self.bundle, trust)

    def test_policy_rejects_fractional_maximum_gap(self):
        trust = copy.deepcopy(self.trust)
        trust["policy"]["max_gap_seconds"] = 50.5
        with self.assertRaisesRegex(VerificationError, "policy_max_gap_seconds_invalid"):
            verify(self.bundle, trust)

    def test_policy_rejects_numeric_string_minimum_duration(self):
        trust = copy.deepcopy(self.trust)
        trust["policy"]["minimum_elapsed_seconds"] = "600"
        with self.assertRaisesRegex(VerificationError, "policy_minimum_elapsed_seconds_invalid"):
            verify(self.bundle, trust)

    def test_policy_cannot_lower_dass_sample_floor(self):
        trust = copy.deepcopy(self.trust)
        trust["policy"]["minimum_samples"] = 14
        with self.assertRaisesRegex(VerificationError, "policy_minimum_samples_below_dass_floor"):
            verify(self.bundle, trust)

    def test_policy_cannot_lower_dass_elapsed_floor(self):
        trust = copy.deepcopy(self.trust)
        trust["policy"]["minimum_elapsed_seconds"] = 599
        with self.assertRaisesRegex(VerificationError, "policy_minimum_elapsed_seconds_below_dass_floor"):
            verify(self.bundle, trust)

    def test_extreme_interval_fails_closed_instead_of_leaking_overflow(self):
        bundle = copy.deepcopy(self.bundle)
        trust = copy.deepcopy(self.trust)
        extreme_interval = 1_000_000_000_000
        trust["policy"]["interval_seconds"] = extreme_interval
        anchor = bundle["metadata"]["anchor_envelope"]
        anchor["interval_seconds"] = extreme_interval
        bundle["metadata"]["anchor_signature"] = signed(
            self.witness_key, ANCHOR_DOMAIN, anchor
        )
        bundle["metadata"]["anchor_sha256"] = hashlib.sha256(
            canonical_json(anchor)
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "policy_interval_seconds_out_of_bounds"
        ):
            verify(bundle, trust)

    def test_shared_golden_vector_matches_python_canonicalization_hash_and_signature(self):
        vector_path = Path(__file__).with_name("dass_golden_vectors.json")
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        canonical = canonical_json(vector["value"])
        self.assertEqual(canonical.decode("utf-8"), vector["canonical_utf8"])
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), vector["sha256"])
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(vector["public_key_base64"], validate=True)
        )
        public_key.verify(
            base64.b64decode(vector["signature_base64"], validate=True),
            base64.b64decode(vector["domain_base64"], validate=True) + canonical,
        )


    def test_success_report_marks_each_stage_pass_and_binds_provenance(self):
        result = verify(self.bundle, self.trust)
        self.assertEqual([item["status"] for item in result["checks"]], ["PASS"] * 5)
        self.assertEqual(result["evidence_sha256"],
                         hashlib.sha256(canonical_json(self.bundle)).hexdigest())
        verifier_path = Path(__file__).parents[1] / "tools" / "dass_offline_verifier.py"
        self.assertEqual(result["verifier_source_sha256"],
                         hashlib.sha256(verifier_path.read_bytes()).hexdigest())
        self.assertFalse(result["authorizes_execution"])

    def test_failure_report_preserves_inconclusive_later_stages(self):
        checks = make_check_report("cryptographic_bindings")
        self.assertEqual([item["status"] for item in checks],
                         ["PASS", "PASS", "FAIL", "INCONCLUSIVE", "INCONCLUSIVE"])

    def test_failure_stage_classification_distinguishes_signature_and_schedule(self):
        self.assertEqual(failed_stage("receipt_row_1_signature_invalid"), "cryptographic_bindings")
        self.assertEqual(failed_stage("row_4_schedule_lateness_failed"), "temporal_qualification")
        self.assertEqual(failed_stage("row_4_chain_mismatch"), "row_and_chain_integrity")
        self.assertEqual(failed_stage("first_sequence_binding_failed"), "row_and_chain_integrity")
        self.assertEqual(failed_stage("evidence_stale_or_future"), "temporal_qualification")
        self.assertEqual(failed_stage("row_1_accepted_at_proximity_failed"), "temporal_qualification")
        self.assertEqual(failed_stage("witness_key_id_missing"), "trust_and_policy")


    def test_failure_stage_classification_covers_real_error_families(self):
        cases = {
            "row_1_receipt_observation_id_mismatch": "cryptographic_bindings",
            "row_1_receipt_digest_mismatch": "cryptographic_bindings",
            "row_1_witness_record_id_mismatch": "cryptographic_bindings",
            "row_2_schedule_lateness_failed": "temporal_qualification",
            "row_2_chain_mismatch": "row_and_chain_integrity",
            "policy_interval_seconds_out_of_bounds": "trust_and_policy",
            "anchor_witness_created_at_timestamp_invalid": "temporal_qualification",
            "anchor_created_after_first_receipt": "temporal_qualification",
            "metadata_snapshot_timestamp_invalid": "temporal_qualification",
            "snapshot_before_last_witness": "temporal_qualification",
            "snapshot_stale_or_future": "temporal_qualification",
        }
        for code, expected in cases.items():
            with self.subTest(code=code):
                self.assertEqual(failed_stage(code), expected)

    def test_all_policy_integer_fields_have_explicit_upper_bounds(self):
        maxima = {
            "interval_seconds": 86_400,
            "max_lateness_seconds": 86_400,
            "max_gap_seconds": 604_800,
            "minimum_samples": 10_000,
            "minimum_elapsed_seconds": 31_536_000,
            "maximum_evidence_age_seconds": 31_536_000,
        }
        for field, maximum in maxima.items():
            trust = copy.deepcopy(self.trust)
            trust["policy"][field] = maximum + 1
            with self.subTest(field=field):
                with self.assertRaisesRegex(
                    VerificationError, f"policy_{field}_out_of_bounds"
                ):
                    verify(self.bundle, trust)


    def test_cli_extreme_policy_emits_structured_failure_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle_path = Path(directory) / "bundle.json"
            trust_path = Path(directory) / "trust.json"
            bundle_path.write_bytes(canonical_json(self.bundle))
            bad_trust = copy.deepcopy(self.trust)
            bad_trust["policy"]["interval_seconds"] = 1_000_000_000_000
            trust_path.write_bytes(canonical_json(bad_trust))
            output = io.StringIO()
            argv = ["dass_offline_verifier", "--bundle", str(bundle_path),
                    "--trust", str(trust_path)]
            with patch.object(sys, "argv", argv), redirect_stdout(output):
                exit_code = verifier_main()
            report_text = output.getvalue()
            report = json.loads(report_text)
            self.assertEqual(exit_code, 1)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["error"], "policy_interval_seconds_out_of_bounds")
            self.assertNotIn("Traceback", report_text)
            self.assertFalse(report["authorizes_execution"])

    def test_cli_accepts_serialized_signed_bundle_bytes_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle_path = Path(directory) / "bundle.json"
            trust_path = Path(directory) / "trust.json"
            serialized_bundle = json.dumps(
                self.bundle, indent=2, ensure_ascii=False
            ).encode("utf-8")
            self.assertNotEqual(serialized_bundle, canonical_json(self.bundle))
            bundle_path.write_bytes(serialized_bundle)
            trust_path.write_bytes(canonical_json(self.trust))
            output = io.StringIO()
            argv = ["dass_offline_verifier", "--bundle", str(bundle_path),
                    "--trust", str(trust_path)]
            with patch.object(sys, "argv", argv), redirect_stdout(output):
                exit_code = verifier_main()
            report = json.loads(output.getvalue())
            self.assertEqual(exit_code, 0)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(bundle_path.read_bytes(), serialized_bundle)
            self.assertEqual(
                report["evidence_sha256"],
                hashlib.sha256(canonical_json(self.bundle)).hexdigest(),
            )
            self.assertFalse(report["authorizes_execution"])

    def test_cli_failure_emits_provenance_and_staged_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle_path = Path(directory) / "bundle.json"
            trust_path = Path(directory) / "trust.json"
            bundle_path.write_bytes(canonical_json(self.bundle))
            bad_trust = copy.deepcopy(self.trust)
            bad_trust["trust_protocol"] = "unsupported"
            trust_path.write_bytes(canonical_json(bad_trust))
            output = io.StringIO()
            argv = ["dass_offline_verifier", "--bundle", str(bundle_path),
                    "--trust", str(trust_path)]
            with patch.object(sys, "argv", argv), redirect_stdout(output):
                exit_code = verifier_main()
            report = json.loads(output.getvalue())
            self.assertEqual(exit_code, 1)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["error"], "trust_protocol_mismatch")
            self.assertEqual([item["status"] for item in report["checks"]],
                             ["PASS", "FAIL", "INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE"])
            self.assertEqual(report["evidence_sha256"],
                             hashlib.sha256(canonical_json(self.bundle)).hexdigest())
            self.assertRegex(report["verifier_source_sha256"], r"^[0-9a-f]{64}$")
            self.assertFalse(report["authorizes_execution"])

    def test_witness_key_is_shared_by_anchor_and_receipts(self):
        trust = copy.deepcopy(self.trust)
        trust["keys"]["witness"] = public_b64(Ed25519PrivateKey.generate())
        with self.assertRaises(VerificationError):
            verify(self.bundle, trust)

    def test_row_id_must_match_signed_receipt_record_id(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["rows"][0]["id"] = "substituted-record"
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "row_1_witness_record_id_mismatch"
        ):
            verify(bundle, self.trust)

    def test_database_acceptance_time_must_be_near_witness_time(self):
        bundle = copy.deepcopy(self.bundle)
        accepted = parse_timestamp(
            bundle["rows"][0]["accepted_at"], "accepted"
        ) + timedelta(seconds=121)
        bundle["rows"][0]["accepted_at"] = accepted.strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        with self.assertRaisesRegex(
            VerificationError, "row_1_accepted_at_proximity_failed"
        ):
            verify(bundle, self.trust)

    def test_fractional_witness_timestamp_is_accepted_and_signed(self):
        bundle = copy.deepcopy(self.bundle)
        row = bundle["rows"][0]
        fractional = row["receipt"]["witness_timestamp"][:-1] + ".500000Z"
        row["receipt"]["witness_timestamp"] = fractional
        row["witness_signature"] = signed(
            self.witness_key, RECEIPT_DOMAIN, row["receipt"]
        )
        row["accepted_at"] = fractional
        bundle["metadata"]["first_witness_timestamp"] = fractional
        bundle["metadata"]["rows_sha256"] = hashlib.sha256(
            canonical_json(bundle["rows"])
        ).hexdigest()
        bundle["signature"] = signed(
            self.export_key, EXPORT_DOMAIN, bundle["metadata"]
        )
        result = verify(bundle, self.trust)
        self.assertEqual(result["status"], "PASS")

    def test_metadata_rejects_fabricated_producer_key_id(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["metadata"]["producer_key_id"] = "not-in-export-contract"
        with self.assertRaisesRegex(
            VerificationError, "metadata_field_set_invalid"
        ):
            verify(bundle, self.trust)

if __name__ == "__main__":
    unittest.main()
