#!/usr/bin/env python3
"""Offline, non-authorizing verifier for DASS witness export v1 bundles.

Trust configuration is supplied separately from the bundle. No network access,
credential discovery, or execution authorization is performed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

EXPORT_PROTOCOL = "hands-off-engine.dass-witness.export.v1"
TRUST_PROTOCOL = "hands-off-engine.dass-witness.trust.v1"
ANCHOR_PROTOCOL = "hands-off-engine.dass-witness.schedule-anchor.v2"
HEARTBEAT_PROTOCOL = "hands-off-engine.dass-witness.heartbeat.v2"
EXPORT_DOMAIN = b"hands-off-engine:dass-witness:export:v1\n"
ANCHOR_DOMAIN = b"hands-off-engine:dass-witness:schedule-anchor:v2\n"
PRODUCER_DOMAIN = b"hands-off-engine:dass-witness:producer:v2\n"
RECEIPT_DOMAIN = b"hands-off-engine:dass-witness:receipt:v2\n"
MAX_SAFE_INTEGER = 2**53 - 1
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_ROWS = 10_000
MAX_INTERVAL_SECONDS = 86_400
MAX_LATENESS_SECONDS = 86_400
MAX_GAP_SECONDS = 604_800
MAX_MINIMUM_ELAPSED_SECONDS = 31_536_000
MAX_EVIDENCE_AGE_SECONDS = 31_536_000
MIN_DASS_SAMPLES = 15
MIN_DASS_ELAPSED_SECONDS = 600
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")


class VerificationError(Exception):
    pass


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise VerificationError("non_finite_number")


def _validate_domain(value: Any) -> None:
    # Iterative traversal ensures adversarial nesting cannot exhaust Python's
    # call stack before the parser's explicit depth/node limits are applied.
    stack = [value]
    nodes = 0
    while stack:
        item = stack.pop()
        nodes += 1
        if nodes > 200_000:
            raise VerificationError("json_structure_limit_exceeded")
        if item is None or isinstance(item, (str, bool)):
            if isinstance(item, str):
                try:
                    item.encode("utf-8", "strict")
                except UnicodeError as exc:
                    raise VerificationError("invalid_unicode_scalar") from exc
            continue
        if isinstance(item, int) and not isinstance(item, bool):
            if abs(item) > MAX_SAFE_INTEGER:
                raise VerificationError("unsafe_integer")
            continue
        if isinstance(item, float):
            raise VerificationError("non_integer_number")
        if isinstance(item, list):
            stack.extend(item)
            continue
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
            continue
        raise VerificationError("unsupported_json_value")


def parse_json_bytes(raw: bytes, limit: int) -> Any:
    if len(raw) > limit:
        raise VerificationError("input_too_large")
    try:
        text = raw.decode("utf-8", "strict")
        value = json.loads(
            text,
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
        )
    except VerificationError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise VerificationError("invalid_json_or_utf8") from exc
    _validate_domain(value)
    stack = [(value, 0)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if depth > 64 or nodes > 200_000:
            raise VerificationError("json_structure_limit_exceeded")
        if isinstance(item, dict):
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, depth + 1) for v in item)
    return value


def canonical_json(value: Any) -> bytes:
    _validate_domain(value)
    # Matches JSON.stringify for the protocol's restricted integer-only JSON domain.
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_key(value: Any, label: str) -> bytes:
    if not isinstance(value, str):
        raise VerificationError(f"{label}_key_missing")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise VerificationError(f"{label}_key_invalid_base64") from exc
    if len(raw) != 32:
        raise VerificationError(f"{label}_key_invalid_length")
    return raw


def decode_signature(value: Any, label: str) -> bytes:
    if not isinstance(value, str):
        raise VerificationError(f"{label}_signature_missing")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise VerificationError(f"{label}_signature_invalid_base64") from exc
    if len(raw) != 64:
        raise VerificationError(f"{label}_signature_invalid_length")
    return raw


def verify_signature(public_key_b64: Any, signature_b64: Any, message: bytes, label: str) -> None:
    key = Ed25519PublicKey.from_public_bytes(decode_key(public_key_b64, label))
    signature = decode_signature(signature_b64, label)
    try:
        key.verify(signature, message)
    except InvalidSignature as exc:
        raise VerificationError(f"{label}_signature_invalid") from exc


def parse_timestamp(value: Any, label: str, *, allow_fraction: bool = False, allow_offset: bool = False) -> datetime:
    zone = r"(?:Z|[+-][0-9]{2}:[0-9]{2})" if allow_offset else "Z"
    fraction = r"(?:\.[0-9]{1,6})?" if allow_fraction else ""
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}" + fraction + zone
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise VerificationError(f"{label}_timestamp_invalid")
    try:
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        return datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise VerificationError(f"{label}_timestamp_invalid") from exc


def require(condition: bool, code: str) -> None:
    if not condition:
        raise VerificationError(code)


def require_integer(value: Any, code: str) -> None:
    # bool is a subclass of int in Python; protocol counters must be JSON integers.
    require(type(value) is int, code)


CHECK_STAGES = (
    "input_hygiene",
    "trust_and_policy",
    "cryptographic_bindings",
    "row_and_chain_integrity",
    "temporal_qualification",
)


def failed_stage(code: str) -> str:
    if re.match(r"row_[0-9]+_receipt_", code) or code.startswith("metadata_anchor_") or code.endswith("_witness_record_id_mismatch"):
        return "cryptographic_bindings"
    if code in ("input_too_large", "invalid_json_or_utf8", "duplicate_json_key",
                "non_finite_number", "non_integer_number", "unsafe_integer",
                "invalid_unicode_scalar", "json_structure_limit_exceeded"):
        return "input_hygiene"
    if code.startswith(("trust_", "policy_", "runtime_id_pin_", "source_revision_pin_")) or code in (
        "runtime_id_not_pinned", "source_revision_not_pinned", "policy_id_mismatch",
        "cadence_mismatch", "lateness_policy_mismatch", "witness_key_id_missing",
    ):
        return "trust_and_policy"
    if code.endswith("_accepted_at_proximity_failed") or "schedule_lateness" in code or code.startswith(("schedule_", "witness_gap_", "minimum_", "evidence_", "anchor_witness_created_at_", "metadata_snapshot_", "anchor_created_", "snapshot_")):
        return "temporal_qualification"
    if code.startswith(("export_", "anchor_", "producer_row_", "receipt_row_")) or code in (
        "rows_digest_mismatch", "anchor_digest_mismatch",
        "export_key_id_mismatch", "witness_key_id_mismatch",
    ):
        return "cryptographic_bindings"
    if code.startswith("row_") or code in (
        "sample_count_mismatch", "first_sequence_invalid", "last_sequence_invalid",
        "first_sequence_policy_mismatch", "first_sequence_binding_failed",
        "last_sequence_binding_failed", "head_digest_mismatch",
        "first_witness_timestamp_mismatch", "last_witness_timestamp_mismatch",
    ):
        return "row_and_chain_integrity"
    return "input_hygiene"

def make_check_report(failed: str | None = None) -> list[dict[str, str]]:
    if failed is None:
        return [{"name": name, "status": "PASS"} for name in CHECK_STAGES]
    failed_index = CHECK_STAGES.index(failed)
    return [
        {"name": name, "status": (
            "PASS" if index < failed_index else
            "FAIL" if index == failed_index else
            "INCONCLUSIVE"
        )}
        for index, name in enumerate(CHECK_STAGES)
    ]


def report_provenance(bundle: Any) -> dict[str, str]:
    evidence_digest = hashlib.sha256(canonical_json(bundle)).hexdigest()
    verifier_digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return {
        "evidence_sha256": evidence_digest,
        "verifier_source_sha256": verifier_digest,
    }


def verify(bundle: Any, trust: Any) -> dict[str, Any]:
    require(isinstance(bundle, dict), "bundle_not_object")
    require(isinstance(trust, dict), "trust_not_object")
    require(set(bundle) == {"metadata", "rows", "signature"}, "bundle_field_set_invalid")
    metadata = bundle.get("metadata")
    rows = bundle.get("rows")
    signature = bundle.get("signature")
    require(isinstance(metadata, dict), "metadata_missing")
    expected_metadata = {"export_protocol", "export_id", "export_key_id", "anchor_id", "anchor_envelope", "anchor_signature", "anchor_key_id", "anchor_sha256", "snapshot_id", "snapshot_at", "runtime_id", "observation_id", "policy_id", "schedule_anchor", "sample_count", "first_sequence", "last_sequence", "first_witness_timestamp", "last_witness_timestamp", "head_sample_sha256", "rows_sha256"}
    require(set(metadata) == expected_metadata, "metadata_field_set_invalid")
    require(isinstance(rows, list), "rows_missing")
    require(0 < len(rows) <= MAX_ROWS, "row_count_out_of_bounds")
    require(metadata.get("export_protocol") == EXPORT_PROTOCOL, "export_protocol_mismatch")

    require(trust.get("trust_protocol") == TRUST_PROTOCOL, "trust_protocol_mismatch")
    keys = trust.get("keys")
    policy = trust.get("policy")
    require(isinstance(keys, dict) and isinstance(policy, dict), "trust_config_invalid")
    integer_policy_fields = (
        "interval_seconds", "max_lateness_seconds", "max_gap_seconds",
        "minimum_samples", "minimum_elapsed_seconds",
        "maximum_evidence_age_seconds",
    )
    policy_maxima = {
        "interval_seconds": MAX_INTERVAL_SECONDS,
        "max_lateness_seconds": MAX_LATENESS_SECONDS,
        "max_gap_seconds": MAX_GAP_SECONDS,
        "minimum_samples": MAX_ROWS,
        "minimum_elapsed_seconds": MAX_MINIMUM_ELAPSED_SECONDS,
        "maximum_evidence_age_seconds": MAX_EVIDENCE_AGE_SECONDS,
    }
    for field in integer_policy_fields:
        value = policy.get(field)
        require(type(value) is int, f"policy_{field}_invalid")
        require(value >= 0, f"policy_{field}_negative")
        require(value <= policy_maxima[field], f"policy_{field}_out_of_bounds")
    require(policy["interval_seconds"] > 0, "policy_interval_seconds_invalid")
    require(policy["max_gap_seconds"] > 0, "policy_max_gap_seconds_invalid")
    require(policy["minimum_samples"] > 0, "policy_minimum_samples_invalid")
    require(policy["minimum_samples"] >= MIN_DASS_SAMPLES, "policy_minimum_samples_below_dass_floor")
    require(policy["minimum_elapsed_seconds"] >= MIN_DASS_ELAPSED_SECONDS, "policy_minimum_elapsed_seconds_below_dass_floor")
    require(policy["maximum_evidence_age_seconds"] > 0, "policy_maximum_evidence_age_seconds_invalid")
    require(type(policy.get("first_sequence", 1)) is int and policy.get("first_sequence", 1) == 1, "policy_first_sequence_invalid")
    require(
        isinstance(trust.get("runtime_id"), str) and HEX32.fullmatch(trust["runtime_id"]) is not None,
        "runtime_id_pin_invalid",
    )
    require(
        isinstance(trust.get("source_revision"), str) and HEX40.fullmatch(trust["source_revision"]) is not None,
        "source_revision_pin_invalid",
    )
    export_key_id = metadata.get("export_key_id")
    witness_key_id = metadata.get("anchor_key_id")
    require(isinstance(export_key_id, str) and export_key_id.strip(), "export_key_id_missing")
    require(isinstance(witness_key_id, str) and witness_key_id.strip(), "witness_key_id_missing")
    require(isinstance(trust.get("export_key_id"), str) and trust["export_key_id"].strip(), "trust_export_key_id_missing")
    require(isinstance(trust.get("witness_key_id"), str) and trust["witness_key_id"].strip(), "trust_witness_key_id_missing")
    require(isinstance(policy.get("policy_id"), str) and policy["policy_id"].strip(), "policy_id_missing")
    require(export_key_id == trust.get("export_key_id"), "export_key_id_mismatch")
    require(witness_key_id == trust.get("witness_key_id"), "witness_key_id_mismatch")
    export_key = keys.get("export")
    witness_key = keys.get("witness")
    producer_key = keys.get("producer")
    require(all(isinstance(v, str) for v in (export_key, witness_key, producer_key)), "trust_keys_missing")
    decoded_public_keys = [decode_key(export_key, "export"), decode_key(witness_key, "witness"), decode_key(producer_key, "producer")]
    require(len(set(decoded_public_keys)) == 3, "trust_public_key_reuse")

    verify_signature(
        export_key, signature, EXPORT_DOMAIN + canonical_json(metadata), "export"
    )
    require(metadata.get("rows_sha256") == sha256_hex(canonical_json(rows)), "rows_digest_mismatch")
    anchor = metadata.get("anchor_envelope")
    require(isinstance(anchor, dict), "anchor_missing")
    require(metadata.get("anchor_sha256") == sha256_hex(canonical_json(anchor)), "anchor_digest_mismatch")
    verify_signature(
        witness_key, metadata.get("anchor_signature"),
        ANCHOR_DOMAIN + canonical_json(anchor), "anchor"
    )
    require(anchor.get("protocol") == ANCHOR_PROTOCOL, "anchor_protocol_mismatch")
    require_integer(anchor.get("guard_generation"), "anchor_guard_generation_invalid")
    require(anchor.get("guard_generation") >= 0, "anchor_guard_generation_negative")
    require(anchor.get("witness_key_id") == witness_key_id, "anchor_signing_key_id_mismatch")
    require(
        isinstance(anchor.get("run_id"), str)
        and re.fullmatch(r"[1-9][0-9]*", anchor["run_id"]) is not None,
        "anchor_run_id_invalid",
    )

    require(set(anchor) == {"protocol", "anchor_id", "runtime_id", "observation_id", "policy_id", "run_id", "source_revision", "guard_generation", "schedule_anchor", "interval_seconds", "max_lateness_seconds", "witness_created_at", "witness_key_id"}, "anchor_field_set_invalid")
    anchor_created_at = parse_timestamp(anchor.get("witness_created_at"), "anchor_witness_created_at")
    snapshot_at = parse_timestamp(metadata.get("snapshot_at"), "metadata_snapshot")
    binding_fields = ("anchor_id", "runtime_id", "observation_id", "policy_id", "schedule_anchor")
    for field in binding_fields:
        require(metadata.get(field) == anchor.get(field), f"metadata_anchor_{field}_mismatch")
    require(metadata.get("runtime_id") == trust.get("runtime_id"), "runtime_id_not_pinned")
    require(anchor.get("source_revision") == trust.get("source_revision"), "source_revision_not_pinned")
    require(metadata.get("policy_id") == policy.get("policy_id"), "policy_id_mismatch")
    require(anchor.get("interval_seconds") == policy.get("interval_seconds"), "cadence_mismatch")
    require(anchor.get("max_lateness_seconds") == policy.get("max_lateness_seconds"), "lateness_policy_mismatch")

    require_integer(metadata.get("sample_count"), "sample_count_invalid")
    require_integer(metadata.get("first_sequence"), "first_sequence_invalid")
    require_integer(metadata.get("last_sequence"), "last_sequence_invalid")
    require(metadata.get("sample_count") == len(rows), "sample_count_mismatch")
    require(metadata.get("first_sequence") == 1, "first_sequence_invalid")
    require(metadata.get("last_sequence") == len(rows), "last_sequence_invalid")
    require(metadata.get("first_sequence") == policy.get("first_sequence", 1), "first_sequence_policy_mismatch")

    previous = "0" * 64
    receipt_times: list[datetime] = []
    accepted_times: list[datetime] = []
    schedule_start = parse_timestamp(metadata.get("schedule_anchor"), "schedule_anchor")
    interval = policy["interval_seconds"]
    max_lateness = policy["max_lateness_seconds"]
    for index, row in enumerate(rows, start=1):
        require(isinstance(row, dict), f"row_{index}_not_object")
        require(set(row) == {"id", "runtime_id", "sequence", "sample_id", "sample_sha256", "previous_sample_sha256", "payload", "producer_signature", "receipt", "witness_signature", "accepted_at", "observation_id", "policy_id", "schedule_anchor", "anchor_id"}, f"row_{index}_field_set_invalid")
        payload = row.get("payload")
        receipt = row.get("receipt")
        require(isinstance(payload, dict) and isinstance(receipt, dict), f"row_{index}_shape_invalid")
        require(set(payload) == {"protocol", "runtime_id", "sequence", "guard_generation", "run_id", "source_revision", "sample_id", "previous_sample_sha256", "producer_timestamp", "observation_id", "policy_id", "schedule_anchor", "anchor_id"}, f"row_{index}_payload_field_set_invalid")
        require(set(receipt) == {"accepted", "sequence", "sample_sha256", "sample_id", "runtime_id", "witness_record_id", "observation_id", "policy_id", "schedule_anchor", "anchor_id", "witness_timestamp"}, f"row_{index}_receipt_field_set_invalid")
        require_integer(row.get("sequence"), f"row_{index}_sequence_invalid")
        require_integer(payload.get("sequence"), f"row_{index}_payload_sequence_invalid")
        require_integer(payload.get("guard_generation"), f"row_{index}_payload_guard_generation_invalid")
        require(payload.get("guard_generation") >= 0, f"row_{index}_payload_guard_generation_negative")
        require(row.get("sequence") == index and payload.get("sequence") == index, f"row_{index}_sequence_invalid")
        for field in ("runtime_id", "anchor_id", "observation_id", "policy_id", "schedule_anchor"):
            require(row.get(field) == metadata.get(field), f"row_{index}_{field}_mismatch")
        for field in ("runtime_id", "anchor_id"):
            require(payload.get(field) == metadata.get(field), f"row_{index}_payload_{field}_mismatch")
            require(receipt.get(field) == metadata.get(field), f"row_{index}_receipt_{field}_mismatch")
        require(payload.get("protocol") == HEARTBEAT_PROTOCOL, f"row_{index}_protocol_mismatch")
        require(payload.get("policy_id") == metadata.get("policy_id"), f"row_{index}_policy_mismatch")
        require(payload.get("observation_id") == metadata.get("observation_id"), f"row_{index}_observation_mismatch")
        require(payload.get("run_id") == anchor.get("run_id"), f"row_{index}_run_mismatch")
        require(payload.get("source_revision") == anchor.get("source_revision"), f"row_{index}_revision_mismatch")
        require(payload.get("guard_generation") == anchor.get("guard_generation"), f"row_{index}_generation_mismatch")
        require(payload.get("schedule_anchor") == metadata.get("schedule_anchor"), f"row_{index}_schedule_mismatch")
        require(payload.get("sample_id") == str(anchor.get("run_id")) + ":" + str(metadata.get("runtime_id")) + ":" + str(index), f"row_{index}_sample_id_invalid")
        require(payload.get("previous_sample_sha256") == previous, f"row_{index}_chain_mismatch")
        sample_digest = sha256_hex(canonical_json(payload))
        require(row.get("sample_sha256") == sample_digest, f"row_{index}_sample_digest_mismatch")
        verify_signature(
            producer_key, row.get("producer_signature"),
            PRODUCER_DOMAIN + canonical_json(payload), f"producer_row_{index}"
        )
        require(receipt.get("accepted") is True, f"row_{index}_receipt_not_accepted")
        require(row.get("id") == receipt.get("witness_record_id"), f"row_{index}_witness_record_id_mismatch")
        for field, expected in (
            ("policy_id", metadata.get("policy_id")),
            ("observation_id", metadata.get("observation_id")),
            ("anchor_id", metadata.get("anchor_id")),
            ("runtime_id", metadata.get("runtime_id")),
            ("schedule_anchor", metadata.get("schedule_anchor")),
        ):
            require(receipt.get(field) == expected, f"row_{index}_receipt_{field}_mismatch")
        require(receipt.get("sample_sha256") == sample_digest, f"row_{index}_receipt_digest_mismatch")
        require(receipt.get("sample_id") == payload.get("sample_id"), f"row_{index}_receipt_sample_mismatch")
        require_integer(receipt.get("sequence"), f"row_{index}_receipt_sequence_invalid")
        require(receipt.get("sequence") == index, f"row_{index}_receipt_sequence_mismatch")
        verify_signature(
            witness_key, row.get("witness_signature"),
            RECEIPT_DOMAIN + canonical_json(receipt), f"receipt_row_{index}"
        )
        witnessed_at = parse_timestamp(receipt.get("witness_timestamp"), f"row_{index}_witness", allow_fraction=True)
        accepted_at = parse_timestamp(row.get("accepted_at"), f"row_{index}_accepted_at", allow_fraction=True, allow_offset=True)
        require(abs((accepted_at - witnessed_at).total_seconds()) <= 120, f"row_{index}_accepted_at_proximity_failed")
        accepted_times.append(accepted_at)
        require(row.get("sample_id") == payload.get("sample_id"), f"row_{index}_sample_id_mismatch")
        require(row.get("previous_sample_sha256") == previous, f"row_{index}_previous_digest_mismatch")
        try:
            expected_at = schedule_start + timedelta(seconds=interval * index)
        except OverflowError as exc:
            raise VerificationError("schedule_expected_timestamp_out_of_range") from exc
        lateness = (witnessed_at - expected_at).total_seconds()
        require(0 <= lateness <= max_lateness, f"row_{index}_schedule_lateness_failed")
        receipt_times.append(witnessed_at)
        previous = sample_digest

    require(metadata.get("head_sample_sha256") == previous, "head_digest_mismatch")
    require(metadata.get("first_witness_timestamp") == rows[0]["receipt"].get("witness_timestamp"), "first_witness_timestamp_mismatch")
    require(metadata.get("last_witness_timestamp") == rows[-1]["receipt"].get("witness_timestamp"), "last_witness_timestamp_mismatch")
    gaps = [(b - a).total_seconds() for a, b in zip(receipt_times, receipt_times[1:])]
    max_gap = policy["max_gap_seconds"]
    require(all(0 < gap <= max_gap for gap in gaps), "witness_gap_policy_failed")
    elapsed = (receipt_times[-1] - receipt_times[0]).total_seconds()
    require(len(rows) >= policy["minimum_samples"], "minimum_sample_count_not_met")
    require(elapsed >= policy["minimum_elapsed_seconds"], "minimum_elapsed_duration_not_met")
    now = datetime.now(timezone.utc)
    require(anchor_created_at < receipt_times[0], "anchor_created_after_first_receipt")
    require(snapshot_at >= receipt_times[-1], "snapshot_before_last_witness")
    require(snapshot_at >= max(accepted_times), "snapshot_before_last_accepted_at")
    freshness = policy["maximum_evidence_age_seconds"]
    require(-120 <= (now - snapshot_at).total_seconds() <= freshness, "snapshot_stale_or_future")
    require(0 <= (now - receipt_times[-1]).total_seconds() <= freshness, "evidence_stale_or_future")
    require(metadata.get("first_sequence") == rows[0].get("sequence"), "first_sequence_binding_failed")
    require(metadata.get("last_sequence") == rows[-1].get("sequence"), "last_sequence_binding_failed")

    return {
        "status": "PASS",
        "checks": make_check_report(),
        **report_provenance(bundle),
        "authorizes_execution": False,
        "export_id": metadata.get("export_id"),
        "runtime_id": metadata.get("runtime_id"),
        "sample_count": len(rows),
        "elapsed_seconds": elapsed,
        "maximum_gap_seconds": max(gaps, default=0),
        "rows_sha256": metadata.get("rows_sha256"),
        "verifier": "dass-offline-verifier/0.1.0",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--trust", required=True, type=Path)
    args = parser.parse_args()
    bundle = None
    try:
        bundle = parse_json_bytes(args.bundle.read_bytes(), MAX_BUNDLE_BYTES)
        trust = parse_json_bytes(args.trust.read_bytes(), 64 * 1024)
        report = verify(bundle, trust)
    except (OSError, VerificationError, ValueError, TypeError) as exc:
        code = str(exc) if isinstance(exc, VerificationError) else "input_hygiene"
        stage = failed_stage(code)
        report = {
            "status": "FAIL",
            "checks": make_check_report(stage),
            **(report_provenance(bundle) if bundle is not None else {}),
            "authorizes_execution": False,
            "error": code,
        }
        print(json.dumps(report, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
