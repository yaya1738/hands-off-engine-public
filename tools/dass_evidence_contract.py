#!/usr/bin/env python3
"""Validate a privacy-minimized DASS measurement summary.

The contract intentionally permits aggregate counts and gate outcomes only.
It rejects raw paths, source snippets, identifiers, credentials, and unknown
fields so private repository details cannot accidentally enter public evidence.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

TOP_LEVEL = {
    "schema_version", "evidence_type", "observed_at", "measurement_status",
    "coverage_percent", "target_coverage_percent", "counts", "gates", "execution_authorized",
    "observation_only",
}
COUNT_FIELDS = {
    "tracked_files", "runtime_files", "support_files", "quarantined_files",
    "unclassified_operational_files", "missing_required_paths",
    "quarantined_imports", "python_parse_errors",
}
GATE_FIELDS = {
    "non_empty_runtime_surface", "no_unclassified_operational_files",
    "no_quarantined_imports", "no_python_parse_errors",
    "all_required_paths_present", "target_coverage_met",
}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def validate_summary(value: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, dict):
        return ["summary must be a JSON object"]
    unknown = sorted(set(value) - TOP_LEVEL)
    missing = sorted(TOP_LEVEL - set(value))
    if unknown:
        errors.append("unknown top-level fields: " + ", ".join(unknown))
    if missing:
        errors.append("missing top-level fields: " + ", ".join(missing))
    if errors:
        return errors

    if not isinstance(value["schema_version"], int) or isinstance(value["schema_version"], bool) or value["schema_version"] != 2:
        errors.append("schema_version must be integer 2")
    if value["evidence_type"] != "dass_measurement_summary":
        errors.append("unsupported evidence_type")
    if not isinstance(value["measurement_status"], str) or value["measurement_status"] not in {"pass", "fail"}:
        errors.append("measurement_status must be pass or fail")
    if value["execution_authorized"] is not False:
        errors.append("execution_authorized must be false")
    if value["observation_only"] is not True:
        errors.append("observation_only must be true")

    try:
        stamp = datetime.fromisoformat(str(value["observed_at"]).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("timezone required")
    except (TypeError, ValueError):
        errors.append("observed_at must be an ISO-8601 timestamp with timezone")

    coverage = value["coverage_percent"]
    if (not isinstance(coverage, (int, float)) or isinstance(coverage, bool)
            or not 0 <= coverage <= 100):
        errors.append("coverage_percent must be between 0 and 100")

    target_coverage = value["target_coverage_percent"]
    if (not isinstance(target_coverage, (int, float)) or isinstance(target_coverage, bool)
            or not 0 < target_coverage <= 100):
        errors.append("target_coverage_percent must be greater than 0 and at most 100")

    counts = value["counts"]
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        if set(counts) != COUNT_FIELDS:
            errors.append("counts must contain exactly the approved aggregate fields")
        for key, count in counts.items():
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                errors.append(f"counts.{key} must be a non-negative integer")

    gates = value["gates"]
    if not isinstance(gates, dict):
        errors.append("gates must be an object")
    else:
        if set(gates) != GATE_FIELDS:
            errors.append("gates must contain exactly the approved gate fields")
        for key, passed in gates.items():
            if not isinstance(passed, bool):
                errors.append(f"gates.{key} must be boolean")

    # Do not compare malformed count values. The validation errors above are
    # sufficient; attempting runtime_files > 0 on a string/list/None would
    # otherwise raise TypeError instead of returning a fail-closed result.
    counts_are_valid = (
        isinstance(counts, dict)
        and set(counts) == COUNT_FIELDS
        and all(
            isinstance(count, int) and not isinstance(count, bool) and count >= 0
            for count in counts.values()
        )
    )
    if counts_are_valid:
        classified_minimum = (
            counts["runtime_files"] + counts["support_files"]
            + counts["quarantined_files"] + counts["unclassified_operational_files"]
        )
        if classified_minimum > counts["tracked_files"]:
            errors.append("aggregate category counts exceed tracked_files")
        expected = {
            "non_empty_runtime_surface": counts["runtime_files"] > 0,
            "no_unclassified_operational_files": counts["unclassified_operational_files"] == 0,
            "no_quarantined_imports": counts["quarantined_imports"] == 0,
            "no_python_parse_errors": counts["python_parse_errors"] == 0,
            "all_required_paths_present": counts["missing_required_paths"] == 0,
        }
        denominator = counts["runtime_files"] + counts["unclassified_operational_files"]
        expected_coverage = round(100.0 * counts["runtime_files"] / denominator, 2) if denominator else 0.0
        if (isinstance(coverage, (int, float)) and not isinstance(coverage, bool)
                and 0 <= coverage <= 100 and coverage != expected_coverage):
            errors.append("coverage_percent contradicts aggregate counts")
        if (isinstance(target_coverage, (int, float)) and not isinstance(target_coverage, bool)
                and 0 < target_coverage <= 100):
            expected["target_coverage_met"] = expected_coverage >= target_coverage
        if isinstance(gates, dict):
            for key, actual in expected.items():
                if gates.get(key) is not actual:
                    errors.append(f"gates.{key} contradicts aggregate counts")
    if isinstance(value["measurement_status"], str) and isinstance(gates, dict):
        all_gates = set(gates) == GATE_FIELDS and all(gates.values())
        if value["measurement_status"] == "pass" and not all_gates:
            errors.append("passing status requires every gate to pass")
    return errors


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", type=Path)
    args = parser.parse_args()
    try:
        value = json.loads(args.summary.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(json.dumps({"valid": False, "errors": [type(exc).__name__]}))
        return 1
    errors = validate_summary(value)
    print(json.dumps({"valid": not errors, "errors": errors}, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
