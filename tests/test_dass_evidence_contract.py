import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.dass_evidence_contract import main, validate_summary


def passing_summary():
    return {
        "schema_version": 2,
        "evidence_type": "dass_measurement_summary",
        "observed_at": "2026-12-14T18:00:00+00:00",
        "measurement_status": "pass",
        "coverage_percent": 100.0,
        "target_coverage_percent": 100.0,
        "counts": {
            "tracked_files": 20,
            "runtime_files": 5,
            "support_files": 10,
            "quarantined_files": 5,
            "unclassified_operational_files": 0,
            "missing_required_paths": 0,
            "quarantined_imports": 0,
            "python_parse_errors": 0,
        },
        "gates": {
            "non_empty_runtime_surface": True,
            "no_unclassified_operational_files": True,
            "no_quarantined_imports": True,
            "no_python_parse_errors": True,
            "all_required_paths_present": True,
            "target_coverage_met": True,
        },
        "execution_authorized": False,
        "observation_only": True,
    }


class EvidenceContractTests(unittest.TestCase):
    def test_valid_minimized_summary_passes(self):
        self.assertEqual(validate_summary(passing_summary()), [])

    def test_aggregate_category_counts_cannot_exceed_tracked_files(self):
        value = passing_summary()
        value["counts"]["tracked_files"] = 19
        self.assertTrue(any("exceed tracked_files" in e for e in validate_summary(value)))

    def test_duplicate_json_keys_are_rejected_by_cli_parser(self):
        from tools.dass_evidence_contract import _reject_duplicate_keys
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            _reject_duplicate_keys([("execution_authorized", False), ("execution_authorized", True)])

    def test_cli_duplicate_json_keys_fail_closed_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "duplicate.json"
            summary.write_text('{"execution_authorized": false, "execution_authorized": true}', encoding="utf-8")
            output = io.StringIO()
            with patch("sys.argv", ["dass_evidence_contract", str(summary)]):
                with contextlib.redirect_stdout(output):
                    result = main()
        self.assertEqual(result, 1)
        self.assertIn('"valid": false', output.getvalue())
        self.assertIn('"ValueError"', output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    def test_raw_paths_are_rejected_as_unknown_fields(self):
        value = passing_summary()
        value["unclassified_paths"] = ["private/internal/path.py"]
        self.assertTrue(any("unknown top-level fields" in e for e in validate_summary(value)))

    def test_nested_identifiers_are_rejected(self):
        value = passing_summary()
        value["counts"]["source_revision"] = "private-sha"
        self.assertTrue(any("exactly the approved aggregate fields" in e for e in validate_summary(value)))

    def test_inconsistent_counts_and_gates_fail(self):
        value = passing_summary()
        value["counts"]["quarantined_imports"] = 1
        self.assertTrue(any("contradicts aggregate counts" in e for e in validate_summary(value)))

    def test_zero_denominator_coverage_is_zero(self):
        value = passing_summary()
        value["measurement_status"] = "fail"
        value["counts"]["runtime_files"] = 0
        value["gates"]["non_empty_runtime_surface"] = False
        value["gates"]["target_coverage_met"] = False
        value["coverage_percent"] = 0.0
        self.assertEqual(validate_summary(value), [])

    def test_failed_summary_coverage_must_match_aggregate_counts(self):
        value = passing_summary()
        value["measurement_status"] = "fail"
        value["counts"]["unclassified_operational_files"] = 5
        value["gates"]["no_unclassified_operational_files"] = False
        value["gates"]["target_coverage_met"] = False
        value["coverage_percent"] = 100.0
        errors = validate_summary(value)
        self.assertTrue(any("coverage_percent contradicts aggregate counts" in e for e in errors))

    def test_coverage_and_target_gate_are_derived_from_aggregate_counts(self):
        value = passing_summary()
        value["target_coverage_percent"] = 90.0
        value["counts"]["unclassified_operational_files"] = 1
        value["gates"]["no_unclassified_operational_files"] = False
        value["gates"]["target_coverage_met"] = True
        value["coverage_percent"] = 100.0
        errors = validate_summary(value)
        self.assertTrue(any("coverage_percent contradicts aggregate counts" in e for e in errors))
        self.assertTrue(any("target_coverage_met contradicts aggregate counts" in e for e in errors))

    def test_passing_status_cannot_have_failed_gate(self):
        value = passing_summary()
        value["gates"]["target_coverage_met"] = False
        self.assertTrue(any("every gate" in e for e in validate_summary(value)))

    def test_authority_fields_are_fail_closed(self):
        value = passing_summary()
        value["execution_authorized"] = True
        self.assertTrue(any("must be false" in e for e in validate_summary(value)))

    def test_malformed_status_type_is_rejected_without_crashing(self):
        value = passing_summary()
        value["measurement_status"] = []
        self.assertTrue(any("measurement_status" in e for e in validate_summary(value)))

    def test_malformed_count_types_are_rejected_without_crashing(self):
        for invalid in (None, "5", [], True, -1, 1.5):
            with self.subTest(value=invalid):
                value = passing_summary()
                value["counts"]["runtime_files"] = invalid
                errors = validate_summary(value)
                self.assertTrue(any("counts.runtime_files" in error for error in errors))

    def test_schema_version_must_be_integer(self):
        value = passing_summary()
        value["schema_version"] = 1.0
        self.assertTrue(any("schema_version" in e for e in validate_summary(value)))

    def test_timestamp_requires_timezone(self):
        value = passing_summary()
        value["observed_at"] = "2026-12-14T18:00:00"
        self.assertTrue(any("timezone" in e for e in validate_summary(value)))

    def test_unknown_nested_count_is_rejected(self):
        value = passing_summary()
        value["counts"]["email"] = 1
        self.assertTrue(any("exactly the approved aggregate fields" in e for e in validate_summary(value)))


if __name__ == "__main__":
    unittest.main()
