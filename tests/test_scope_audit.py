import tempfile
import unittest
from pathlib import Path

from tools.scope_audit import classify, measure, validate_scope


def sample_scope(**updates):
    value = {
        "active_roots": ["service.py", "service/"],
        "support_roots": ["tests/", "docs/"],
        "quarantined_roots": ["legacy/"],
        "required_paths": ["service.py"],
        "target_percent": 100,
    }
    value.update(updates)
    return value


class ScopeAuditTests(unittest.TestCase):
    def test_explicit_classification_and_precedence(self):
        scope = sample_scope(active_roots=["service.py", "tests/contract.py"])
        self.assertEqual(classify("service.py", scope), "active")
        self.assertEqual(classify("tests/contract.py", scope), "active")
        self.assertEqual(classify("tests/test_service.py", scope), "support")
        self.assertEqual(classify("legacy/old.py", scope), "quarantined")
        self.assertEqual(classify("unknown/worker.py", scope), "unclassified")

    def test_unclassified_operational_path_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text("pass\n", encoding="utf-8")
            result = measure(root, sample_scope(), ["service.py", "unknown/job.yml"])
            self.assertEqual(result["operational_unclassified_paths"], ["unknown/job.yml"])
            self.assertEqual(result["coverage_percent"], 50.0)
            self.assertEqual(result["status"], "fail")

    def test_quarantined_import_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text(
                "from legacy.worker import run\n", encoding="utf-8"
            )
            result = measure(root, sample_scope(), ["service.py"])
            self.assertEqual(result["quarantined_imports"], ["service.py: legacy.worker"])
            self.assertEqual(result["status"], "fail")

    def test_relative_import_into_quarantined_package_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "service"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="utf-8")
            (package / "main.py").write_text(
                "from . import legacy_worker\n", encoding="utf-8"
            )
            (package / "legacy_worker.py").write_text("pass\n", encoding="utf-8")
            scope = sample_scope(
                active_roots=["service/main.py"],
                quarantined_roots=["service/legacy_worker.py"],
                required_paths=["service/main.py"],
            )
            result = measure(root, scope, ["service/main.py", "service/legacy_worker.py"])
            self.assertEqual(
                result["quarantined_imports"],
                ["service/main.py: service.legacy_worker"],
            )
            self.assertEqual(result["status"], "fail")

    def test_relative_import_above_package_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text(
                "from ..outside import run\n", encoding="utf-8"
            )
            result = measure(root, sample_scope(), ["service.py"])
            self.assertEqual(len(result["parse_errors"]), 1)
            self.assertIn("exceeds package root", result["parse_errors"][0])
            self.assertEqual(result["status"], "fail")

    def test_active_python_symlink_cannot_escape_audited_root(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            secret = Path(outside) / "outside.py"
            secret.write_text("from legacy.worker import run\n", encoding="utf-8")
            (root / "service.py").symlink_to(secret)
            result = measure(root, sample_scope(), ["service.py"])
            self.assertEqual(len(result["parse_errors"]), 1)
            self.assertIn("escapes audited root", result["parse_errors"][0])
            self.assertEqual(result["status"], "fail")

    def test_missing_required_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text("pass\n", encoding="utf-8")
            scope = sample_scope(required_paths=["service.py", "service.yml"])
            result = measure(root, scope, ["service.py"])
            self.assertEqual(result["missing_required_paths"], ["service.yml"])
            self.assertEqual(result["status"], "fail")

    def test_required_path_symlink_cannot_escape_audited_root(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            external = Path(outside) / "required.yml"
            external.write_text("external\n", encoding="utf-8")
            (root / "service.py").write_text("pass\n", encoding="utf-8")
            (root / "required.yml").symlink_to(external)
            scope = sample_scope(required_paths=["service.py", "required.yml"])
            result = measure(root, scope, ["service.py", "required.yml"])
            self.assertEqual(result["missing_required_paths"], ["required.yml"])
            self.assertEqual(result["status"], "fail")
            self.assertNotIn(str(outside), repr(result))

    def test_clean_complete_surface_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text("def run():\n    return True\n", encoding="utf-8")
            (root / "legacy").mkdir()
            (root / "legacy" / "old.py").write_text("pass\n", encoding="utf-8")
            result = measure(
                root, sample_scope(),
                ["service.py", "legacy/old.py", "tests/test_service.py", "README.md"],
            )
            self.assertEqual(result["coverage_percent"], 100.0)
            self.assertEqual(result["status"], "pass")

    def test_python_syntax_error_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text("def broken(:\n", encoding="utf-8")
            result = measure(root, sample_scope(), ["service.py"])
            self.assertEqual(len(result["parse_errors"]), 1)
            self.assertEqual(result["status"], "fail")

    def test_scope_rejects_absolute_and_parent_paths(self):
        with self.assertRaises(ValueError):
            validate_scope(sample_scope(active_roots=["/etc"]))
        with self.assertRaises(ValueError):
            validate_scope(sample_scope(active_roots=["../outside"]))

    def test_scope_rejects_invalid_coverage_target(self):
        with self.assertRaises(ValueError):
            validate_scope(sample_scope(target_percent=101))


if __name__ == "__main__":
    unittest.main()
