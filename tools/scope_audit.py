#!/usr/bin/env python3
"""Portable, fail-closed audit of an explicitly declared runtime boundary.

This tool contains no project-specific paths, credentials, runtime configuration,
or execution capabilities. It reads a caller-supplied JSON scope and a local
source tree, then emits a deterministic JSON report.
"""
from __future__ import annotations

import argparse
import ast
import json
import subprocess
from pathlib import Path
from typing import Iterable

OPERATIONAL_SUFFIXES = (".py", ".sh", ".service", ".yml", ".yaml")
LIST_FIELDS = ("active_roots", "quarantined_roots", "support_roots", "required_paths")


def validate_scope(scope: dict) -> None:
    """Reject malformed scope documents before measuring anything."""
    if not isinstance(scope, dict):
        raise ValueError("scope must be a JSON object")
    for field in LIST_FIELDS:
        values = scope.get(field, [])
        if not isinstance(values, list) or not all(
            isinstance(item, str) and item and not item.startswith("/")
            and ".." not in Path(item).parts
            for item in values
        ):
            raise ValueError(f"{field} must contain safe, non-empty relative paths")
    target = scope.get("target_percent", 100)
    if not isinstance(target, (int, float)) or isinstance(target, bool) or not 0 < target <= 100:
        raise ValueError("target_percent must be greater than 0 and at most 100")


def matches(path: str, root: str) -> bool:
    """Match an exact file or a directory explicitly ending in slash."""
    return path.startswith(root) if root.endswith("/") else path == root


def classify(path: str, scope: dict) -> str:
    """Apply explicit precedence: active, support, quarantined, unclassified."""
    if any(matches(path, item) for item in scope.get("active_roots", [])):
        return "active"
    if any(matches(path, item) for item in scope.get("support_roots", [])):
        return "support"
    if any(matches(path, item) for item in scope.get("quarantined_roots", [])):
        return "quarantined"
    return "unclassified"


def _module_prefix(path: str) -> str:
    value = path.rstrip("/")
    if value.endswith("/__init__.py"):
        value = value[:-12]
    elif value.endswith(".py"):
        value = value[:-3]
    return value.replace("/", ".")


def _is_quarantined_import(module: str, roots: Iterable[str]) -> bool:
    for root in roots:
        prefix = _module_prefix(root)
        if root.endswith("/"):
            if module == prefix or module.startswith(prefix + "."):
                return True
        elif module == prefix or module.startswith(prefix + "."):
            return True
    return False


def _inside_root(root: Path, candidate: Path) -> Path:
    """Resolve a candidate and reject symlinks that escape the audited tree."""
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("resolved path escapes audited root") from exc
    return resolved




def _required_path_missing(root: Path, relative_path: str) -> bool:
    """Treat missing, broken, looping, or escaping required paths as absent."""
    try:
        _inside_root(root, root / relative_path)
    except (OSError, ValueError, RuntimeError):
        return True
    return False

def _imports(root: Path, relative_path: str) -> tuple[list[str], str | None]:
    try:
        source_path = _inside_root(root, root / relative_path)
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError, ValueError, RuntimeError) as exc:
        return [], f"{relative_path}: {type(exc).__name__}: {exc}"

    found: list[str] = []
    source = Path(relative_path)
    package_parts = list(source.parent.parts)
    if source.name == "__init__.py":
        package_parts = list(source.parent.parts)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                keep = len(package_parts) - (node.level - 1)
                if keep < 0:
                    return found, (
                        f"{relative_path}: ValueError: relative import exceeds package root"
                    )
                base_parts = package_parts[:keep]
            else:
                base_parts = []

            if node.module:
                module_parts = base_parts + node.module.split(".")
                module_name = ".".join(module_parts)
                if module_name:
                    found.append(module_name)
            else:
                module_parts = base_parts

            for alias in node.names:
                if alias.name == "*":
                    continue
                candidate_parts = module_parts + [alias.name]
                candidate = ".".join(candidate_parts)
                module_file = root.joinpath(*candidate_parts).with_suffix(".py")
                package_file = root.joinpath(*candidate_parts, "__init__.py")
                if module_file.is_file() or package_file.is_file():
                    found.append(candidate)
    return found, None


def measure(root: Path, scope: dict, paths: Iterable[str]) -> dict:
    """Measure a supplied path snapshot without modifying the source tree."""
    validate_scope(scope)
    root = root.resolve()
    tracked = sorted(set(paths))
    classes = {path: classify(path, scope) for path in tracked}
    active = [path for path, kind in classes.items() if kind == "active"]
    quarantined = [path for path, kind in classes.items() if kind == "quarantined"]
    support = [path for path, kind in classes.items() if kind == "support"]
    unclassified = [path for path, kind in classes.items() if kind == "unclassified"]
    operational_unknown = [
        path for path in unclassified if path.lower().endswith(OPERATIONAL_SUFFIXES)
    ]
    missing = [path for path in scope.get("required_paths", []) if _required_path_missing(root, path)]
    import_hits: list[str] = []
    parse_errors: list[str] = []
    for path in active:
        if path.endswith(".py"):
            imports, error = _imports(root, path)
            if error:
                parse_errors.append(error)
            import_hits.extend(
                f"{path}: {module}" for module in imports
                if _is_quarantined_import(module, scope.get("quarantined_roots", []))
            )
    denominator = len(active) + len(operational_unknown)
    coverage = 100.0 * len(active) / denominator if denominator else 0.0
    target = float(scope.get("target_percent", 100))
    passed = bool(active) and not (
        operational_unknown or missing or import_hits or parse_errors
    ) and coverage >= target
    return {
        "status": "pass" if passed else "fail",
        "tracked_paths": len(tracked),
        "active_paths": len(active),
        "support_paths": len(support),
        "quarantined_paths": len(quarantined),
        "unclassified_paths": unclassified,
        "operational_unclassified_paths": operational_unknown,
        "missing_required_paths": missing,
        "quarantined_imports": sorted(import_hits),
        "parse_errors": sorted(parse_errors),
        "coverage_percent": round(coverage, 2),
        "target_percent": target,
    }


def tracked_paths(root: Path) -> list[str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    return sorted(item.decode("utf-8") for item in raw.split(b"\0") if item)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--scope", type=Path, required=True)
    args = parser.parse_args()
    try:
        scope = json.loads(args.scope.read_text(encoding="utf-8"))
        report = measure(args.root, scope, tracked_paths(args.root))
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"status": "fail", "error": f"{type(exc).__name__}: {exc}"}, indent=2))
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
