"""Tamper-evident, append-only operational evidence ledger (stdlib only).

This module stores sanitized observations, never credentials or execution authority.
It is deliberately local-file based; deployment/authentication are separate gates.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
STATUSES = {"observed", "unknown", "unavailable", "stale", "error", "conflict"}
CONFIDENCE = {"high", "medium", "low", "unverified"}
SOURCE_KINDS = {"api", "workflow", "runtime", "human", "derived"}
TOP_LEVEL = {
    "schema_version", "observation_id", "system", "metric", "value", "status",
    "source", "observed_at", "recorded_at", "verified_at", "expires_at",
    "confidence", "reason", "blocking_issue", "tags",
}
REQUIRED_FIELDS = {
    "schema_version", "observation_id", "system", "metric", "status",
    "source", "observed_at", "recorded_at", "confidence",
}
SECRET_KEY_PARTS = (
    "token", "password", "passwd", "secret", "privatekey", "apikey",
    "authorization", "cookie", "credential",
)
SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)\\bbearer\\s+[A-Za-z0-9._~+/-]{12,}"),
    re.compile(r"\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})\\b"),
    re.compile(r"\\bAKIA[0-9A-Z]{16}\\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    re.compile(r"(?i)\\b(?:api[_-]?key|access[_-]?token|client[_-]?secret)\\s*[:=]\\s*[^\\s,;]{8,}"),
)
MAX_JSON_DEPTH = 12
MAX_JSON_NODES = 4096
MAX_STRING_LENGTH = 4096


def _parse_time(value: Any, field: str, *, nullable: bool = False) -> datetime | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a timezone-aware ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} is not valid ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _reject_secret_fields(value: Any, path: str = "observation") -> None:
    """Reject credential-shaped keys/values throughout the entire record."""
    remaining = MAX_JSON_NODES

    def visit(node: Any, location: str, depth: int) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise ValueError("observation exceeds maximum JSON node count")
        if depth > MAX_JSON_DEPTH:
            raise ValueError("observation exceeds maximum JSON nesting depth")
        if isinstance(node, dict):
            for key, child in node.items():
                if not isinstance(key, str):
                    raise ValueError(f"non-string object key at {location}")
                normalized = re.sub(r"[^a-z0-9]", "", key.casefold())
                if any(part in normalized for part in SECRET_KEY_PARTS):
                    raise ValueError(f"secret-like field is forbidden at {location}.{key}")
                visit(child, f"{location}.{key}", depth + 1)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(child, f"{location}[{index}]", depth + 1)
        elif isinstance(node, str):
            if len(node) > MAX_STRING_LENGTH:
                raise ValueError(f"string exceeds {MAX_STRING_LENGTH} characters at {location}")
            if any(pattern.search(node) for pattern in SECRET_VALUE_PATTERNS):
                raise ValueError(f"credential-like value is forbidden at {location}")

    visit(value, path, 0)


def validate_observation(item: Any) -> dict[str, Any]:
    """Validate and return a JSON-safe copy of one schema-v1 observation."""
    if not isinstance(item, dict):
        raise ValueError("observation must be an object")
    missing = REQUIRED_FIELDS - item.keys()
    extra = item.keys() - TOP_LEVEL
    if missing:
        raise ValueError("missing required fields: " + ", ".join(sorted(missing)))
    if extra:
        raise ValueError("unknown fields: " + ", ".join(sorted(extra)))
    if item["schema_version"] != SCHEMA_VERSION or isinstance(item["schema_version"], bool):
        raise ValueError("unsupported schema_version")
    for key in ("observation_id", "system", "metric"):
        value = item[key]
        if not isinstance(value, str) or not value.strip() or len(value) > 128:
            raise ValueError(f"{key} must be a non-empty string of at most 128 characters")
    if not isinstance(item["status"], str) or item["status"] not in STATUSES:
        raise ValueError("invalid status")
    if not isinstance(item["confidence"], str) or item["confidence"] not in CONFIDENCE:
        raise ValueError("invalid confidence")
    source = item["source"]
    if not isinstance(source, dict) or set(source) - {"kind", "name", "reference", "collector_version"}:
        raise ValueError("source must contain only approved provenance fields")
    if not {"kind", "name"} <= source.keys():
        raise ValueError("source.kind and source.name are required")
    if (
        not isinstance(source["kind"], str) or source["kind"] not in SOURCE_KINDS
        or not isinstance(source["name"], str) or not source["name"].strip()
        or len(source["name"]) > 256
    ):
        raise ValueError("invalid source identity")
    for key, limit in (("reference", 2048), ("collector_version", 128)):
        if key in source and (not isinstance(source[key], str) or len(source[key]) > limit):
            raise ValueError(f"source.{key} is invalid")
    _parse_time(item["observed_at"], "observed_at", nullable=True)
    _parse_time(item["recorded_at"], "recorded_at")
    verified = _parse_time(item.get("verified_at"), "verified_at", nullable=True)
    expires = _parse_time(item.get("expires_at"), "expires_at", nullable=True)
    if item["status"] == "observed":
        if "value" not in item or verified is None:
            raise ValueError("observed status requires value and verified_at")
    if item["status"] in {"unknown", "unavailable", "error"}:
        if not isinstance(item.get("reason"), str) or not item["reason"].strip():
            raise ValueError(f"{item['status']} status requires a reason")
    if "reason" in item and (not isinstance(item["reason"], str) or len(item["reason"]) > 2048):
        raise ValueError("reason is invalid")
    if "blocking_issue" in item and (
        not isinstance(item["blocking_issue"], str) or len(item["blocking_issue"]) > 2048
    ):
        raise ValueError("blocking_issue is invalid")
    tags = item.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 32 or any(
        not isinstance(tag, str) or len(tag) > 64 for tag in tags
    ) or len(set(tags)) != len(tags):
        raise ValueError("tags must be unique strings of at most 64 characters")
    _reject_secret_fields(item)
    if "value" in item:
        encoded = json.dumps(item["value"], ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > 16384:
            raise ValueError("value exceeds 16 KiB")
    return json.loads(json.dumps(item, ensure_ascii=False, allow_nan=False))


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _read_verified(handle) -> tuple[list[dict[str, Any]], str]:
    handle.seek(0)
    entries: list[dict[str, Any]] = []
    previous = "0" * 64
    seen: set[str] = set()
    for line_number, line in enumerate(handle, 1):
        try:
            envelope = json.loads(line)
            if set(envelope) != {"observation", "previous_digest", "entry_digest"}:
                raise ValueError("invalid envelope fields")
            observation = validate_observation(envelope["observation"])
            if envelope["previous_digest"] != previous:
                raise ValueError("broken previous-digest link")
            expected = hashlib.sha256(_canonical({
                "observation": observation, "previous_digest": previous
            })).hexdigest()
            if envelope["entry_digest"] != expected:
                raise ValueError("entry digest mismatch")
            if observation["observation_id"] in seen:
                raise ValueError("duplicate observation_id")
            seen.add(observation["observation_id"])
        except Exception as exc:
            raise ValueError(f"ledger integrity failure at line {line_number}: {exc}") from exc
        entries.append(observation)
        previous = expected
    return entries, previous


def append_observation(path: str | Path, observation: Any) -> dict[str, Any]:
    """Append one validated observation; reject duplicates and any corrupt history."""
    item = validate_observation(observation)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | os.O_APPEND
    fd = os.open(target, flags, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        entries, previous = _read_verified(handle)
        if any(row["observation_id"] == item["observation_id"] for row in entries):
            raise ValueError("duplicate observation_id")
        envelope_body = {"observation": item, "previous_digest": previous}
        digest = hashlib.sha256(_canonical(envelope_body)).hexdigest()
        line = _canonical({**envelope_body, "entry_digest": digest}).decode("utf-8") + "\n"
        handle.seek(0, os.SEEK_END)
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())
        return {"appended": True, "entry_digest": digest, "ledger_entries": len(entries) + 1}


def read_ledger(path: str | Path) -> list[dict[str, Any]]:
    """Read and cryptographically verify the full ledger before returning records."""
    target = Path(path)
    if not target.exists():
        return []
    with target.open("r", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
        entries, _ = _read_verified(handle)
        return entries


def current_state(path: str | Path, *, now: datetime | None = None) -> dict[str, dict[str, Any]]:
    """Rebuild latest system/metric state; expired observations are reported as stale."""
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    latest: dict[str, dict[str, Any]] = {}
    for item in read_ledger(path):
        key = f"{item['system']}/{item['metric']}"
        prior = latest.get(key)
        item_time = _parse_time(item["recorded_at"], "recorded_at")
        prior_time = _parse_time(prior["recorded_at"], "recorded_at") if prior else None
        if prior is None or item_time >= prior_time:
            latest[key] = dict(item)
    for item in latest.values():
        expiry = _parse_time(item["expires_at"], "expires_at", nullable=True)
        if item["status"] == "observed" and expiry is not None and expiry <= current.astimezone(timezone.utc):
            item["status"] = "stale"
            item["reason"] = "freshness deadline exceeded"
    return latest
