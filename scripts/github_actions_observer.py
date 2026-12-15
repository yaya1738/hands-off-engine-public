"""Read-only GitHub Actions workflow-run collector.

The collector records run metadata only. It does not infer billing/quota causes,
inspect secrets, trigger workflows, rerun jobs, or mutate repository settings.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from typing import Any, Callable

from scripts.universal_observability import append_observation

_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
API_ROOT = "https://api.github.com"


def _iso(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector time must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _base_observation(
    *, observation_id: str, metric: str, now: datetime,
    status: str, confidence: str, source_reference: str,
    value: Any = None, reason: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    stamp = _iso(now)
    item = {
        "schema_version": 1,
        "observation_id": observation_id,
        "system": "github.actions",
        "metric": metric,
        "status": status,
        "source": {
            "kind": "api",
            "name": "github-actions-readonly-collector",
            "reference": source_reference,
            "collector_version": "1",
        },
        "observed_at": stamp if status == "observed" else None,
        "recorded_at": stamp,
        "verified_at": stamp if status == "observed" else None,
        "expires_at": expires_at if status == "observed" else None,
        "confidence": confidence,
        "tags": ["read-only", "github-actions"],
    }
    if status == "observed":
        item["value"] = value
    if reason:
        item["reason"] = reason
    return item


def observations_from_payload(
    payload: Any, *, repository: str, now: datetime | None = None,
    freshness: timedelta = timedelta(minutes=10),
) -> list[dict[str, Any]]:
    """Convert an Actions runs API response into allowlisted observations."""
    if not _REPOSITORY.fullmatch(repository):
        raise ValueError("repository must be owner/name")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if not isinstance(payload, dict) or not isinstance(payload.get("workflow_runs"), list):
        raise ValueError("GitHub Actions response missing workflow_runs array")
    if freshness.total_seconds() <= 0:
        raise ValueError("freshness must be positive")
    observed = _iso(current)
    expires = _iso(current + freshness)
    result: list[dict[str, Any]] = []
    for run in payload["workflow_runs"]:
        if not isinstance(run, dict):
            raise ValueError("workflow_runs contains a non-object entry")
        run_id = run.get("id")
        attempt = run.get("run_attempt", 1)
        if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id < 1:
            raise ValueError("workflow_runs contains an invalid run id")
        if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
            attempt = 1
        allowlisted = {
            key: run.get(key) for key in (
                "name", "display_title", "status", "conclusion", "event",
                "head_branch", "head_sha", "run_number", "run_attempt",
                "created_at", "updated_at", "run_started_at", "workflow_id",
            ) if isinstance(run.get(key), (str, int, type(None)))
        }
        allowlisted["id"] = run_id
        reference = f"{API_ROOT}/repos/{repository}/actions/runs/{run_id}"
        result.append(_base_observation(
            observation_id=f"gh-actions:{run_id}:{attempt}:{observed}",
            metric=f"workflow_run.{run_id}",
            now=current,
            status="observed",
            confidence="high",
            source_reference=reference,
            value=allowlisted,
            expires_at=expires,
        ))
    result.append(_base_observation(
        observation_id=f"gh-actions-poll:{observed}",
        metric="collector.last_poll",
        now=current,
        status="observed",
        confidence="high",
        source_reference=f"{API_ROOT}/repos/{repository}/actions/runs",
        value={"runs_seen": len(result)},
        expires_at=expires,
    ))
    return result


def collect_and_store(
    repository: str,
    ledger_path: str,
    *,
    token: str | None = None,
    now: datetime | None = None,
    opener: Callable[..., Any] = urlopen,
) -> dict[str, Any]:
    """Fetch latest workflow runs and append observations; never performs writes to GitHub."""
    current = now or datetime.now(timezone.utc)
    if not _REPOSITORY.fullmatch(repository):
        raise ValueError("repository must be owner/name")
    credential = token if token is not None else (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    endpoint = f"{API_ROOT}/repos/{repository}/actions/runs?per_page=100"
    if not credential:
        item = _base_observation(
            observation_id=f"gh-actions-unavailable:{_iso(current)}",
            metric="collector.access",
            now=current,
            status="unavailable",
            confidence="unverified",
            source_reference=endpoint,
            reason="GH_TOKEN or GITHUB_TOKEN is not configured",
        )
        append_observation(ledger_path, item)
        return {"status": "unavailable", "records_written": 1}
    request = Request(endpoint, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {credential}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "hands-off-observability/1",
    })
    try:
        with opener(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
        records = observations_from_payload(payload, repository=repository, now=current)
    except HTTPError as exc:
        item = _base_observation(
            observation_id=f"gh-actions-http-error:{exc.code}:{_iso(current)}",
            metric="collector.access",
            now=current,
            status="error",
            confidence="unverified",
            source_reference=endpoint,
            reason=f"GitHub API returned HTTP {exc.code}",
        )
        append_observation(ledger_path, item)
        return {"status": "error", "records_written": 1, "http_status": exc.code}
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        item = _base_observation(
            observation_id=f"gh-actions-collection-error:{_iso(current)}",
            metric="collector.access",
            now=current,
            status="error",
            confidence="unverified",
            source_reference=endpoint,
            reason="GitHub Actions collection failed; inspect protected collector logs",
        )
        append_observation(ledger_path, item)
        return {"status": "error", "records_written": 1}
    for item in records:
        append_observation(ledger_path, item)
    return {"status": "observed", "records_written": len(records)}
