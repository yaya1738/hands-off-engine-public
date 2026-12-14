"""Public GitHub StatusPage collector for Actions platform health."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from scripts.universal_observability import append_observation

STATUS_URL = "https://www.githubstatus.com/api/v2/summary.json"


def _stamp(now: datetime) -> str:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def observations_from_status_payload(
    payload: Any, *, now: datetime | None = None,
    freshness: timedelta = timedelta(minutes=5),
) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("components"), list):
        raise ValueError("StatusPage summary missing components array")
    current = now or datetime.now(timezone.utc)
    stamp = _stamp(current)
    if freshness.total_seconds() <= 0:
        raise ValueError("freshness must be positive")
    actions = next(
        (component for component in payload["components"]
         if isinstance(component, dict)
         and isinstance(component.get("name"), str)
         and component["name"].casefold() == "actions"),
        None,
    )
    if actions is None or not isinstance(actions.get("status"), str):
        raise ValueError("StatusPage Actions component missing or malformed")
    page_status = payload.get("status")
    page_description = page_status.get("description") if isinstance(page_status, dict) else None
    page_indicator = page_status.get("indicator") if isinstance(page_status, dict) else None
    incidents = payload.get("incidents", [])
    if not isinstance(incidents, list):
        raise ValueError("StatusPage incidents must be an array")
    active = []
    for incident in incidents:
        if not isinstance(incident, dict):
            continue
        components = incident.get("components", [])
        if not isinstance(components, list):
            continue
        affects_actions = any(
            isinstance(component, dict)
            and isinstance(component.get("name"), str)
            and component["name"].casefold() == "actions"
            for component in components
        )
        if affects_actions and len(active) < 10:
            active.append({
                key: incident[key] for key in ("name", "status", "impact", "updated_at")
                if isinstance(incident.get(key), str)
            })
    expires = _stamp(current + freshness)
    source = {
        "kind": "api",
        "name": "github-public-statuspage",
        "reference": STATUS_URL,
        "collector_version": "1",
    }
    base = {
        "schema_version": 1,
        "system": "github.platform",
        "source": source,
        "observed_at": stamp,
        "recorded_at": stamp,
        "verified_at": stamp,
        "expires_at": expires,
        "confidence": "high",
        "tags": ["public-status", "github-actions", "read-only"],
    }
    return [
        {
            **base,
            "observation_id": f"github-status-actions:{stamp}",
            "metric": "platform.actions_component_status",
            "value": {
                "component_status": actions["status"],
                "page_description": page_description,
                "page_indicator": page_indicator,
                "component_updated_at": actions.get("updated_at"),
            },
            "status": "observed",
        },
        {
            **base,
            "observation_id": f"github-status-actions-incidents:{stamp}",
            "metric": "platform.actions_active_incidents",
            "value": {"incidents": active, "reported_count": len(active)},
            "status": "observed",
        },
    ]


def collect_status(
    ledger_path: str, *, now: datetime | None = None,
    opener: Callable[..., Any] = urlopen,
) -> dict[str, Any]:
    current = now or datetime.now(timezone.utc)
    stamp = _stamp(current)
    request = Request(STATUS_URL, headers={
        "Accept": "application/json",
        "User-Agent": "hands-off-observability/1",
    })
    try:
        with opener(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
        records = observations_from_status_payload(payload, now=current)
    except HTTPError as exc:
        record = {
            "schema_version": 1,
            "observation_id": f"github-status-http-error:{exc.code}:{stamp}",
            "system": "github.platform",
            "metric": "platform.actions_component_status",
            "status": "error",
            "source": {"kind": "api", "name": "github-public-statuspage", "reference": STATUS_URL},
            "observed_at": None,
            "recorded_at": stamp,
            "verified_at": None,
            "expires_at": None,
            "confidence": "unverified",
            "reason": f"GitHub StatusPage returned HTTP {exc.code}",
            "tags": ["public-status", "github-actions", "read-only"],
        }
        append_observation(ledger_path, record)
        return {"status": "error", "records_written": 1, "http_status": exc.code}
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        record = {
            "schema_version": 1,
            "observation_id": f"github-status-collection-error:{stamp}",
            "system": "github.platform",
            "metric": "platform.actions_component_status",
            "status": "error",
            "source": {"kind": "api", "name": "github-public-statuspage", "reference": STATUS_URL},
            "observed_at": None,
            "recorded_at": stamp,
            "verified_at": None,
            "expires_at": None,
            "confidence": "unverified",
            "reason": "GitHub StatusPage collection failed; inspect protected collector logs.",
            "tags": ["public-status", "github-actions", "read-only"],
        }
        append_observation(ledger_path, record)
        return {"status": "error", "records_written": 1}
    for record in records:
        append_observation(ledger_path, record)
    return {"status": "observed", "records_written": len(records)}
