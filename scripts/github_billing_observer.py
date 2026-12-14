"""Read-only personal GitHub Actions billing-usage collector.

Uses a dedicated fine-grained token with Plan: read permission. Never prints,
stores, or transmits the token outside the Authorization header. The usage
summary does not report included minutes or remaining quota.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from typing import Any, Callable

from scripts.universal_observability import append_observation

API_ROOT = "https://api.github.com"
_USERNAME = re.compile(r"^[A-Za-z0-9-]{1,39}$")
_USAGE_FIELDS = (
    "product", "sku", "unitType", "grossQuantity", "netQuantity",
    "grossAmount", "netAmount", "pricePerUnit",
)


def _stamp(now: datetime) -> str:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _quota_unavailable(username: str, year: int, month: int, stamp: str, reference: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "observation_id": f"github-actions-quota-unavailable:{username}:{year}-{month:02d}:{stamp}",
        "system": "github.actions",
        "metric": "billing.actions_remaining_quota",
        "status": "unavailable",
        "source": {
            "kind": "derived",
            "name": "billing-usage-summary-capability-boundary",
            "reference": reference,
            "collector_version": "1",
        },
        "observed_at": None,
        "recorded_at": stamp,
        "verified_at": None,
        "expires_at": None,
        "confidence": "high",
        "reason": "The billing usage summary reports usage line items, not included allowance or remaining Actions minutes.",
        "tags": ["read-only", "github-actions", "quota-not-exposed"],
    }


def billing_observations_from_payload(
    payload: Any, *, username: str, year: int, month: int,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Convert a billing summary into allowlisted Actions-only observations."""
    if not _USERNAME.fullmatch(username):
        raise ValueError("username must be a valid GitHub login")
    if not isinstance(year, int) or isinstance(year, bool) or not 2008 <= year <= 9999:
        raise ValueError("year is invalid")
    if not isinstance(month, int) or isinstance(month, bool) or not 1 <= month <= 12:
        raise ValueError("month is invalid")
    current = now or datetime.now(timezone.utc)
    stamp = _stamp(current)
    if not isinstance(payload, dict) or not isinstance(payload.get("usageItems"), list):
        raise ValueError("billing summary missing usageItems array")
    items = []
    for row in payload["usageItems"]:
        if not isinstance(row, dict):
            raise ValueError("billing usage item is not an object")
        product = row.get("product")
        if not isinstance(product, str):
            raise ValueError("billing usage item missing product")
        if product.casefold() != "actions":
            continue
        safe = {key: row[key] for key in _USAGE_FIELDS if key in row}
        for key in ("grossQuantity", "netQuantity", "grossAmount", "netAmount", "pricePerUnit"):
            if key in safe and (
                not isinstance(safe[key], (int, float))
                or isinstance(safe[key], bool)
            ):
                raise ValueError(f"billing field {key} is not numeric")
        items.append(safe)
    period = {"year": year, "month": month}
    reference = f"{API_ROOT}/users/{username}/settings/billing/usage/summary?{urlencode({'year': year, 'month': month, 'product': 'Actions'})}"
    observed = {
        "schema_version": 1,
        "observation_id": f"github-actions-billing:{username}:{year}-{month:02d}:{stamp}",
        "system": "github.actions",
        "metric": "billing.actions_usage_summary",
        "value": {
            "period": period,
            "items": items,
            "reported_actions_items": len(items),
            "note": "No returned line items is not proof of zero consumption or remaining quota.",
        },
        "status": "observed",
        "source": {
            "kind": "api",
            "name": "github-personal-billing-usage-summary",
            "reference": reference,
            "collector_version": "1",
        },
        "observed_at": stamp,
        "recorded_at": stamp,
        "verified_at": stamp,
        "expires_at": None,
        "confidence": "high",
        "tags": ["read-only", "github-actions", "billing-summary"],
    }
    unavailable = _quota_unavailable(username, year, month, stamp, reference)
    return [observed, unavailable]


def collect_billing_summary(
    username: str,
    ledger_path: str,
    *,
    token: str | None = None,
    year: int | None = None,
    month: int | None = None,
    now: datetime | None = None,
    opener: Callable[..., Any] = urlopen,
) -> dict[str, Any]:
    """Fetch personal Actions billing summary with a dedicated read-only token."""
    current = now or datetime.now(timezone.utc)
    stamp = _stamp(current)
    selected_year = year if year is not None else current.year
    selected_month = month if month is not None else current.month
    if not isinstance(selected_year, int) or isinstance(selected_year, bool) or not 2008 <= selected_year <= 9999:
        raise ValueError("year is invalid")
    if not isinstance(selected_month, int) or isinstance(selected_month, bool) or not 1 <= selected_month <= 12:
        raise ValueError("month is invalid")
    if not _USERNAME.fullmatch(username):
        raise ValueError("username must be a valid GitHub login")
    credential = token if token is not None else os.environ.get("GITHUB_BILLING_TOKEN")
    endpoint = f"{API_ROOT}/users/{username}/settings/billing/usage/summary?{urlencode({'year': selected_year, 'month': selected_month, 'product': 'Actions'})}"
    if not credential:
        unavailable = {
            "schema_version": 1,
            "observation_id": f"github-actions-billing-no-token:{username}:{stamp}",
            "system": "github.actions",
            "metric": "billing.actions_usage_summary",
            "status": "unavailable",
            "source": {"kind": "api", "name": "github-personal-billing-usage-summary", "reference": endpoint},
            "observed_at": None,
            "recorded_at": stamp,
            "verified_at": None,
            "expires_at": None,
            "confidence": "unverified",
            "reason": "GITHUB_BILLING_TOKEN is not configured; use a dedicated fine-grained token with Plan: read.",
            "tags": ["read-only", "github-actions", "billing-summary"],
        }
        append_observation(ledger_path, unavailable)
        append_observation(ledger_path, _quota_unavailable(
            username, selected_year, selected_month, stamp, endpoint
        ))
        return {"status": "unavailable", "records_written": 2}
    request = Request(endpoint, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {credential}",
        "X-GitHub-Api-Version": "2026-03-10",
        "User-Agent": "hands-off-observability/1",
    })
    try:
        with opener(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
        records = billing_observations_from_payload(
            payload, username=username, year=selected_year,
            month=selected_month, now=current,
        )
    except HTTPError as exc:
        failure = {
            "schema_version": 1,
            "observation_id": f"github-actions-billing-http-error:{exc.code}:{stamp}",
            "system": "github.actions",
            "metric": "billing.actions_usage_summary",
            "status": "error",
            "source": {"kind": "api", "name": "github-personal-billing-usage-summary", "reference": endpoint},
            "observed_at": None,
            "recorded_at": stamp,
            "verified_at": None,
            "expires_at": None,
            "confidence": "unverified",
            "reason": f"GitHub billing usage endpoint returned HTTP {exc.code}; verify Plan: read permission and billing-platform eligibility.",
            "tags": ["read-only", "github-actions", "billing-summary"],
        }
        append_observation(ledger_path, failure)
        append_observation(ledger_path, _quota_unavailable(
            username, selected_year, selected_month, stamp, endpoint
        ))
        return {"status": "error", "records_written": 2, "http_status": exc.code}
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        failure = {
            "schema_version": 1,
            "observation_id": f"github-actions-billing-collection-error:{stamp}",
            "system": "github.actions",
            "metric": "billing.actions_usage_summary",
            "status": "error",
            "source": {"kind": "api", "name": "github-personal-billing-usage-summary", "reference": endpoint},
            "observed_at": None,
            "recorded_at": stamp,
            "verified_at": None,
            "expires_at": None,
            "confidence": "unverified",
            "reason": "GitHub billing usage collection failed; inspect protected collector logs.",
            "tags": ["read-only", "github-actions", "billing-summary"],
        }
        append_observation(ledger_path, failure)
        append_observation(ledger_path, _quota_unavailable(
            username, selected_year, selected_month, stamp, endpoint
        ))
        return {"status": "error", "records_written": 2}
    for record in records:
        append_observation(ledger_path, record)
    return {"status": "observed", "records_written": len(records)}
