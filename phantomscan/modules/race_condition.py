"""Module 6 — Race Condition Detector.

Sends concurrent requests to single-use endpoints (coupon redemption,
transfers, votes) and checks for inconsistent results indicating TOCTOU flaws.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)

_RACE_KEYWORDS = frozenset({
    "redeem", "coupon", "discount", "vote", "transfer", "purchase",
    "register", "reset", "verify", "apply", "submit", "checkout",
    "confirm", "activate", "claim", "withdraw", "deposit",
})


class RaceConditionDetector:
    """Detect race conditions by sending concurrent requests."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        concurrent: int = 20,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        # Enforce SEC-E03 concurrency ceiling
        effective_concurrent = min(max(1, concurrent), 20)
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")
        endpoints = self._find_race_endpoints(target, observations)
        module_timeout = float(kwargs.get("module_timeout", 30.0) or 30.0)
        deadline = time.perf_counter() + max(5.0, module_timeout * 0.75)

        for url in endpoints[:6]:
            if time.perf_counter() >= deadline:
                break
            result = await self._test_race(url, effective_concurrent)
            if result:
                findings.append(result)
        return findings

    async def _test_race(
        self, url: str, concurrent: int
    ) -> dict[str, Any] | None:
        effective_concurrent = min(max(1, concurrent), 20)
        gate = asyncio.Event()

        async def _synchronized_request() -> dict[str, Any]:
            await gate.wait()
            return await self._single_request(url)

        tasks = [asyncio.create_task(_synchronized_request()) for _ in range(effective_concurrent)]
        # Yield once so all coroutines block at gate.wait() before releasing simultaneously
        await asyncio.sleep(0)
        gate.set()
        results = await asyncio.gather(*tasks, return_exceptions=True)

        statuses = [
            r["status"] for r in results
            if isinstance(r, dict) and "status" in r
        ]
        if not statuses:
            return None

        # Ignore transient network errors (0), WAF blocks (403), rate limits (429), and overload (502-504)
        meaningful_statuses = [
            s for s in statuses
            if s not in (0, 403, 429, 502, 503, 504)
        ]
        if len(meaningful_statuses) < 2:
            return None

        success_count = sum(1 for s in meaningful_statuses if s in (200, 201, 204))
        error_count = sum(1 for s in meaningful_statuses if s >= 400)
        unique_statuses = set(meaningful_statuses)

        # Race condition signal: if a single-use endpoint succeeds multiple times AND yields mixed valid outcomes (e.g. 200 vs 400/409)
        if success_count > 1 and error_count >= 1 and len(unique_statuses) > 1:
            return {
                "id": "RACE-CONDITION",
                "title": f"Possible Race Condition: {url.split('/')[-1]}",
                "severity": "medium",
                "confidence": "medium",
                "category": "race-condition",
                "target": url,
                "evidence": (
                    f"Sent {concurrent} simultaneous requests to {url}.\n"
                    f"Successes (2xx): {success_count}\n"
                    f"Errors (4xx+): {error_count}\n"
                    f"Unique status codes: {sorted(unique_statuses)}\n"
                    f"Multiple successes on potentially single-use endpoint "
                    f"suggest a race condition. Manual verification required."
                ),
                "recommendation": (
                    "Implement proper locking, database transactions, or "
                    "idempotency keys to prevent concurrent exploitation. "
                    "Use database-level UNIQUE constraints and SELECT FOR UPDATE. "
                    "CWE-362."
                ),
                "references": ["https://cwe.mitre.org/data/definitions/362.html"],
            }

        return None

    async def _single_request(self, url: str) -> dict[str, Any]:
        try:
            response = await self.http.post(url, json={}, retries=1)
            return {"status": response.status, "length": len(response.body)}
        except Exception as exc:
            return {"status": 0, "error": str(exc)}

    def _find_race_endpoints(
        self, target: str, observations: list[dict[str, Any]]
    ) -> list[str]:
        base = target.rstrip("/")
        endpoints: set[str] = set()

        def check_and_add(item: str) -> None:
            if isinstance(item, str) and any(kw in item.lower() for kw in _RACE_KEYWORDS):
                endpoints.add(item if item.startswith("http") else f"{base}{item if item.startswith('/') else '/' + item}")

        for obs in observations:
            val = obs.get("value", "")
            if isinstance(val, str):
                check_and_add(val)
            elif isinstance(val, list):
                for v in val:
                    if isinstance(v, str):
                        check_and_add(v)
                    elif isinstance(v, dict) and "url" in v:
                        check_and_add(str(v["url"]))
            elif isinstance(val, dict):
                for v in val.values():
                    if isinstance(v, str):
                        check_and_add(v)

        # Also generate common race-prone paths
        for kw in (
            "redeem", "apply-coupon", "transfer", "vote",
            "checkout", "verify-email", "claim", "coupon",
            "order", "basket/checkout", "Quantitys"
        ):
            endpoints.add(f"{base}/api/{kw}")
            endpoints.add(f"{base}/rest/{kw}")

        return list(endpoints)

