"""Module 14 — Second-Order Injection Detector.

Stores injection payloads (XSS, SQLi, SSTI) via user input endpoints and
checks whether they execute when viewed on different pages (profile, admin,
search results).
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)

def _build_payloads(marker: str) -> list[dict[str, str]]:
    return [
        # XSS: must render unencoded event-handler tag
        {"type": "xss", "value": f"<img src=x onerror=alert('{marker}')>",
         "detect": f"<img src=x onerror=alert('{marker}')>"},
        {"type": "xss", "value": f"<svg onload=alert('{marker}')>",
         "detect": f"<svg onload=alert('{marker}')>"},
        # SQLi: must trigger an authentic database error on second-order rendering
        {"type": "sqli", "value": f"' OR '1'='1' -- {marker}",
         "detect": marker},
        # SSTI: must evaluate 7*7 into 49 before marker while raw template is not echoed verbatim
        {"type": "ssti", "value": f"${{7*7}}{marker}",
         "detect": f"49{marker}"},
        {"type": "ssti", "value": f"{{{{7*7}}}}{marker}",
         "detect": f"49{marker}"},
    ]

_INPUT_PATHS = [
    ("/api/register", {"username": "", "email": "", "password": "test1234"}),
    ("/api/profile", {"name": "", "bio": "", "website": ""}),
    ("/api/contact", {"name": "", "message": "", "email": ""}),
    ("/api/feedback", {"comment": "", "subject": ""}),
    ("/api/comments", {"body": "", "author": ""}),
    ("/api/settings", {"display_name": "", "description": ""}),
]

_CHECK_PATHS = [
    "/admin", "/admin/users", "/dashboard", "/profile",
    "/api/users", "/api/comments", "/search",
]


class SecondOrderDetector:
    """Detect second-order injection by storing and checking payloads."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        from phantomscan.modules.db_error_signatures import find_signature
        from phantomscan.modules.waf_detector import is_waf_block_page

        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")
        marker = "ps" + uuid.uuid4().hex[:8]
        payloads = _build_payloads(marker)

        # Phase 0: Capture baselines for output pages before storing payloads
        sem = asyncio.Semaphore(15)
        baselines: dict[str, str] = {}

        async def fetch_baseline(check_path: str) -> None:
            check_url = f"{target}{check_path}"
            async with sem:
                try:
                    resp = await self.http.get(check_url, retries=1)
                    if resp.status < 400:
                        body = resp.text()
                        if not is_waf_block_page(body, resp.status, getattr(resp, "headers", None)):
                            baselines[check_path] = body
                except Exception:
                    pass

        await asyncio.gather(*(fetch_baseline(cp) for cp in _CHECK_PATHS), return_exceptions=True)

        # Phase 1: Store payloads via input endpoints concurrently
        async def store_one(path: str, template: dict[str, Any], payload_def: dict[str, Any]) -> dict[str, Any] | None:
            url = f"{target}{path}"
            body = {key: payload_def["value"] for key in template}
            async with sem:
                try:
                    response = await self.http.post(url, json=body, retries=1)
                    if response.status in (200, 201, 302) and not is_waf_block_page(
                        response.text(), response.status, getattr(response, "headers", None)
                    ):
                        return {"input_url": url, "payload": payload_def}
                    response_form = await self.http.post(url, data=body, retries=1)
                    if response_form.status in (200, 201, 302) and not is_waf_block_page(
                        response_form.text(), response_form.status, getattr(response_form, "headers", None)
                    ):
                        return {"input_url": url, "payload": payload_def}
                except Exception:
                    pass
            return None

        store_tasks = [
            store_one(path, template, pdef)
            for path, template in _INPUT_PATHS
            for pdef in payloads
        ]
        store_results = await asyncio.gather(*store_tasks, return_exceptions=True)
        stored_payloads = [r for r in store_results if isinstance(r, dict)]

        if not stored_payloads:
            return findings

        # Brief wait for server-side processing
        await asyncio.sleep(0.1)

        # Phase 2: Check output pages for true stored execution (not benign text reflection)
        async def check_one(check_path: str) -> list[dict[str, Any]]:
            check_url = f"{target}{check_path}"
            page_findings: list[dict[str, Any]] = []
            async with sem:
                try:
                    response = await self.http.get(check_url, retries=1)
                    if response.status >= 400:
                        return page_findings
                    body = response.text()
                    headers = getattr(response, "headers", {}) or {}
                    if is_waf_block_page(body, response.status, headers):
                        return page_findings
                    baseline_body = baselines.get(check_path, "")

                    for stored in stored_payloads:
                        detect = stored["payload"]["detect"]
                        raw_payload = stored["payload"]["value"]
                        ptype = stored["payload"]["type"]
                        matched = False

                        if ptype == "xss":
                            ct = headers.get("content-type", headers.get("Content-Type", "")).lower() if isinstance(headers, dict) else ""
                            if ("json" not in ct and "text/plain" not in ct) and detect in body and detect not in baseline_body:
                                matched = True
                        elif ptype == "ssti":
                            if detect in body and raw_payload not in body and detect not in baseline_body:
                                matched = True
                        elif ptype == "sqli":
                            err = find_signature(body)
                            if err and (not baseline_body or not find_signature(baseline_body)):
                                matched = True

                        if matched:
                            page_findings.append({
                                "id": f"SECOND-ORDER-{ptype.upper()}",
                                "title": f"Second-Order {ptype.upper()} Injection",
                                "severity": "medium",
                                "confidence": "medium",
                                "category": "second-order",
                                "verification_method": "baseline_differential",
                                "target": check_url,
                                "evidence": (
                                    f"Injection type: {ptype}\n"
                                    f"Input endpoint: {stored['input_url']}\n"
                                    f"Payload: {raw_payload[:100]}\n"
                                    f"Verified on: {check_url} (absent in baseline)"
                                ),
                                "recommendation": (
                                    "Sanitize and encode all stored user input "
                                    "at the point of output, not just at input. "
                                    "Use context-aware encoding (HTML, JS, SQL). "
                                    "CWE-79 (XSS), CWE-89 (SQLi), CWE-1336 (SSTI)."
                                ),
                                "references": [
                                    "https://cwe.mitre.org/data/definitions/79.html",
                                    "https://cwe.mitre.org/data/definitions/89.html",
                                ],
                            })
                            break
                except Exception:
                    pass
            return page_findings

        check_results = await asyncio.gather(*(check_one(cp) for cp in _CHECK_PATHS), return_exceptions=True)
        for r in check_results:
            if isinstance(r, list):
                findings.extend(r)

        return findings
