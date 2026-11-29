"""Module 1 — Business Logic Analyzer.

Detects business-logic flaws that no automated scanner currently finds:
mass assignment, negative value acceptance, timing-based account enumeration,
and HTTP method tampering.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)

# Privilege-escalation parameter payloads for mass-assignment testing
_MASS_ASSIGN_PAYLOADS: list[dict[str, Any]] = [
    {"role": "admin"},
    {"isAdmin": True},
    {"admin": 1},
    {"privilege": "superuser"},
    {"user_type": "administrator"},
    {"is_staff": True},
    {"permissions": ["admin"]},
    {"access_level": 9999},
]

_PRIVILEGE_INDICATORS = frozenset({
    "admin", "granted", "elevated", "superuser", "administrator",
    "is_staff", "role", "privilege",
})

_UNEXPECTED_METHODS = ["PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"]


class BusinessLogicAnalyzer:
    """Detect business-logic vulnerabilities in web applications."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """Execute all business-logic tests and return findings dicts."""
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")

        # Collect endpoints from observations
        endpoints = self._extract_endpoints(target, observations)

        tasks = [
            self._test_mass_assignment(target, endpoints),
            self._test_negative_values(target, endpoints),
            self._test_timing_enumeration(target),
            self._test_method_tampering(target, endpoints),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, list):
                findings.extend(result)
            elif isinstance(result, Exception):
                logger.debug("Business logic test error: %s", result)
        return findings

    # ── Mass Assignment ──────────────────────────────────────────────────────

    async def _test_mass_assignment(
        self, target: str, endpoints: list[str]
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        test_urls = endpoints or [f"{target}/api/users", f"{target}/api/account",
                                   f"{target}/api/profile", f"{target}/api/register"]
        for url in test_urls:
            # Baseline request with standard non-elevated payload
            baseline_body = ""
            try:
                base_resp = await self.http.post(
                    url, json={"role": "user", "name": "standard_user"}, retries=1
                )
                baseline_body = base_resp.text().lower()
            except Exception:
                pass

            for payload in _MASS_ASSIGN_PAYLOADS:
                try:
                    response = await self.http.post(
                        url, json=payload, retries=1,
                    )
                    if response.status != 200:
                        continue

                    body = response.text()
                    body_lower = body.lower()
                    content_type = response.headers.get("content-type", "").lower()
                    is_json = "application/json" in content_type
                    if not is_json:
                        continue

                    try:
                        parsed_json = json.loads(body)
                    except (json.JSONDecodeError, TypeError, ValueError):
                        continue
                    if not isinstance(parsed_json, dict):
                        continue

                    # Skip validation error / rejection JSON responses echoing rejected field names
                    if any(k in parsed_json for k in ("error", "errors")):
                        continue
                    err_blob = " ".join(str(parsed_json.get(k, "")).lower() for k in ("message", "msg", "detail", "status") if k in parsed_json)
                    if any(rej in err_blob for rej in ("not allowed", "invalid", "forbidden", "unauthorized", "rejected", "cannot modify")):
                        continue

                    # Require elevated privilege state in parsed JSON (not merely `"role": "user"`)
                    role_val = str(parsed_json.get("role", "")).lower()
                    priv_val = str(parsed_json.get("privilege", "")).lower()
                    has_elevated_value = (
                        role_val in ("admin", "superuser", "administrator")
                        or priv_val in ("granted", "elevated", "superuser", "admin")
                        or parsed_json.get("isAdmin") is True
                        or parsed_json.get("admin") in (True, 1)
                        or parsed_json.get("is_staff") is True
                        or parsed_json.get("access_level") == 9999
                    )
                    elevated_diff = any(
                        k in body_lower and k not in baseline_body
                        for k in _PRIVILEGE_INDICATORS
                    )

                    if has_elevated_value or elevated_diff:
                        findings.append({
                            "id": "BL-MASS-ASSIGNMENT",
                            "title": "Potential Mass Assignment Vulnerability",
                            "severity": "high",
                            "confidence": "high" if is_json else "medium",
                            "category": "business-logic",
                            "target": url,
                            "verification_method": "baseline_differential",
                            "evidence": (
                                f"Sent {json.dumps(payload)}, got HTTP 200.\n"
                                f"Privilege escalation confirmed in response state."
                            ),
                            "recommendation": (
                                "Implement strict allowlists for request parameters. "
                                "Never bind user-supplied fields directly to internal "
                                "privilege attributes. CWE-915."
                            ),
                            "references": ["https://cwe.mitre.org/data/definitions/915.html"],
                        })
                        break  # one finding per endpoint is enough
                except Exception:
                    continue
        return findings

    # ── Negative Value Acceptance ─────────────────────────────────────────────

    async def _test_negative_values(
        self, target: str, endpoints: list[str]
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        candidate_urls = endpoints or [
            f"{target}/api/cart", f"{target}/api/order",
            f"{target}/api/transfer", f"{target}/api/payment",
        ]
        negative_payloads = [
            {"quantity": -1, "price": 100},
            {"amount": -500},
            {"count": -10, "item": "test"},
        ]
        error_keywords = (
            "error", "invalid", "negative", "greater than", "positive",
            "failed", "bad request", "must be", "minimum", "rejected",
            "not allowed", "cannot be", "out of range", "validation",
            "unauthorized", "forbidden",
        )

        for url in candidate_urls:
            # Baseline request with positive values
            baseline_body = ""
            try:
                base_resp = await self.http.post(
                    url, json={"quantity": 1, "price": 100, "amount": 100}, retries=1
                )
                baseline_body = base_resp.text().lower()
            except Exception:
                pass

            for payload in negative_payloads:
                try:
                    response = await self.http.post(url, json=payload, retries=1)
                    if response.status not in (200, 201):
                        continue

                    body = response.text()
                    body_lower = body.lower()
                    content_type = response.headers.get("content-type", "").lower()
                    is_json = "application/json" in content_type

                    # Rejection check: unconditionally ignore responses containing validation/auth error keywords
                    if any(err in body_lower for err in error_keywords):
                        continue

                    # If response is identical to baseline or a generic HTML page, ignore
                    if body_lower == baseline_body or (not is_json and "<html" in body_lower):
                        continue

                    findings.append({
                        "id": "BL-NEGATIVE-VALUE",
                        "title": "Negative Value Accepted in Business Operation",
                        "severity": "medium",
                        "confidence": "high" if is_json else "medium",
                        "category": "business-logic",
                        "target": url,
                        "verification_method": "baseline_differential",
                        "evidence": (
                            f"Payload {json.dumps(payload)} returned HTTP "
                            f"{response.status}. Application accepted "
                            f"negative quantities or amounts in business transaction."
                        ),
                        "recommendation": (
                            "Validate that numeric inputs are within expected "
                            "ranges. Reject negative values for quantities, "
                            "amounts, and counts. CWE-840."
                        ),
                        "references": ["https://cwe.mitre.org/data/definitions/840.html"],
                    })
                    break
                except Exception:
                    continue
        return findings

    # ── Account Enumeration via Timing ────────────────────────────────────────

    async def _test_timing_enumeration(self, target: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        login_paths = ["/login", "/api/login", "/auth/login", "/api/auth/signin",
                       "/signin", "/api/v1/login"]
        for path in login_paths:
            url = f"{target}{path}"
            try:
                # ── Pre-check: verify endpoint actually has a login form ──────
                # Skip endpoints that redirect (login is handled elsewhere)
                # or don't serve a form with password fields.
                try:
                    preflight = await self.http.get(
                        url, retries=1, allow_redirects=False,
                    )
                    # If the endpoint redirects, the login page is elsewhere —
                    # any timing difference is just redirect overhead, not
                    # account enumeration.
                    if preflight.status in (301, 302, 303, 307, 308):
                        continue
                    preflight_body = preflight.text().lower()
                    # Require evidence of a login form (password field or
                    # login-related form elements).
                    has_login_form = (
                        'type="password"' in preflight_body
                        or "type='password'" in preflight_body
                        or '"password"' in preflight_body
                    )
                    if preflight.status != 200 or not has_login_form:
                        continue
                except Exception:
                    continue

                # Interleave invalid and likely-valid username probes so progressive
                # rate-limiting/tarpitting doesn't inflate only the second group.
                times_invalid: list[float] = []
                times_valid: list[float] = []
                valid_candidates = ("admin", "root", "user", "test")
                aborted = False
                for idx, user in enumerate(valid_candidates):
                    t0 = time.perf_counter()
                    r_inv = await self.http.post(
                        url,
                        json={"username": f"phantomscan_nonexistent_user_xz9q_{idx}", "password": "wrong_password_xz9q"},
                        retries=1,
                    )
                    times_invalid.append(time.perf_counter() - t0)
                    if getattr(r_inv, "status", 0) in (404, 405, 429):
                        aborted = True
                        break

                    t1 = time.perf_counter()
                    r_val = await self.http.post(
                        url,
                        json={"username": user, "password": "wrong_password_xz9q"},
                        retries=1,
                    )
                    times_valid.append(time.perf_counter() - t1)
                    if getattr(r_val, "status", 0) in (404, 405, 429):
                        aborted = True
                        break

                if aborted or len(times_invalid) < 3 or len(times_valid) < 3:
                    continue

                import statistics
                avg_invalid = statistics.median(times_invalid)
                avg_valid = statistics.median(times_valid)
                diff_ms = abs(avg_valid - avg_invalid) * 1000

                # Require at least 800ms difference over multiple samples
                # to eliminate network jitter and redirect overhead FPs
                if diff_ms > 800:
                    findings.append({
                        "id": "BL-TIMING-ENUM",
                        "title": "Account Enumeration via Timing Side-Channel",
                        "severity": "medium",
                        "confidence": "high",
                        "category": "business-logic",
                        "target": url,
                        "evidence": (
                            f"Average response for invalid users: "
                            f"{avg_invalid * 1000:.0f}ms. "
                            f"Average response for likely-valid users: "
                            f"{avg_valid * 1000:.0f}ms. "
                            f"Difference: {diff_ms:.0f}ms."
                        ),
                        "recommendation": (
                            "Ensure login response times are constant regardless "
                            "of whether the account exists. Use constant-time "
                            "comparison and dummy password hashing. CWE-203."
                        ),
                        "references": ["https://cwe.mitre.org/data/definitions/203.html"],
                    })
                    break  # one finding is enough
            except Exception:
                continue
        return findings

    # ── HTTP Method Tampering ─────────────────────────────────────────────────

    async def _test_method_tampering(
        self, target: str, endpoints: list[str]
    ) -> list[dict[str, Any]]:
        from phantomscan.modules.waf_detector import is_waf_block_page
        findings: list[dict[str, Any]] = []
        test_urls = endpoints[:10] or [target + "/"]
        for url in test_urls:
            try:
                baseline = await self.http.get(url, retries=1)
            except Exception:
                continue
            if getattr(baseline, "status", 0) != 200:
                continue
            base_text = baseline.text() if hasattr(baseline, "text") and callable(baseline.text) else getattr(baseline, "text", "")
            base_len = len(baseline.body or b"") if hasattr(baseline, "body") else len(base_text)
            for method in _UNEXPECTED_METHODS:
                try:
                    response = await self.http.request(method, url, retries=1)
                    resp_text = response.text() if hasattr(response, "text") and callable(response.text) else getattr(response, "text", "")
                    resp_len = len(response.body or b"") if hasattr(response, "body") else len(resp_text)
                    resp_hdrs = getattr(response, "headers", {}) or {}
                    if is_waf_block_page(resp_text, getattr(response, "status", 0), resp_hdrs):
                        continue
                    resp_low = resp_text.lower()
                    if any(rej in resp_low[:400] for rej in ("method not allowed", "not supported", "bad request", "unauthorized", "forbidden", "not found")):
                        continue

                    content_type = getattr(response, "content_type", "") or ""
                    if not content_type and isinstance(resp_hdrs, dict):
                        content_type = resp_hdrs.get("content-type", "")
                    if "text/html" in content_type.lower() and base_len > 0:
                        ratio = abs(resp_len - base_len) / max(base_len, resp_len)
                        if ratio < 0.15:
                            continue

                    if method == "TRACE" and "trace /" not in resp_low and "message/http" not in content_type.lower():
                        continue

                    if (
                        response.status == 200
                        and method not in ("OPTIONS",)
                        and resp_text != base_text
                        and len(resp_text) > 50
                    ):
                        findings.append({
                            "id": f"BL-METHOD-TAMPER-{method}",
                            "title": f"HTTP Method Tampering: {method} accepted",
                            "severity": "medium",
                            "confidence": "medium",
                            "category": "business-logic",
                            "target": url,
                            "verification_method": "baseline_differential",
                            "evidence": (
                                f"{method} {url} returned HTTP {response.status} "
                                f"with {len(response.body) if hasattr(response, 'body') and response.body else resp_len} bytes "
                                f"(differs from GET response)."
                            ),
                            "recommendation": (
                                "Restrict HTTP methods to only those required. "
                                "Return 405 for unexpected methods. CWE-650."
                            ),
                            "references": ["https://cwe.mitre.org/data/definitions/650.html"],
                        })
                except Exception:
                    continue
        return findings

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _extract_endpoints(
        self, target: str, observations: list[dict[str, Any]]
    ) -> list[str]:
        """Extract API and business logic endpoints from scan observations."""
        base = target.rstrip("/")
        endpoints: set[str] = set()
        keywords = ("/api", "/rest", "/basket", "/cart", "/order", "/coupon", "/discount", "/checkout", "/payment", "/quantity", "/item")
        static_doc_keywords = (
            "/terms", "/privacy", "/policy", "/legal", "/about", "/help", "/docs",
            "/faq", "/blog", "/news", "/swagger", "/openapi", "/api-docs",
            ".html", ".htm", ".txt", ".md", ".js", ".css", ".png", ".svg", ".jpg", ".woff", ".xml",
        )

        def check_and_add(item: str) -> None:
            if isinstance(item, str):
                item_lower = item.lower()
                if any(kw in item_lower for kw in keywords) and not any(sk in item_lower for sk in static_doc_keywords):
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

        return list(endpoints)[:30]

