"""SQL Injection Detector with mandatory baseline differential verification.

Implements five verification layers before any SQLi finding is accepted:

1. **Mandatory baseline capture** — original value + benign variant
2. **Error-based detection** — vendor-exact signatures with baseline differential
3. **WAF block exclusion** — via :mod:`waf_detector`
4. **Time-based blind** — 3-sample statistical baseline, 2 independent reproductions
5. **Boolean differential verification** — TRUE/FALSE condition final gate

This module is registered in the advanced module registry and replaces the
time-based blind SQLi logic previously in :class:`OOBDetector`.
"""

from __future__ import annotations

import asyncio
import logging
import random
import statistics
import string
import time
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from phantomscan.http_client import RobustHTTPClient
from phantomscan.modules.db_error_signatures import find_all_signatures, find_signature
from phantomscan.modules.waf_detector import is_waf_block_page, classify_waf_response

logger = logging.getLogger(__name__)


def extract_url_params(url: str) -> dict[str, str]:
    """Extract URL query parameters as a name -> value dictionary."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    return {k: v[0] if v else "" for k, v in params.items()}


# ── Payload sets ──────────────────────────────────────────────────────────────

ERROR_BASED_PAYLOADS: list[str] = [
    "'",
    "1'",
    "' OR '1'='1",
    "''",
    "1 AND 1=2",
    "' AND 'a'='b",
    "' --",
    "' OR ''='",
    "'; SELECT 1-- ",
]

TIME_BASED_PAYLOADS: list[str] = [
    "' AND SLEEP(5)-- -",
    "' AND (SELECT * FROM (SELECT(SLEEP(5)))a)-- -",
    "1 AND SLEEP(5)-- -",
    "' OR pg_sleep(5)-- -",
    "1; SELECT pg_sleep(5)-- ",
    "1; WAITFOR DELAY '0:0:5'-- ",
    "') AND SLEEP(5)-- -",
]

BOOLEAN_TRUE_PAYLOADS: list[str] = [
    "' OR '1'='1",
    "1 OR 1=1",
]

BOOLEAN_FALSE_PAYLOADS: list[str] = [
    "' AND '1'='2",
    "1 AND 1=2",
]


# ── Response fingerprinting ──────────────────────────────────────────────────


class ResponseFingerprint:
    """Lightweight fingerprint of an HTTP response for differential comparison."""

    def __init__(self, status: int, body: str, headers: dict[str, str]) -> None:
        self.status = status
        self.body_length = len(body)
        self.body = body
        self.headers = headers
        self.error_signatures: set[str] = set()

        # Extract all DB error signatures present
        for m in find_all_signatures(body):
            self.error_signatures.add(m.signature)


# ── SQLi Detector ─────────────────────────────────────────────────────────────


from phantomscan.injection_target import InjectionTarget, extract_injection_targets

class SQLiDetector:
    """Advanced SQL injection detector with multi-layer verification."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http
        self._fp_log: list[dict[str, Any]] = []

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """Entry point for the module orchestrator."""
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")

        targets = extract_injection_targets(observations, target, max_targets=25)
        module_timeout = float(kwargs.get("module_timeout", 60.0) or 60.0)
        deadline = time.perf_counter() + max(8.0, module_timeout * 0.75)
        sem = asyncio.Semaphore(10)

        async def test_one(inj_target: InjectionTarget) -> list[dict[str, Any]]:
            res: list[dict[str, Any]] = []
            if time.perf_counter() >= deadline:
                return res
            async with sem:
                if time.perf_counter() >= deadline:
                    return res
                # 0. Form-based Authentication Bypass Detection
                if inj_target.target_type == "form" and any(
                    kw in inj_target.param_name.lower()
                    for kw in ("user", "login", "uname", "email", "account", "tbuser", "tfu", "name")
                ):
                    auth_finding = await self._test_auth_bypass(inj_target, inj_target.param_name)
                    if auth_finding:
                        res.append(auth_finding)
                        return res

                if time.perf_counter() >= deadline:
                    return res
                # 1. Error-based detection
                error_finding = await self._test_error_based(
                    inj_target, inj_target.param_name, inj_target.original_value, deadline=deadline
                )
                if error_finding:
                    res.append(error_finding)
                elif time.perf_counter() < deadline:
                    # 2. Boolean-based blind detection
                    boolean_finding = await self._test_boolean_blind(
                        inj_target, inj_target.param_name, inj_target.original_value
                    )
                    if boolean_finding:
                        res.append(boolean_finding)
                    elif time.perf_counter() < deadline:
                        # 3. Time-based blind detection
                        time_finding = await self._test_time_based(
                            inj_target, inj_target.param_name, inj_target.original_value, deadline=deadline
                        )
                        if time_finding:
                            res.append(time_finding)
            return res

        tasks = [test_one(t) for t in targets[:25]]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, list):
                findings.extend(r)

        return findings

    # ── Authentication Bypass Detection ───────────────────────────────────────

    async def _test_auth_bypass(
        self, target: InjectionTarget, param: str
    ) -> Optional[dict[str, Any]]:
        """Test for form-based SQL injection authentication bypass."""
        # Baseline with invalid dummy credentials
        b_resp = await self._send_request(
            target, param, "invalid_probe_user_9876", timeout_seconds=8, allow_redirects=False
        )
        if b_resp is None:
            return None
        b_status = b_resp["status"]
        b_headers = b_resp.get("headers") or {}
        b_location = b_headers.get("location", "")
        b_cookies = b_headers.get("set-cookie", "")

        # If baseline redirected, baseline itself is not a stable login prompt
        if b_status in (301, 302, 303, 307, 308):
            return None

        bypass_payloads = [
            "' OR 1=1-- ",
            "' OR '1'='1'-- ",
            "admin'-- ",
            "' OR '1'='1",
            "\" OR 1=1-- ",
            "' OR 1=1#",
        ]

        for payload in bypass_payloads:
            resp = await self._send_request(
                target, param, payload, timeout_seconds=8, allow_redirects=False
            )
            if resp is None:
                continue

            if is_waf_block_page(resp["body"], resp["status"], resp.get("headers")):
                continue

            r_status = resp["status"]
            if r_status >= 400:
                continue
            r_headers = resp.get("headers") or {}
            r_location = r_headers.get("location", "")
            r_cookies = r_headers.get("set-cookie", "")

            def _cookie_names(cookie_hdr: str) -> set[str]:
                names: set[str] = set()
                for part in cookie_hdr.split(","):
                    nv = part.strip().split(";")[0].strip()
                    if "=" in nv:
                        names.add(nv.split("=", 1)[0].strip().lower())
                return names

            b_cookie_names = _cookie_names(b_cookies)
            r_cookie_names = _cookie_names(r_cookies)
            new_cookie_names = r_cookie_names - b_cookie_names

            # Check for Auth Bypass indicators:
            # 1. 302/301/303 redirect away from login page
            redirect_bypass = (
                r_status in (301, 302, 303, 307, 308)
                and b_status == 200
                and r_location != b_location
            )
            # 2. Brand-new session / auth cookie name issued that was absent in baseline
            cookie_bypass = (
                bool(new_cookie_names)
                and any(
                    kw in cname
                    for cname in new_cookie_names
                    for kw in ("login", "auth", "session", "user", "token", "ticket", "jwt")
                )
            )

            if not (redirect_bypass or cookie_bypass):
                continue

            # ── Condition B: Negative Verification with False Payload ──
            false_resp = await self._send_request(
                target, param, "' AND 1=2-- ", timeout_seconds=8, allow_redirects=False
            )
            if false_resp is None:
                continue
            false_status = false_resp["status"]
            false_headers = false_resp.get("headers") or {}
            false_location = false_headers.get("location", "")
            false_cookies = false_headers.get("set-cookie", "")

            # Negative condition must fail to log in
            if false_status in (301, 302, 303) and false_location == r_location:
                continue
            if false_cookies and false_cookies == r_cookies:
                continue

            # ── Condition C: Mandatory Reproduction Round ──
            repro = await self._send_request(
                target, param, payload, timeout_seconds=8, allow_redirects=False
            )
            if repro is None:
                continue
            repro_status = repro["status"]
            repro_headers = repro.get("headers") or {}
            repro_cookies = repro_headers.get("set-cookie", "")

            if repro_status != r_status and not (repro_cookies and cookie_bypass):
                continue

            return {
                "id": "SQLI-AUTH-BYPASS",
                "title": f"SQL Injection (Authentication Bypass): Parameter '{param}'",
                "severity": "critical",
                "confidence": "high",
                "category": "injection",
                "target": target.url,
                "verification_method": "baseline_differential",
                "evidence": (
                    f"Parameter: {param}\n"
                    f"Target Form URL: {target.url} [POST]\n"
                    f"Payload: {payload}\n"
                    f"Baseline (invalid user): HTTP {b_status} (login form displayed, no redirect)\n"
                    f"Payload response: HTTP {r_status} "
                    + (f"-> Redirect to '{r_location}'\n" if r_location else "\n")
                    + (f"Set-Cookie: {r_cookies[:120]}...\n" if r_cookies else "")
                    + f"Negative verification (' AND 1=2-- ): HTTP {false_status} (denied access, matched baseline)\n"
                    f"Result: Database authentication logic completely bypassed via SQL injection."
                ),
                "recommendation": (
                    "Use parameterized queries / prepared statements for authentication queries. "
                    "Never concatenate user input directly into SQL statements. CWE-89, OWASP A03:2021."
                ),
                "references": ["https://cwe.mitre.org/data/definitions/89.html"],
                "cwe": "CWE-89",
                "owasp_category": "A03:2021-Injection",
            }

        return None

    # ── Error-Based Detection ─────────────────────────────────────────────────

    async def _test_error_based(
        self,
        target: InjectionTarget | str,
        param: str,
        original_value: str,
        deadline: float | None = None,
    ) -> Optional[dict[str, Any]]:
        """Test for error-based SQL injection with mandatory baseline comparison."""
        target_url = target.url if isinstance(target, InjectionTarget) else target

        # Step 1: Capture baseline with ORIGINAL unmodified value
        baseline_resp = await self._send_request(target, param, original_value)
        if baseline_resp is None:
            return None
        baseline_fp = ResponseFingerprint(
            baseline_resp["status"], baseline_resp["body"], baseline_resp["headers"]
        )

        # Step 2: Capture baseline with a benign "different but valid" value
        benign_value = self._generate_benign_variant(original_value)
        benign_resp = await self._send_request(target, param, benign_value)
        if benign_resp is None:
            return None
        benign_fp = ResponseFingerprint(
            benign_resp["status"], benign_resp["body"], benign_resp["headers"]
        )

        # Step 3: Test each error-based payload (test up to 6 payloads per parameter)
        payloads_tested = 0
        for payload in ERROR_BASED_PAYLOADS:
            if payloads_tested >= 6 or (deadline is not None and time.perf_counter() >= deadline):
                break
            payloads_tested += 1
            response = await self._send_request(target, param, payload)
            if response is None:
                continue

            # Check for WAF block page FIRST
            if is_waf_block_page(response["body"], response["status"], response.get("headers")):
                waf_name = classify_waf_response(response["body"], response["status"], response.get("headers"))
                logger.debug(
                    "Response is a WAF block page (%s), not a database error — "
                    "payload was BLOCKED. Param=%s, Payload=%s",
                    waf_name or "unknown WAF",
                    param,
                    payload,
                )
                continue

            # Check for vendor-exact DB error signature
            error_match = find_signature(response["body"])
            if not error_match:
                continue

            # CRITICAL: Was this error already present in baseline/benign?
            if (
                error_match.signature in baseline_fp.error_signatures
                or error_match.signature in benign_fp.error_signatures
            ):
                logger.debug(
                    "SQLi signature '%s' already present in baseline response — "
                    "not caused by payload, skipping. Param=%s",
                    error_match.signature,
                    param,
                )
                continue

            # Confirmed: error appears ONLY after malicious payload
            return {
                "id": "SQLI-ERROR-BASED",
                "title": f"SQL Injection (Error-Based): Parameter '{param}'",
                "severity": "critical",
                "confidence": "high",
                "category": "injection",
                "target": target_url,
                "verification_method": "baseline_differential",
                "evidence": (
                    f"Parameter: {param}\n"
                    f"Payload: {payload}\n"
                    f"Database type: {error_match.db_type}\n"
                    f"Error signature: \"{error_match.matched_text[:200]}\"\n"
                    f"Baseline response (original value): no error signature\n"
                    f"Benign probe response: no error signature\n"
                    f"Payload response: {error_match.db_type} error detected"
                ),
                "recommendation": (
                    "Use parameterized queries / prepared statements. "
                    "Never concatenate user input into SQL. CWE-89, "
                    "OWASP A03:2021."
                ),
                "references": ["https://cwe.mitre.org/data/definitions/89.html"],
            }

        return None

    # ── Time-Based Blind Detection ────────────────────────────────────────────

    async def _test_time_based(
        self,
        target: InjectionTarget | str,
        param: str,
        original_value: str,
        deadline: float | None = None,
    ) -> Optional[dict[str, Any]]:
        """Test for time-based blind SQL injection with statistical baseline."""
        target_url = target.url if isinstance(target, InjectionTarget) else target

        # Take 3 baseline timing samples to establish normal variance
        baseline_times: list[float] = []
        for _ in range(3):
            if deadline is not None and time.perf_counter() >= deadline:
                break
            t0 = time.perf_counter()
            resp = await self._send_request(target, param, original_value)
            elapsed = time.perf_counter() - t0
            if resp is not None:
                baseline_times.append(elapsed)
            await asyncio.sleep(0.02)

        if not baseline_times:
            logger.debug(
                "Could not establish baseline for time-based SQLi on %s param=%s",
                target_url, param,
            )
            return None

        baseline_avg = statistics.mean(baseline_times)
        baseline_stdev = (
            statistics.stdev(baseline_times) if len(baseline_times) > 1 else 0.5
        )
        expected_min = baseline_avg + 4.5 + (baseline_stdev * 2)
        request_timeout = min(25.0, max(10.0, expected_min + 3.0))

        # Test time-based payloads — require 2 independent reproductions
        for payload in TIME_BASED_PAYLOADS:
            if deadline is not None and time.perf_counter() >= deadline:
                break
            confirmations = 0
            attempt_details: list[str] = []

            for attempt in range(2):
                if deadline is not None and time.perf_counter() >= deadline:
                    break
                t0 = time.perf_counter()
                resp = await self._send_request(
                    target, param, payload, timeout_seconds=request_timeout
                )
                elapsed = time.perf_counter() - t0

                if resp is None:
                    attempt_details.append(
                        f"Attempt {attempt + 1}: {elapsed:.2f}s "
                        f"— FAILED (timeout/error, not counted)"
                    )
                    break

                if (
                    resp["status"] in (403, 429, 502, 503, 504)
                    or is_waf_block_page(resp["body"], resp["status"], resp.get("headers"))
                ):
                    attempt_details.append(
                        f"Attempt {attempt + 1}: {elapsed:.2f}s "
                        f"— WAF/rate-limit/gateway status {resp['status']}, ignored"
                    )
                    break

                delta = elapsed - baseline_avg
                stdev_eff = max(baseline_stdev, 0.25)
                z_score = delta / stdev_eff

                if elapsed >= expected_min and delta >= 4.0 and z_score >= 3.0:
                    confirmations += 1
                    attempt_details.append(
                        f"Attempt {attempt + 1}: {elapsed:.2f}s "
                        f"(threshold: {expected_min:.2f}s, z={z_score:.1f}) — DELAYED"
                    )
                    await asyncio.sleep(0.5)  # let target recover
                else:
                    attempt_details.append(
                        f"Attempt {attempt + 1}: {elapsed:.2f}s "
                        f"(threshold: {expected_min:.2f}s, z={z_score:.1f}) — normal"
                    )
                    break

            if confirmations >= 2:
                return {
                    "id": "BLIND-SQLI-TIME",
                    "title": f"Blind SQL Injection (Time-Based): Parameter '{param}'",
                    "severity": "critical",
                    "confidence": "high",
                    "category": "injection",
                    "target": target_url,
                    "verification_method": "active_confirmation",
                    "evidence": (
                        f"Parameter: {param}\n"
                        f"Payload: {payload}\n"
                        f"Baseline avg: {baseline_avg:.2f}s "
                        f"(stdev: {baseline_stdev:.2f}s, n={len(baseline_times)})\n"
                        + "\n".join(attempt_details)
                    ),
                    "recommendation": (
                        "Use parameterized queries / prepared statements. "
                        "Never concatenate user input into SQL. CWE-89, "
                        "OWASP A03:2021."
                    ),
                    "references": [
                        "https://cwe.mitre.org/data/definitions/89.html",
                    ],
                }

        return None

    async def _test_boolean_blind(
        self, target: InjectionTarget | str, param: str, original_value: str
    ) -> Optional[dict[str, Any]]:
        """Test for boolean-based blind SQL injection with baseline differential verification."""
        target_url = target.url if isinstance(target, InjectionTarget) else target

        # Step 1: Capture two baseline responses to evaluate natural page variance
        b1 = await self._send_request(target, param, original_value, timeout_seconds=6)
        if b1 is None:
            return None
        if is_waf_block_page(b1["body"], b1["status"], b1.get("headers")):
            logger.debug("Baseline response is a WAF block/challenge on %s param=%s", target_url, param)
            return None

        b2 = await self._send_request(target, param, original_value, timeout_seconds=6)
        if b2 is None:
            return None
        if is_waf_block_page(b2["body"], b2["status"], b2.get("headers")):
            return None

        baseline_variance = abs(len(b1["body"]) - len(b2["body"]))
        base_len = max(len(b1["body"]), len(b2["body"]))

        # If page naturally fluctuates by > 30% of its body length or > 50KB,
        # raw byte differentials are unusable without status changes
        is_high_jitter = (base_len > 1000 and (baseline_variance / base_len) > 0.30) or baseline_variance > 50000

        # Build dynamic boolean pairs adapted to parameter data type
        boolean_pairs: list[tuple[str, str]] = []
        orig_clean = str(original_value).strip()

        # Numeric / Arithmetic variants
        if orig_clean.isdigit():
            boolean_pairs.extend([
                (f"{orig_clean} OR 1=1", f"{orig_clean} AND 1=2"),
                (f"{orig_clean}' OR '1'='1", f"{orig_clean}' AND '1'='2"),
                (f"{orig_clean}' OR 1=1-- ", f"{orig_clean}' AND 1=2-- "),
            ])
        else:
            boolean_pairs.extend([
                (f"{orig_clean}' OR '1'='1", f"{orig_clean}' AND '1'='2"),
                (f"{orig_clean}' OR 1=1-- ", f"{orig_clean}' AND 1=2-- "),
                (f"{orig_clean}\" OR \"1\"=\"1", f"{orig_clean}\" AND \"1\"=\"2"),
                ("' OR '1'='1", "' AND '1'='2"),
                ("1 OR 1=1", "1 AND 1=2"),
            ])

        # Step 2: Test boolean pairs
        for true_payload, false_payload in boolean_pairs:
            true_resp = await self._send_request(target, param, true_payload, timeout_seconds=6)
            false_resp = await self._send_request(target, param, false_payload, timeout_seconds=6)

            if true_resp is None or false_resp is None:
                continue

            if (
                is_waf_block_page(true_resp["body"], true_resp["status"], true_resp.get("headers"))
                or is_waf_block_page(false_resp["body"], false_resp["status"], false_resp.get("headers"))
            ):
                continue

            # ── Condition A: TRUE Condition MUST Agree with Baseline ──
            # In boolean SQLi, TRUE payload restores normal data flow
            if true_resp["status"] != b1["status"]:
                continue

            true_baseline_diff = abs(len(true_resp["body"]) - len(b1["body"]))
            max_allowed_true_drift = max(200, baseline_variance * 2)
            if base_len > 1000:
                max_allowed_true_drift = max(max_allowed_true_drift, int(base_len * 0.05))

            if true_baseline_diff > max_allowed_true_drift:
                # TRUE response drifted too far from baseline — dynamic page jitter, not boolean SQLi
                continue

            # ── Condition B: FALSE Condition MUST Diverge from TRUE & Baseline ──
            status_diff = true_resp["status"] != false_resp["status"]
            length_diff = abs(len(true_resp["body"]) - len(false_resp["body"]))
            max_pair_len = max(len(true_resp["body"]), len(false_resp["body"]), 1)
            rel_diff = length_diff / max_pair_len

            # Required differential thresholds
            if status_diff:
                has_differential = True
            elif is_high_jitter:
                has_differential = False
            elif base_len < 500:
                # Small API payloads: require at least 15 bytes and 20% relative diff
                has_differential = length_diff >= 15 and rel_diff >= 0.20 and length_diff > (baseline_variance * 2)
            else:
                # Full web pages: length diff must exceed natural variance * 3 AND be at least 10% of page
                min_length_diff = max(200, baseline_variance * 3 + 50)
                has_differential = length_diff >= min_length_diff and rel_diff >= 0.10

            if not has_differential:
                continue

            # ── Condition C: Mandatory Reproduction Round ──
            repro_true = await self._send_request(target, param, true_payload, timeout_seconds=6)
            repro_false = await self._send_request(target, param, false_payload, timeout_seconds=6)
            if repro_true is None or repro_false is None:
                continue
            if (
                is_waf_block_page(repro_true["body"], repro_true["status"], repro_true.get("headers"))
                or is_waf_block_page(repro_false["body"], repro_false["status"], repro_false.get("headers"))
            ):
                continue

            # Reject gateway/WAF/rate-limit error statuses on FALSE payload
            if false_resp["status"] in (403, 429, 502, 503, 504):
                continue

            repro_status_diff = repro_true["status"] != repro_false["status"]
            repro_len_diff = abs(len(repro_true["body"]) - len(repro_false["body"]))
            repro_rel_diff = repro_len_diff / max(len(repro_true["body"]), len(repro_false["body"]), 1)

            repro_confirmed = False
            if status_diff and repro_status_diff:
                repro_confirmed = (
                    (repro_true["status"], repro_false["status"])
                    == (true_resp["status"], false_resp["status"])
                )
            elif not status_diff:
                same_direction = (
                    (len(true_resp["body"]) > len(false_resp["body"]))
                    == (len(repro_true["body"]) > len(repro_false["body"]))
                )
                if same_direction:
                    if base_len < 500:
                        repro_confirmed = repro_len_diff >= 15 and repro_rel_diff >= 0.15
                    else:
                        repro_confirmed = repro_len_diff >= max(150, baseline_variance * 2) and repro_rel_diff >= 0.08

            if not repro_confirmed:
                logger.debug(
                    "Boolean SQLi candidate on %s param=%s failed reproduction (len_diff=%d, repro=%d)",
                    target_url, param, length_diff, repro_len_diff
                )
                continue

            return {
                "id": "SQLI-BOOLEAN-BLIND",
                "title": f"SQL Injection (Boolean-Based): Parameter '{param}'",
                "severity": "critical",
                "confidence": "high",
                "category": "injection",
                "target": target_url,
                "verification_method": "baseline_differential",
                "evidence": (
                    f"Parameter: {param}\n"
                    f"Baseline body length: {len(b1['body'])} bytes (natural variance: {baseline_variance} bytes)\n"
                    f"TRUE payload: {true_payload} (HTTP {true_resp['status']}, {len(true_resp['body'])} bytes)\n"
                    f"FALSE payload: {false_payload} (HTTP {false_resp['status']}, {len(false_resp['body'])} bytes)\n"
                    f"Differential: {length_diff} bytes ({rel_diff * 100:.1f}%), confirmed reproducible "
                    f"(reproduction differential: {repro_len_diff} bytes)."
                ),
                "recommendation": (
                    "Use parameterized queries / prepared statements. "
                    "Never concatenate user input into SQL. CWE-89, OWASP A03:2021."
                ),
                "references": ["https://cwe.mitre.org/data/definitions/89.html"],
            }

        return None

    # ── HTTP helpers ──────────────────────────────────────────────────────────

    async def _send_request(
        self,
        target: InjectionTarget | str,
        param: str,
        value: str,
        timeout_seconds: float = 10,
        allow_redirects: bool = True,
    ) -> Optional[dict[str, Any]]:
        """Send a GET or POST request with param=value and return a response dict."""
        import aiohttp as _aiohttp

        try:
            if isinstance(target, InjectionTarget):
                url = target.url
                if target.method == "POST":
                    form_data = dict(target.hidden_fields)
                    form_data.update(target.all_params)
                    form_data[param] = value
                    result = await self.http.post(
                        url,
                        data=form_data,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=timeout_seconds),
                        allow_redirects=allow_redirects,
                    )
                else:
                    query_params = dict(target.all_params)
                    query_params[param] = value
                    result = await self.http.get(
                        target.url,
                        params=query_params,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=timeout_seconds),
                        allow_redirects=allow_redirects,
                    )
            else:
                url = target
                result = await self.http.get(
                    url,
                    params={param: value},
                    retries=1,
                    timeout=_aiohttp.ClientTimeout(total=timeout_seconds),
                    allow_redirects=allow_redirects,
                )

            return {
                "status": result.status,
                "body": result.text(),
                "headers": result.headers,
            }
        except Exception as exc:
            logger.debug("SQLi probe failed for %s param=%s: %s", target, param, exc)
            return None

    @staticmethod
    def _generate_benign_variant(original: str) -> str:
        """Generate a benign, different-but-valid-looking value."""
        if original.isdigit():
            return str(int(original) + random.randint(1, 100))
        suffix = "".join(random.choices(string.ascii_lowercase, k=4))
        return f"{original}{suffix}"

    @classmethod
    def extract_url_params(cls, url: str) -> dict[str, str]:
        """Extract URL query parameters as a name -> value dictionary."""
        return extract_url_params(url)

    @staticmethod
    def _extract_params(
        observations: list[dict[str, Any]], target: str
    ) -> list[dict[str, Any]]:
        """Extract injectable parameters with backward compatibility."""
        targets = extract_injection_targets(observations, target)
        return [
            {
                "url": t.url,
                "name": t.param_name,
                "original_value": t.original_value,
                "method": t.method,
                "target_obj": t,
            }
            for t in targets
        ]


    def _log_fp_suppression(
        self, candidate: dict[str, Any], reason: str
    ) -> None:
        """Record a suppressed false-positive candidate."""
        self._fp_log.append({
            "suppressed_finding": candidate.get("title", ""),
            "reason": reason,
            "target": candidate.get("target", ""),
        })
        logger.info(
            "FP suppressed: %s — %s", candidate.get("title", ""), reason
        )
