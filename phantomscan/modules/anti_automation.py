"""Module 7 — Login Anti-Automation Tester.

Tests login endpoints for brute-force protection mechanisms:
CAPTCHA presence, rate limiting, and account lockout detection.
Uses obviously invalid credentials — never attempts real credential stuffing.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)

_CAPTCHA_MARKERS = [
    "g-recaptcha", "h-captcha", "cf-turnstile",
    "recaptcha/api.js", "hcaptcha.com/1/api.js",
    "challenges.cloudflare.com/turnstile", "captcha-widget", "captcha_image",
]


class AntiAutomationTester:
    """Test login endpoints for brute-force protection."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(self, **kwargs: Any) -> list[dict[str, Any]]:
        """Module interface — find login pages from observations and test them."""
        observations = kwargs.get("observations", [])
        base_url = kwargs.get("base_url", "")

        # Try to find login URLs from crawled pages and observations
        _NON_LOGIN_SUBPATHS = ("/logout", "/signout", "/callback", "/saml", "/sso", "/forgot", "/reset", "/userinfo")
        login_urls: list[str] = []
        for obs in observations:
            name = obs.get("name", "")
            if name in ("discovered_urls", "parameterized_urls", "crawled_urls", "interesting_urls"):
                urls = obs.get("value", [])
                if isinstance(urls, list):
                    for url in urls:
                        url_str = url if isinstance(url, str) else str(url)
                        url_low = url_str.lower()
                        if any(skip in url_low for skip in _NON_LOGIN_SUBPATHS):
                            continue
                        if any(kw in url_low for kw in [
                            "/login", "/signin", "/auth", "/account/login",
                            "/user/login", "/wp-login", "/admin/login",
                        ]):
                            login_urls.append(url_str)
            elif name == "discovered_forms":
                forms = obs.get("value", [])
                if isinstance(forms, list):
                    for f in forms:
                        if isinstance(f, dict):
                            act = f.get("action", "")
                            act_low = act.lower()
                            if any(skip in act_low for skip in _NON_LOGIN_SUBPATHS):
                                continue
                            if any(kw in act_low for kw in ["login", "signin", "auth"]):
                                login_urls.append(act)

        # Also check common login paths concurrently if none found
        if not login_urls and base_url:
            async def probe_login_path(path: str) -> str | None:
                url = f"{base_url.rstrip('/')}{path}"
                try:
                    resp = await self.http.get(url, retries=1, allow_redirects=False)
                    if getattr(resp, "status", 0) == 200:
                        return url
                except Exception:
                    pass
                return None

            common_paths = ["/login.php", "/login", "/signin", "/auth/login", "/wp-login.php", "/admin", "/rest/user/login"]
            probe_results = await asyncio.gather(*(probe_login_path(p) for p in common_paths), return_exceptions=True)
            for r in probe_results:
                if isinstance(r, str) and r:
                    login_urls.append(r)

        findings: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        unique_urls = []
        for u in login_urls:
            if u not in seen_urls:
                seen_urls.add(u)
                unique_urls.append(u)

        test_results = await asyncio.gather(*(self.test(u) for u in unique_urls[:3]), return_exceptions=True)
        for r in test_results:
            if isinstance(r, list):
                findings.extend(r)

        return findings

    async def test(self, login_url: str) -> list[dict[str, Any]]:
        """Test a specific login URL for anti-automation protections."""
        findings: list[dict[str, Any]] = []

        # Skip OAuth / SSO authorization redirect endpoints entirely.
        # These pages delegate authentication to an external IdP — sending
        # credential payloads to them is meaningless and produces false positives.
        _OAUTH_SKIP_INDICATORS = (
            "/oauth/authorize", "/oauth2/authorize", "/auth/authorize",
            "/login/oauth", "/oidc/", "redirect_uri=", "client_id=",
            "response_type=", "code_challenge=",
        )
        login_lower = login_url.lower()
        if any(ind in login_lower for ind in _OAUTH_SKIP_INDICATORS):
            logger.debug("Skipping OAuth authorization endpoint: %s", login_url)
            return findings


        # Test 1: CAPTCHA presence check & verify endpoint is an actual live login interface
        from phantomscan.modules.waf_detector import is_waf_block_page
        has_captcha = False
        try:
            resp = await self.http.get(login_url, retries=1)
            status_init = getattr(resp, "status", 200)
            body = resp.text() if hasattr(resp, "text") and callable(resp.text) else getattr(resp, "body", "")
            if isinstance(body, bytes):
                body = body.decode("utf-8", errors="ignore")
            hdrs_init = getattr(resp, "headers", {}) or {}
            if status_init >= 400 or is_waf_block_page(str(body), status_init, hdrs_init):
                return findings
            body_lower = str(body).lower()

            has_captcha = any(marker in body_lower for marker in _CAPTCHA_MARKERS)
        except Exception as exc:
            logger.debug("Failed to fetch login page %s: %s", login_url, exc)
            return findings

        # Extract hidden tokens from login page (e.g. __VIEWSTATE, CSRF tokens)
        import re
        hidden_tokens: dict[str, str] = {}
        if body:
            hiddens = re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', body, re.IGNORECASE)
            for h in hiddens:
                n_m = re.search(r'name=["\']([^"\']+)["\']', h, re.IGNORECASE)
                v_m = re.search(r'value=["\']([^"\']*)["\']', h, re.IGNORECASE)
                if n_m:
                    hidden_tokens[n_m.group(1)] = v_m.group(1) if v_m else ""

        def _build_cred_payload(u_val: str, p_val: str) -> dict[str, str]:
            p = dict(hidden_tokens)
            p.update({
                "tfUName": u_val,
                "tfUPass": p_val,
                "tbUsername": u_val,
                "tbPassword": p_val,
                "username": u_val,
                "password": p_val,
                "user": u_val,
                "pass": p_val,
                "email": f"{u_val}@example.com",
                "btnLogin": "Login",
                "login": "Login",
                "submit": "Submit",
            })
            return p

        def _resp_body_lower(r_obj: Any) -> str:
            txt = r_obj.text() if hasattr(r_obj, "text") and callable(r_obj.text) else getattr(r_obj, "body", "")
            if isinstance(txt, bytes):
                txt = txt.decode("utf-8", errors="ignore")
            return str(txt or "").lower()

        # Establish guaranteed-invalid baseline before testing default credentials
        base_status = 0
        base_body_lower = ""
        base_cookies: dict[str, Any] = {}
        base_location = ""
        try:
            base_resp = await self.http.post(
                login_url,
                data=_build_cred_payload("phantomscan_invalid_user_9x7", "Ph4nt0m_BadPass_987654!"),
                retries=1,
            )
            base_status = getattr(base_resp, "status", 0)
            base_body_lower = _resp_body_lower(base_resp)
            base_cookies = dict(getattr(base_resp, "cookies", {}) or {})
            base_location = str((getattr(base_resp, "headers", {}) or {}).get("location", "")).lower()
        except Exception:
            pass

        _FAILURE_MARKERS = (
            "invalid", "incorrect", "failed", "wrong", "bad credentials",
            "unauthorized", "access denied", "try again", "locked", "too many",
            "rate limit", "captcha", "blocked", "forbidden",
        )
        _SUCCESS_MARKERS = ("logout", "sign out", "welcome,", "dashboard")

        # Test 2: Default & Weak Credentials Audit (safe top standard pairs)
        default_pairs = [
            ("test", "test"),
            ("admin", "admin"),
            ("admin", "password"),
            ("guest", "guest"),
            ("demo", "demo"),
        ]
        for u_cand, p_cand in default_pairs:
            try:
                cred_payload = _build_cred_payload(u_cand, p_cand)
                resp_cred = await self.http.post(login_url, data=cred_payload, retries=1)
                cred_status = getattr(resp_cred, "status", 0)
                if cred_status >= 400:
                    continue
                cred_body_lower = _resp_body_lower(resp_cred)
                cred_hdrs = getattr(resp_cred, "headers", {}) or {}
                if is_waf_block_page(cred_body_lower, cred_status, cred_hdrs):
                    continue
                if any(fm in cred_body_lower for fm in _FAILURE_MARKERS) and not any(
                    sm in cred_body_lower and sm not in base_body_lower for sm in _SUCCESS_MARKERS
                ):
                    continue

                # Indicators of accepted default credentials relative to negative baseline
                cookies = dict(getattr(resp_cred, "cookies", {}) or {})
                new_auth_cookies = [
                    c for c in cookies
                    if c not in base_cookies
                    and not any(ig in c.lower() for ig in ("csrf", "xsrf", "captcha"))
                    and any(k in c.lower() for k in ("auth", "session", "token", "jwt"))
                ]
                has_new_success_text = any(
                    sm in cred_body_lower and sm not in base_body_lower for sm in _SUCCESS_MARKERS
                )
                cred_location = str(cred_hdrs.get("location", "")).lower()
                has_meaningful_redirect = bool(
                    cred_status in (301, 302, 303)
                    and cred_location
                    and cred_location != base_location
                    and not any(bad in cred_location for bad in ("error", "fail", "login", "signin", "captcha", "locked"))
                )

                if new_auth_cookies or has_new_success_text or has_meaningful_redirect:
                    findings.append({
                        "id": "AUTH-DEFAULT-CREDENTIALS",
                        "title": f"Default / Weak Credentials Accepted: '{u_cand}'",
                        "severity": "high",
                        "confidence": "high",
                        "category": "authentication",
                        "target": login_url,
                        "verification_method": "baseline_differential",
                        "evidence": (
                            f"Login endpoint at {login_url} accepted common default credentials: '{u_cand}:{p_cand}'\n"
                            f"HTTP Status: {cred_status} (baseline: {base_status})\n"
                            f"Session cookies set: {list(cookies.keys())}"
                        ),
                        "recommendation": (
                            "Enforce strong password policies and disable default/test accounts. "
                            "Require multi-factor authentication (MFA). CWE-1392, CWE-798, OWASP A07:2021."
                        ),
                        "references": [
                            "https://cwe.mitre.org/data/definitions/1392.html",
                            "https://cwe.mitre.org/data/definitions/798.html",
                            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
                        ],
                        "module": "anti_automation",
                    })
                    break
            except Exception as e:
                logger.debug("Default credential probe error: %s", e)

        # Test 3: Rapid login attempts with obviously invalid credentials
        # (safe — tests rate limiting and brute force protection)
        attempt_results: list[dict[str, Any]] = []
        dynamic_throttled = False
        for i in range(5):
            try:
                t1 = time.monotonic()
                payload = dict(hidden_tokens)
                payload.update({
                    "tfUName": f"phantomscan_test_{i}",
                    "tfUPass": "invalid_test_only",
                    "tbUsername": f"phantomscan_test_{i}",
                    "tbPassword": "invalid_test_only",
                    "username": f"phantomscan_test_{i}",
                    "password": "invalid_test_only",
                    "email": f"phantomscan_test_{i}@invalid.test",
                    "btnLogin": "Login",
                })
                resp = await self.http.post(
                    login_url,
                    data=payload,
                    retries=1,
                )
                elapsed = time.monotonic() - t1
                st = getattr(resp, "status", 0)
                r_body = _resp_body_lower(resp)
                r_hdrs = getattr(resp, "headers", {}) or {}
                if st in (429, 404, 405) or st >= 500 or is_waf_block_page(r_body, st, r_hdrs):
                    dynamic_throttled = True
                if any(lock_kw in r_body for lock_kw in ("account locked", "too many attempts", "rate limit", "try again later", "throttled", "g-recaptcha", "cf-turnstile")):
                    dynamic_throttled = True
                attempt_results.append({
                    "attempt": i + 1,
                    "status": st,
                    "time": round(elapsed, 3),
                })
            except Exception:
                attempt_results.append({
                    "attempt": i + 1,
                    "status": 0,
                    "time": 0,
                })
            await asyncio.sleep(0.3)

        # Analyze: are all attempts identical? (no throttling/lockout)
        statuses = [r["status"] for r in attempt_results if r["status"] > 0]
        times = [r["time"] for r in attempt_results if r["time"] > 0]

        if not dynamic_throttled and len(set(statuses)) <= 1 and not has_captcha and len(statuses) >= 4:
            # Check for progressive delay (rate limiting via timing)
            has_progressive_delay = False
            if len(times) >= 3:
                avg_first = sum(times[:2]) / 2
                avg_last = sum(times[-2:]) / 2
                if avg_last > avg_first * 2:
                    has_progressive_delay = True

            if not has_progressive_delay:
                # Detect OAuth endpoints — rate limiting is handled server-side
                # at the identity provider (IdP), not at the authorization page.
                # Status 200 on an OAuth page means "authorization form served",
                # not "login accepted".
                _OAUTH_INDICATORS = [
                    "redirect_uri", "client_id", "response_type", "scope",
                    "state", "code_challenge", "nonce", "oauth", "authorize",
                    "openid", "oidc",
                ]
                login_url_lower = login_url.lower()
                is_oauth = any(ind in login_url_lower for ind in _OAUTH_INDICATORS)

                finding_severity = "info" if is_oauth else "medium"
                finding_title = (
                    "OAuth Login Endpoint — Rate Limiting Evaluated at IdP"
                    if is_oauth
                    else "No Rate Limiting or Brute-Force Protection on Login"
                )
                evidence_extra = (
                    "\nNote: This is an OAuth authorization endpoint. Rate limiting "
                    "and brute-force protection are typically enforced by the identity "
                    "provider (IdP) server-side, not visible at the client."
                ) if is_oauth else ""

                findings.append({
                    "id": "AUTH-NO-BRUTE-FORCE-PROTECTION",
                    "title": finding_title,
                    "severity": finding_severity,
                    "confidence": "medium",
                    "category": "authentication",
                    "target": login_url,
                    "verification_method": "active_confirmation",
                    "evidence": (
                        f"5 rapid login attempts, all returned status {statuses[0] if statuses else 'N/A'}\n"
                        f"No CAPTCHA detected in login page\n"
                        f"No progressive delay observed\n"
                        f"Response times: {[r['time'] for r in attempt_results]}"
                        f"{evidence_extra}"
                    ),
                    "recommendation": (
                        "Implement rate limiting, CAPTCHA after failed attempts, "
                        "or progressive account lockout. Consider using "
                        "OWASP recommendations for credential stuffing prevention."
                    ),
                    "references": ["CWE-307"],
                    "module": "anti_automation",
                })

        # Test 3: Report CAPTCHA presence (informational)
        if has_captcha:
            findings.append({
                "id": "AUTH-CAPTCHA-PRESENT",
                "title": "CAPTCHA Present on Login (Informational)",
                "severity": "info",
                "confidence": "high",
                "category": "authentication",
                "target": login_url,
                "verification_method": "passive_observation",
                "evidence": "CAPTCHA marker found in login page HTML",
                "recommendation": (
                    "Verify CAPTCHA cannot be bypassed via direct API calls "
                    "that skip the CAPTCHA widget."
                ),
                "references": ["CWE-799"],
                "module": "anti_automation",
            })

        return findings
