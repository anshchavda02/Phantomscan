"""Module 15 — Authenticated Scan with Session Management.

Provides session management for authenticated scanning: login-form
auto-detection, session fixation tests, concurrent session limits,
and session health monitoring.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)


@dataclass
class AuthSession:
    """Holds authentication state for an active scan session."""
    cookies: dict[str, str] = field(default_factory=dict)
    token: str = ""
    token_type: str = "Bearer"
    csrf_token: str = ""
    is_valid: bool = False

    @property
    def auth_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization"] = f"{self.token_type} {self.token}"
        if self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
        return headers


_LOGIN_PATHS = [
    "/Login.aspx", "/login.aspx", "/login.php", "/login", "/signin", "/auth/login",
    "/api/login", "/api/auth/login", "/api/v1/login", "/api/auth/signin",
    "/account/login", "/user/login", "/user/login.php", "/admin/login.php",
]


class AuthSessionManager:
    """Manage authenticated scanning sessions and detect session flaws."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http
        self.session: AuthSession = AuthSession()

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        auth_cookie: str | None = None,
        auth_token: str | None = None,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")

        # Initialize session from provided credentials
        if auth_cookie:
            self._parse_cookies(auth_cookie)
            self.session.is_valid = True
        if auth_token:
            self.session.token = auth_token
            self.session.is_valid = True

        # Test 1: Detect login forms
        login_url = await self._detect_login(target, observations)
        if login_url:
            findings.append({
                "id": "AUTH-LOGIN-DETECTED",
                "title": "Login Form Detected",
                "severity": "info",
                "confidence": "high",
                "category": "auth",
                "target": login_url,
                "evidence": f"Login endpoint found at: {login_url}",
                "recommendation": "Ensure login forms use HTTPS, rate-limiting, and CSRF protection.",
            })

            # If not yet authenticated, audit login form for default credentials
            if not self.session.is_valid:
                default_cred_finding = await self._audit_default_credentials(login_url)
                if default_cred_finding:
                    findings.append(default_cred_finding)

        # Test 2: Session fixation
        fixation = await self._test_session_fixation(target)
        if fixation:
            findings.append(fixation)

        # Test 3: Session invalidation on logout
        if self.session.is_valid:
            logout = await self._test_session_invalidation(target)
            if logout:
                findings.append(logout)

        # Test 4: Concurrent session test
        concurrent = await self._test_concurrent_sessions(target)
        if concurrent:
            findings.append(concurrent)

        return findings

    async def _audit_default_credentials(self, login_url: str) -> dict[str, Any] | None:
        """Safe non-destructive probe for standard default accounts using negative baseline comparison."""
        try:
            get_resp = await self.http.get(login_url, retries=1)
            body = get_resp.text() if hasattr(get_resp, "text") and callable(get_resp.text) else getattr(get_resp, "body", "")
            if isinstance(body, bytes):
                body = body.decode("utf-8", errors="replace")
            hidden_tokens: dict[str, str] = {}
            is_json_api = "/api/" in login_url.lower() or "json" in str(getattr(get_resp, "content_type", "")).lower()
            if body:
                hiddens = re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', str(body), re.IGNORECASE)
                for h in hiddens:
                    n_m = re.search(r'name=["\']([^"\']+)["\']', h, re.IGNORECASE)
                    v_m = re.search(r'value=["\']([^"\']*)["\']', h, re.IGNORECASE)
                    if n_m:
                        hidden_tokens[n_m.group(1)] = v_m.group(1) if v_m else ""

            def _build_creds_payload(u_val: str, p_val: str) -> dict[str, str]:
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

            async def _send_login(u_val: str, p_val: str):
                if is_json_api:
                    return await self.http.post(
                        login_url,
                        json={"username": u_val, "password": p_val, "email": f"{u_val}@example.com"},
                        retries=1,
                    )
                return await self.http.post(login_url, data=_build_creds_payload(u_val, p_val), retries=1)

            def _extract_text(resp_obj: Any) -> str:
                if hasattr(resp_obj, "text") and callable(resp_obj.text):
                    return str(resp_obj.text()).lower()
                raw = getattr(resp_obj, "body", "")
                return raw.decode("utf-8", errors="replace").lower() if isinstance(raw, bytes) else str(raw or "").lower()

            # Establish guaranteed-invalid negative baseline so redirects, CSRF/session cookies,
            # or navbar labels like "My Account" never cause false positives.
            base_resp = await _send_login("phantomscan_invalid_user_9x7", "Ph4nt0m_BadPass_987654!")
            base_status = getattr(base_resp, "status", 0)
            base_text = _extract_text(base_resp)
            base_cookies = dict(getattr(base_resp, "cookies", {}) or {})
            base_url_final = str(getattr(base_resp, "url", "") or "").lower()
            base_location = str((getattr(base_resp, "headers", {}) or {}).get("location", "")).lower()

            failure_markers = (
                "invalid username", "invalid password", "invalid credentials",
                "incorrect username", "incorrect password", "wrong password",
                "login failed", "authentication failed", "bad credentials",
                "unauthorized", "access denied", "try again",
            )
            success_markers = ("logout", "sign out", "welcome,", "dashboard")

            default_pairs = [
                ("test", "test"),
                ("admin", "admin"),
                ("admin", "password"),
                ("guest", "guest"),
                ("demo", "demo"),
            ]
            for u_cand, p_cand in default_pairs:
                resp = await _send_login(u_cand, p_cand)
                status = getattr(resp, "status", 0)
                if status >= 400:
                    continue
                cookies = dict(getattr(resp, "cookies", {}) or {})
                resp_text = _extract_text(resp)
                resp_url_final = str(getattr(resp, "url", "") or "").lower()
                resp_location = str((getattr(resp, "headers", {}) or {}).get("location", "")).lower()

                if any(fm in resp_text for fm in failure_markers) and not any(
                    sm in resp_text and sm not in base_text for sm in success_markers
                ):
                    continue

                auth_cookie_names = [
                    c for c in cookies
                    if any(k in c.lower() for k in ("auth", "session", "token", "jwt", "sid"))
                ]
                new_auth_cookies = [c for c in auth_cookie_names if c not in base_cookies]

                has_new_success_text = any(sm in resp_text and sm not in base_text for sm in success_markers)
                # Meaningful redirect: destination differs from failed baseline and isn't back to login/error
                redir_target = resp_location or (resp_url_final if resp_url_final != login_url.lower() else "")
                baseline_redir = base_location or (base_url_final if base_url_final != login_url.lower() else "")
                has_meaningful_redirect = bool(
                    (status in (301, 302, 303) or (redir_target and redir_target != login_url.lower()))
                    and redir_target != baseline_redir
                    and not any(bad in redir_target for bad in ("error", "fail", "login", "signin"))
                )
                has_json_token = is_json_api and any(
                    tok in resp_text for tok in ('"token"', '"access_token"', '"jwt"', '"id_token"')
                ) and not any(tok in base_text for tok in ('"token"', '"access_token"', '"jwt"', '"id_token"'))

                if new_auth_cookies or has_new_success_text or has_meaningful_redirect or has_json_token:
                    if cookies:
                        self.session.cookies.update(cookies)
                        self.session.is_valid = True
                    return {
                        "id": "AUTH-DEFAULT-CREDENTIALS",
                        "title": f"Default Credentials Accepted on Login: '{u_cand}'",
                        "severity": "high",
                        "confidence": "high",
                        "category": "authentication",
                        "verification_method": "baseline_differential",
                        "target": login_url,
                        "evidence": (
                            f"Login endpoint at {login_url} accepted common default credentials: '{u_cand}:{p_cand}'\n"
                            f"HTTP Status: {status} (negative baseline status: {base_status})\n"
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
                    }
        except Exception as e:
            logger.debug("Default credential probe failed: %s", e)
        return None

    async def _detect_login(self, target: str, observations: list[dict[str, Any]] | None = None) -> str | None:
        # Check observations first
        if observations:
            for obs in observations:
                if obs.get("name") == "discovered_forms":
                    forms = obs.get("value", [])
                    if isinstance(forms, list):
                        for f in forms:
                            if isinstance(f, dict):
                                act = str(f.get("action", ""))
                                act_low = act.lower()
                                if any(sk in act_low for sk in ("logout", "signout", "register", "signup", "forgot", "reset")):
                                    continue
                                fields = f.get("fields", [])
                                has_pw_input = any(
                                    isinstance(fld, dict) and (
                                        str(fld.get("type", "")).lower() == "password"
                                        or any(pk in str(fld.get("name", "")).lower() for pk in ("password", "passwd", "pwd", "upass"))
                                    )
                                    for fld in fields
                                )
                                if has_pw_input:
                                    return act if act.startswith("http") else f"{target}/{act.lstrip('/')}"
        from phantomscan.modules.waf_detector import is_waf_block_page
        for path in _LOGIN_PATHS:
            url = f"{target}{path}"
            try:
                response = await self.http.get(url, retries=1, allow_redirects=False)
                body = response.text().lower()
                if is_waf_block_page(body, getattr(response, "status", 0), getattr(response, "headers", None)):
                    continue
                if response.status == 200 and (
                    'type="password"' in body
                    or "type='password'" in body
                    or re.search(r'<input[^>]+name=["\']?(?:password|pass|pwd|tfUPass|tbPassword)', body, re.I)
                ):
                    return url
            except Exception:
                continue
        return None

    async def _test_session_fixation(
        self, target: str
    ) -> dict[str, Any] | None:
        """Check if pre-login session ID persists after authentication.

        Only meaningful when an actual authenticated session exists; comparing
        two unauthenticated GETs flags CDN/CSRF/anonymous cookies falsely.
        """
        if not self.session.is_valid or not self.session.cookies:
            return None
        try:
            # Capture pre-auth anonymous cookies (bypassing session auth context)
            response1 = await self.http.get(target + "/", retries=1, headers={"Cookie": ""})
            pre_cookies = getattr(response1, "cookies", {}) or {}
            if not pre_cookies:
                return None

            # Verify if any pre-login cookie value matches the authenticated session cookie
            reused = set(pre_cookies.values()) & set(self.session.cookies.values())
            if reused and any(len(str(v)) > 10 for v in reused):
                return {
                    "id": "AUTH-SESSION-FIXATION-RISK",
                    "title": "Session Fixation Risk — Session Not Rotated",
                    "severity": "medium",
                    "confidence": "medium",
                    "category": "auth",
                    "verification_method": "baseline_differential",
                    "target": target,
                    "evidence": (
                        "Authenticated session token matches an anonymous pre-authentication cookie. "
                        "If session IDs are not regenerated after login, session fixation attacks are possible."
                    ),
                    "recommendation": (
                        "Regenerate session IDs after successful authentication. "
                        "Invalidate old session tokens. CWE-384."
                    ),
                    "references": ["https://cwe.mitre.org/data/definitions/384.html"],
                }
        except Exception:
            pass
        return None

    async def _test_session_invalidation(
        self, target: str
    ) -> dict[str, Any] | None:
        """Check if session remains valid after an observed logout endpoint succeeds."""
        probe_headers = dict(self.session.auth_headers)
        if self.session.cookies:
            probe_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.session.cookies.items())

        # Verify /api/me actually requires authentication before testing invalidation
        try:
            pre_auth = await self.http.get(f"{target}/api/me", headers=probe_headers, retries=1, allow_redirects=False)
            pre_unauth = await self.http.get(f"{target}/api/me", headers={"Authorization": "", "Cookie": ""}, retries=1, allow_redirects=False)
            if pre_auth.status != 200 or pre_unauth.status == 200 and pre_auth.text() == pre_unauth.text():
                return None
        except Exception:
            return None

        logout_paths = ["/logout", "/api/logout", "/auth/logout", "/signout"]
        logout_executed = False
        for path in logout_paths:
            try:
                l_resp = await self.http.get(
                    f"{target}{path}",
                    headers=probe_headers,
                    retries=1,
                    allow_redirects=False,
                )
                if getattr(l_resp, "status", 0) in (200, 204, 301, 302, 303):
                    logout_executed = True
                    break
            except Exception:
                continue

        if not logout_executed:
            return None

        # Check if old session still works
        try:
            response = await self.http.get(
                f"{target}/api/me",
                headers=probe_headers,
                retries=1,
                allow_redirects=False,
            )
            if response.status == 200:
                body = response.text().lower()
                if not any(w in body for w in ("unauthorized", "login", "sign in", "denied", "expired")):
                    return {
                        "id": "AUTH-SESSION-NOT-INVALIDATED",
                        "title": "Session Not Invalidated After Logout",
                        "severity": "medium",
                        "confidence": "medium",
                        "category": "auth",
                        "target": target,
                        "evidence": (
                            "Session token remains valid after logout. "
                            "Old tokens can be reused to access the account."
                        ),
                        "recommendation": (
                            "Invalidate server-side sessions on logout. "
                            "Clear all session storage and cookies. CWE-613."
                        ),
                        "references": ["https://cwe.mitre.org/data/definitions/613.html"],
                    }
        except Exception:
            pass
        return None

    async def _test_concurrent_sessions(
        self, target: str
    ) -> dict[str, Any] | None:
        # Info-level: just note whether concurrent sessions are allowed
        return None  # Requires actual credentials — placeholder for future

    def _parse_cookies(self, cookie_string: str) -> None:
        for pair in cookie_string.split(";"):
            pair = pair.strip()
            if "=" in pair:
                key, _, value = pair.partition("=")
                self.session.cookies[key.strip()] = value.strip()
