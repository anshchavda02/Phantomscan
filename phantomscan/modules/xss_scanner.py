"""Reflected XSS Scanner with parameter and form testing.

Tests discovered URL parameters and form fields for reflected cross-site
scripting by injecting syntax-breaking marker payloads and checking whether
they appear unencoded in the HTML response without sanitization.

Uses safe, non-destructive marker strings that require raw angle brackets
(<, >) and quote breakouts (", ') to prove genuine context escape.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Optional
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

from phantomscan.http_client import RobustHTTPClient
from phantomscan.modules.waf_detector import is_waf_block_page

logger = logging.getLogger(__name__)

def is_reflected_unencoded(payload: str, body: str) -> bool:
    """Check if payload appears unencoded in body and not HTML-encoded."""
    if not payload or payload not in body:
        return False
    encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
    # If HTML-encoded version appears and raw payload is not present outside of it
    if encoded != payload and encoded in body and payload not in body.replace(encoded, ""):
        return False
    # If < is in payload, verify literal < is present in body
    if "<" in payload and "<" not in body:
        return False
    # If > is in payload, verify literal > is present in body
    if ">" in payload and ">" not in body:
        return False
    # Check for HTML entity marker escaping, but ensure raw payload outside entity escapes is honored
    if "<" in payload or ">" in payload:
        marker = payload.replace("<", "").replace(">", "").strip("/\"'")
        clean_body = body
        for esc in (f"&lt;{marker}", f"&lt;/{marker}", f"&#60;{marker}", f"\\u003c{marker}"):
            clean_body = clean_body.replace(esc, "")
        if payload not in clean_body:
            return False
    return True


def _determine_context(payload: str, body: str) -> tuple[str, str]:
    """Determine reflection context (severity, context_name)."""
    idx = body.find(payload)
    if idx == -1:
        return "high", "html_body"

    prefix = body[max(0, idx - 200):idx]
    suffix = body[idx + len(payload):min(len(body), idx + len(payload) + 200)]

    # Check if reflected inside src="..." or href="..." attribute with javascript:
    if "javascript:" in payload.lower():
        pattern = re.compile(
            r'(?:href|src|action|data|formaction)\s*=\s*["\']?' + re.escape(payload),
            re.IGNORECASE,
        )
        if pattern.search(body):
            return "high", "uri_attribute_sink"
        return "info", "plain_text"

    # Trapped in HTML comment
    if "<!--" in prefix and "-->" in suffix and "-->" not in prefix:
        return "info", "html_comment"

    # Inside an HTML tag (<tag attr=...payload...>)
    last_lt = body.rfind("<", 0, idx)
    last_gt = body.rfind(">", 0, idx)
    if last_lt > last_gt:
        tag_prefix = body[last_lt:idx]
        # Detect active HTML attribute quote context by scanning unescaped quotes before payload
        quote_char: str | None = None
        escaped = False
        for ch in tag_prefix:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if quote_char is None and ch in ('"', "'"):
                quote_char = ch
            elif quote_char == ch:
                quote_char = None

        if quote_char == '"':
            if '"' in payload:
                return "high", "html_attribute"
            return "info", "double_quoted_attribute"
        if quote_char == "'":
            if "'" in payload:
                return "high", "html_attribute"
            return "info", "single_quoted_attribute"
        return "high", "html_attribute"

    # Inside <script>...</script>
    lower_pre = prefix.lower()
    lower_suf = suffix.lower()
    if "<script" in lower_pre and "</script>" in lower_suf and "</script>" not in lower_pre:
        in_double = prefix.count('"') % 2 == 1 and suffix.count('"') % 2 == 1 and '"' not in payload
        in_single = prefix.count("'") % 2 == 1 and suffix.count("'") % 2 == 1 and "'" not in payload
        if in_double or in_single:
            return "info", "script_string_literal"
        return "high", "script_block"

    # Plain HTML body text: bare quotes (' or ") without angle brackets cannot create tags or execute JS
    if "<" not in payload and ">" not in payload:
        return "info", "plain_text"

    return "high", "html_body"


# Safe non-destructive marker payloads for reflection testing
REFLECTED_PAYLOADS: list[str] = [
    "<phantomscan-xss-test>",
    '"phantomscan_xss_attr"',
    "phantomscan'xss",
    "<phantomscan_xss_probe>",
    '"><phantomscan_xss_break>',
    "'><phantomscan_xss_break>",
    "javascript:/*phantomscan*/alert(1)",
]


from phantomscan.injection_target import InjectionTarget, extract_injection_targets


class XSSScanner:
    """Detect reflected XSS by testing parameter reflection in HTTP responses."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """Entry point for the module orchestrator."""
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")
        tested: set[str] = set()

        targets = extract_injection_targets(observations, target, max_targets=25)
        module_timeout = float(kwargs.get("module_timeout", 50.0) or 50.0)
        deadline = time.perf_counter() + max(8.0, module_timeout * 0.78)

        sem = asyncio.Semaphore(15)

        async def test_one_target(inj_target: InjectionTarget) -> dict[str, Any] | None:
            if time.perf_counter() >= deadline:
                return None
            key = inj_target.key
            if key in tested:
                return None
            tested.add(key)

            async with sem:
                return await self._test_reflection(inj_target, inj_target.param_name, deadline=deadline)

        # Run parameter and form reflection tests concurrently
        tasks = [test_one_target(t) for t in targets[:25]]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for res in results:
            if isinstance(res, dict):
                findings.append(res)

        # Run stored XSS testing on interactive forms if within soft time budget
        if time.perf_counter() < deadline:
            stored_findings = await self._test_stored_xss(observations, target)
            findings.extend(stored_findings)

        return findings

    # ── Reflected XSS testing ────────────────────────────────────────────────

    async def _test_reflection(
        self, target: InjectionTarget | str, param_name: str, deadline: float | None = None
    ) -> Optional[dict[str, Any]]:
        """Test if *param_name* reflects input unencoded."""
        import aiohttp as _aiohttp

        target_url = target.url if isinstance(target, InjectionTarget) else target

        # Obtain baseline response body first to check for pre-existing reflections
        baseline_body = ""
        try:
            if isinstance(target, InjectionTarget) and target.method == "POST":
                baseline_resp = await self.http.post(
                    target.url,
                    data={**target.hidden_fields, **target.all_params},
                    retries=1,
                    timeout=_aiohttp.ClientTimeout(total=8),
                )
            else:
                params = target.all_params if isinstance(target, InjectionTarget) else None
                baseline_resp = await self.http.get(
                    target_url,
                    params=params,
                    retries=1,
                    timeout=_aiohttp.ClientTimeout(total=8),
                )
            baseline_body = baseline_resp.text()
        except Exception:
            pass

        for payload in REFLECTED_PAYLOADS:
            if deadline is not None and time.perf_counter() >= deadline:
                break
            try:
                if isinstance(target, InjectionTarget) and target.method == "POST":
                    form_data = dict(target.hidden_fields)
                    # Refresh ASP.NET ViewState or CSRF tokens if needed
                    if any(k.startswith("__") for k in form_data) or not form_data:
                        try:
                            f_get = await self.http.get(target.url, retries=1, timeout=_aiohttp.ClientTimeout(total=5))
                            f_html = f_get.text()
                            for m_tag in re.finditer(r'<input\s+([^>]*?)>', f_html, re.I):
                                attrs = m_tag.group(1)
                                nm = re.search(r'name=["\']([^"\']*)', attrs, re.I)
                                vm = re.search(r'value=["\']([^"\']*)', attrs, re.I)
                                tm = re.search(r'type=["\']([^"\']*)', attrs, re.I)
                                if nm:
                                    n_str = nm.group(1)
                                    v_str = vm.group(1) if vm else ""
                                    t_str = tm.group(1).lower() if tm else "text"
                                    if t_str in ("hidden", "submit", "button") or n_str.startswith("__"):
                                        form_data[n_str] = v_str
                        except Exception:
                            pass
                    form_data.update(target.all_params)
                    form_data[param_name] = payload
                    response = await self.http.post(
                        target.url,
                        data=form_data,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=8),
                    )
                    test_evidence_url = f"{target.url} [POST: {param_name}={payload}]"
                elif isinstance(target, InjectionTarget):
                    query_params = dict(target.all_params)
                    query_params[param_name] = payload
                    parsed = urlparse(target.url)
                    new_query = urlencode(query_params, doseq=True)
                    full_url = urlunparse((
                        parsed.scheme, parsed.netloc,
                        parsed.path, parsed.params,
                        new_query, parsed.fragment,
                    ))
                    response = await self.http.get(
                        full_url,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=8),
                    )
                    test_evidence_url = full_url
                else:
                    parsed = urlparse(target_url)
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    params[param_name] = [payload]
                    new_query = urlencode(params, doseq=True)
                    test_url = urlunparse((
                        parsed.scheme, parsed.netloc,
                        parsed.path, parsed.params,
                        new_query, parsed.fragment,
                    ))
                    response = await self.http.get(
                        test_url,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=8),
                    )
                    test_evidence_url = test_url

                body = response.text()
                resp_headers = getattr(response, "headers", {}) or {}
                if is_waf_block_page(body, getattr(response, "status", 200), resp_headers):
                    continue
                resp_ct = str(
                    getattr(response, "content_type", "")
                    or (resp_headers.get("content-type", "") if isinstance(resp_headers, dict) else "")
                ).lower()
                if ("application/json" in resp_ct or "text/plain" in resp_ct) and "html" not in resp_ct:
                    continue

                # Check if the payload appears UNENCODED in the response
                if self._is_reflected_not_encoded(payload, body, baseline_body):
                    severity, context_type = _determine_context(payload, body)
                    # If reflection is trapped without breakout (comment, script string literal, plain text), it cannot execute
                    if severity == "info":
                        continue
                    # For javascript: pseudo-protocol payloads, only report if reflected in an executable attribute sink
                    if "javascript:" in payload.lower() and context_type != "uri_attribute_sink":
                        continue
                    confidence = "high" if severity == "high" else "low"
                    return {
                        "id": "XSS-REFLECTED",
                        "title": f"Reflected XSS: Parameter '{param_name}'",
                        "severity": severity,
                        "confidence": confidence,
                        "category": "injection",
                        "target": target_url,
                        "verification_method": "baseline_differential",
                        "evidence": (
                            f"Parameter: {param_name}\n"
                            f"Payload: {payload}\n"
                            f"Tested URL: {test_evidence_url}\n"
                            f"Context: {context_type}\n"
                            f"The payload was reflected unencoded in the "
                            f"HTTP response body."
                        ),
                        "recommendation": (
                            "Apply context-appropriate output encoding to all "
                            "user-controlled input before rendering in HTML. "
                            "Use a Content-Security-Policy header to mitigate "
                            "exploitation. CWE-79, OWASP A03:2021."
                        ),
                        "references": [
                            "https://cwe.mitre.org/data/definitions/79.html",
                        ],
                    }
            except Exception as exc:
                logger.debug("XSS probe failed %s param=%s: %s", target_url, param_name, exc)

        return None

    # ── Form-based XSS ───────────────────────────────────────────────────────

    async def _test_forms_concurrent(
        self,
        observations: list[dict[str, Any]],
        target: str,
        tested: set[str],
        sem: asyncio.Semaphore,
    ) -> list[dict[str, Any]]:
        """Test form fields for reflected XSS concurrently."""
        import aiohttp as _aiohttp
        findings: list[dict[str, Any]] = []
        form_targets: list[tuple[str, str, str, list[dict[str, Any]]]] = []

        for obs in observations:
            obs_name = obs.get("name") if isinstance(obs, dict) else getattr(obs, "name", "")
            if obs_name != "discovered_forms":
                continue
            forms = obs.get("value", []) if isinstance(obs, dict) else getattr(obs, "value", [])
            if not isinstance(forms, list):
                continue

            for form in forms:
                if isinstance(form, dict):
                    action = form.get("action", target)
                    method = form.get("method", "GET").upper()
                    fields = form.get("fields", [])
                elif hasattr(form, "action"):
                    action = getattr(form, "action", target)
                    method = getattr(form, "method", "GET").upper()
                    fields = [
                        {
                            "name": getattr(fld, "name", ""),
                            "type": getattr(fld, "field_type", "text"),
                            "value": getattr(fld, "default_value", ""),
                        }
                        for fld in getattr(form, "fields", [])
                    ]
                else:
                    continue

                # Exclude password fields from testing
                text_types = {"text", "search", "email", "tel", "url", "number", "textarea", ""}
                text_fields = [
                    f for f in fields
                    if f.get("type", "text").lower() in text_types
                    and f.get("type", "text").lower() != "password"
                    and f.get("name")
                ]

                for field_info in text_fields:
                    field_name = field_info["name"]
                    key = f"xss-form:{action}:{field_name}"
                    if key in tested:
                        continue
                    tested.add(key)
                    form_targets.append((action, method, field_name, fields))

        async def test_one_form(item: tuple[str, str, str, list[dict[str, Any]]]) -> dict[str, Any] | None:
            action, method, field_name, fields = item
            async with sem:
                for payload in REFLECTED_PAYLOADS[:3]:
                    form_data = {}
                    for f in fields:
                        if f.get("name") == field_name:
                            form_data[f["name"]] = payload
                        else:
                            form_data[f.get("name", "")] = f.get("value", "test")

                    try:
                        if method == "POST":
                            response = await self.http.post(
                                action,
                                data=form_data,
                                retries=1,
                                timeout=_aiohttp.ClientTimeout(total=8),
                            )
                        else:
                            response = await self.http.get(
                                action,
                                params=form_data,
                                retries=1,
                                timeout=_aiohttp.ClientTimeout(total=8),
                            )

                        body = response.text()
                        resp_headers = getattr(response, "headers", {}) or {}
                        if is_waf_block_page(body, response.status, resp_headers):
                            continue
                        resp_ct = str(
                            getattr(response, "content_type", "")
                            or (resp_headers.get("content-type", "") if isinstance(resp_headers, dict) else "")
                        ).lower()
                        if ("application/json" in resp_ct or "text/plain" in resp_ct) and "html" not in resp_ct:
                            continue

                        if self._is_reflected_not_encoded(payload, body):
                            severity, context_type = _determine_context(payload, body)
                            confidence = "high" if severity == "high" else "low"
                            return {
                                "id": "XSS-REFLECTED-FORM",
                                "title": f"Reflected XSS: Form Field '{field_name}'",
                                "severity": severity,
                                "confidence": confidence,
                                "category": "injection",
                                "target": action,
                                "verification_method": "baseline_differential",
                                "evidence": (
                                    f"Form action: {action}\n"
                                    f"Method: {method}\n"
                                    f"Field: {field_name}\n"
                                    f"Payload: {payload}\n"
                                    f"Context: {context_type}\n"
                                    f"The payload was reflected unencoded in "
                                    f"the HTTP response body."
                                ),
                                "recommendation": (
                                    "Apply context-appropriate output encoding. "
                                    "CWE-79, OWASP A03:2021."
                                ),
                                "references": [
                                    "https://cwe.mitre.org/data/definitions/79.html",
                                ],
                            }
                    except Exception as exc:
                        logger.debug("XSS form probe error: %s", exc)
            return None

        results = await asyncio.gather(*(test_one_form(item) for item in form_targets[:20]), return_exceptions=True)
        for r in results:
            if isinstance(r, dict):
                findings.append(r)

        return findings

    async def _test_stored_xss(
        self, observations: list[dict[str, Any]], target: str
    ) -> list[dict[str, Any]]:
        """Test interactive forms (guestbook, comments, feedback) for stored XSS."""
        import aiohttp as _aiohttp
        import uuid

        findings: list[dict[str, Any]] = []
        base = target.rstrip("/")
        forms_to_test: list[dict[str, Any]] = []

        for obs in observations:
            obs_name = obs.get("name") if isinstance(obs, dict) else getattr(obs, "name", "")
            if obs_name == "discovered_forms":
                val = obs.get("value", []) if isinstance(obs, dict) else getattr(obs, "value", [])
                if isinstance(val, list):
                    for f in val:
                        if isinstance(f, dict):
                            forms_to_test.append(f)
                        elif hasattr(f, "action"):
                            f_fields = [
                                {
                                    "name": getattr(fld, "name", ""),
                                    "type": getattr(fld, "field_type", "text"),
                                    "value": getattr(fld, "default_value", ""),
                                }
                                for fld in getattr(f, "fields", [])
                            ]
                            forms_to_test.append({
                                "action": getattr(f, "action", ""),
                                "method": getattr(f, "method", "POST"),
                                "fields": f_fields,
                            })

        candidate_forms: list[dict[str, Any]] = []
        for f in forms_to_test:
            act = str(f.get("action", "")).lower()
            flds = f.get("fields", [])
            has_kw = any(kw in act for kw in ["guestbook", "comment", "feedback", "review", "message", "post", "contact"])
            has_interactive = any(
                str(fld.get("type", "")).lower() == "textarea"
                or any(k in str(fld.get("name", "")).lower() for k in ["comment", "msg", "text", "body", "desc"])
                for fld in flds
            )
            if has_kw or has_interactive:
                candidate_forms.append(f)

        # Fallback to known stored XSS paths if none discovered in crawl
        if not candidate_forms and not forms_to_test:
            candidate_forms.append({
                "action": f"{base}/guestbook.php",
                "method": "POST",
                "fields": [
                    {"name": "txtName", "type": "text", "value": ""},
                    {"name": "mtxMessage", "type": "textarea", "value": ""},
                    {"name": "name", "type": "text", "value": ""},
                    {"name": "text", "type": "textarea", "value": ""},
                ],
            })
        elif not candidate_forms:
            candidate_forms = forms_to_test[:5]

        for form in candidate_forms[:10]:
            action = form.get("action", "")
            if not action.startswith("http"):
                action = f"{base}/{action.lstrip('/')}"
            method = form.get("method", "POST").upper()
            fields = form.get("fields") or form.get("inputs") or []

            unique_id = uuid.uuid4().hex[:8]
            marker = f"psxss{unique_id}"
            payload = f"<phantomscan-{marker}>"

            # Fetch fresh tokens and state from live form page
            live_fields: dict[str, str] = {}
            try:
                get_init = await self.http.get(action, retries=1, timeout=_aiohttp.ClientTimeout(total=6))
                init_body = get_init.text()
                if init_body:
                    for h_match in re.finditer(r'<input\s+([^>]*?)>', init_body, re.I):
                        attrs = h_match.group(1)
                        nm = re.search(r'name=["\']([^"\']*)', attrs, re.I)
                        val_m = re.search(r'value=["\']([^"\']*)', attrs, re.I)
                        typ_m = re.search(r'type=["\']([^"\']*)', attrs, re.I)
                        if nm:
                            n_str = nm.group(1)
                            v_str = val_m.group(1) if val_m else ""
                            t_str = typ_m.group(1).lower() if typ_m else "text"
                            if t_str in ("hidden", "submit", "button") or n_str.startswith("__"):
                                live_fields[n_str] = v_str
            except Exception:
                pass

            form_data: dict[str, str] = dict(live_fields)
            for f in fields:
                fname = f.get("name", "")
                ftype = str(f.get("type", "text")).lower()
                fval = str(f.get("value", ""))
                if not fname:
                    continue
                if fname in form_data and (ftype == "hidden" or fname.startswith("__")):
                    continue
                if ftype == "hidden" or fname.lower().startswith("__") or "csrf" in fname.lower() or "token" in fname.lower():
                    form_data[fname] = fval
                elif ftype in ("submit", "button"):
                    form_data[fname] = fval or "Submit"
                else:
                    form_data[fname] = payload

            if not any(k.lower() in ("btnsubmit", "btnsend", "submit", "button1", "btnsave") for k in form_data):
                form_data["btnSend"] = "Send comment"

            try:
                # Step 1: Submit payload to form endpoint
                if method == "POST":
                    post_resp = await self.http.post(
                        action,
                        data=form_data,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=8),
                    )
                    post_body = post_resp.text()
                else:
                    post_resp = await self.http.get(
                        action,
                        params=form_data,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=8),
                    )
                    post_body = post_resp.text()

                # Check unencoded HTML/script reflection in POST response
                post_ct = str(getattr(post_resp, "content_type", "") or getattr(post_resp, "headers", {}).get("content-type", "")).lower()
                is_post_json = "application/json" in post_ct and "html" not in post_ct
                reflected_in_post = (not is_post_json) and is_reflected_unencoded(payload, post_body)

                # Step 2: Fetch the view page
                view_resp = await self.http.get(
                    action,
                    retries=1,
                    timeout=_aiohttp.ClientTimeout(total=8),
                )
                body = view_resp.text()
                view_ct = str(getattr(view_resp, "content_type", "") or getattr(view_resp, "headers", {}).get("content-type", "")).lower()
                is_view_json = "application/json" in view_ct and "html" not in view_ct

                reflected_in_get = (not is_view_json) and is_reflected_unencoded(payload, body)

                if reflected_in_post or reflected_in_get:
                    display_action = action if len(action) <= 80 else action[:77] + "..."
                    findings.append({
                        "id": "XSS-STORED",
                        "title": f"Stored Cross-Site Scripting (XSS): Form at '{display_action}'",
                        "severity": "high",
                        "confidence": "high",
                        "category": "injection",
                        "target": action,
                        "verification_method": "active_confirmation",
                        "evidence": (
                            f"Form Action: {action}\n"
                            f"Payload: {payload}\n"
                            f"The payload was accepted and rendered unencoded in the application response body."
                        ),
                        "recommendation": (
                            "Apply context-appropriate output encoding on all user input. "
                            "CWE-79, OWASP A03:2021."
                        ),
                        "references": [
                            "https://cwe.mitre.org/data/definitions/79.html",
                        ],
                    })
            except Exception as exc:
                logger.debug("Stored XSS test error on %s: %s", action, exc)

        return findings

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _is_reflected_not_encoded(payload: str, body: str, baseline_body: str = "") -> bool:
        """Confirm the payload appears unencoded in the response."""
        if not is_reflected_unencoded(payload, body):
            return False
        if baseline_body and payload in baseline_body:
            return False
        return True

    @staticmethod
    def _extract_params(
        observations: list[dict[str, Any]], target: str
    ) -> list[dict[str, Any]]:
        """Extract testable parameters with backward compatibility."""
        targets = extract_injection_targets(observations, target)
        return [
            {"url": t.url, "name": t.param_name, "target_obj": t}
            for t in targets
        ]
