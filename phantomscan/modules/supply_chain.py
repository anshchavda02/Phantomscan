"""Module 12 — Third Party and Supply Chain Analyzer.

Scans for hardcoded secrets in JS files, missing SRI on CDN scripts,
mixed-content third-party loading, and outdated JS library detection.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Specific vendor tokens first (word/token bounded to prevent identifier substrings)
    (re.compile(r"\bsk-proj-[a-zA-Z0-9_-]{20,}\b"), "OpenAI Project API Key"),
    (re.compile(r"\bsk-ant-api03-[a-zA-Z0-9_-]{20,}\b"), "Anthropic Claude API Key"),
    (re.compile(r"\bAIzaSy[a-zA-Z0-9_-]{33}\b"), "Google AI API Key"),
    (re.compile(r"\bsb_secret_[a-zA-Z0-9]{20,}\b"), "Supabase Secret Key"),
    (re.compile(r"\bgsk_[a-zA-Z0-9]{20,}\b"), "Groq API Key"),
    (re.compile(r'deepseek[_-]?api[_-]?key["\s]*[:=]["\s]*([a-zA-Z0-9]{32,})', re.I), "DeepSeek API Key"),
    (re.compile(r"""["'`]\s*(re_[a-zA-Z0-9_]{24,})\s*["'`]"""), "Resend API Key"),
    (re.compile(r"\bhf_[a-zA-Z0-9]{34,}\b"), "HuggingFace Access Token"),
    (re.compile(r"\blsv2_(?:pt|sk)_[a-zA-Z0-9_]{32,}\b"), "LangSmith API Key"),
    (re.compile(r"\blin_api_[a-zA-Z0-9]{30,}\b"), "Linear API Key"),
    (re.compile(r"\bntn_[a-zA-Z0-9]{40,}\b"), "Notion Integration Token"),
    (re.compile(r"\bcsk-[a-zA-Z0-9]{32,}\b"), "Cerebras API Key"),
    (re.compile(r"\bvck_[a-zA-Z0-9]{30,}\b"), "Vercel AI Key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"\bghp_[a-zA-Z0-9]{36}\b"), "GitHub Personal Token"),
    (re.compile(r"\bgho_[a-zA-Z0-9]{36}\b"), "GitHub OAuth Token"),
    (re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,48}\b"), "Slack Token"),
    (re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), "Stripe Live Secret Key"),
    (re.compile(r"\bsk_test_[0-9a-zA-Z]{24,}\b"), "Stripe Test Secret Key"),
    (re.compile(r"\bsq0atp-[0-9A-Za-z\-_]{22}\b"), "Square OAuth Token"),
    (re.compile(r"""\b(?:bearer|auth[_-]?token|access[_-]?token)\b\s*[:=]\s*["']([A-Za-z0-9_\-.]{25,})["']""", re.I), "Bearer Token"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT Token"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Google Public API Key"),

    # Generic secret and password patterns last (require quotes for generic values)
    (re.compile(r"""\b(?:secret|private[_-]?key)\b\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{20,})["']""", re.I), "Secret Key"),
    (re.compile(r"""(?<!\.)\b(?:[a-zA-Z0-9_]+_)?(?:password|passwd|pwd)\b\s*[:=]\s*["']([^"'`;,\r\n{}\s]{8,})["']""", re.I), "Password"),
    (re.compile(r"""\b(?:api[_-]?key|apikey)\b\s*[:=]\s*["']([A-Za-z0-9_\-]{20,})["']""", re.I), "API Key"),
]

# Require explicit filename/delimiter/prefixed 'v' so prose like "React 2.0" or "Bootstrap 5" does not match.
_KNOWN_LIBRARIES: dict[str, re.Pattern[str]] = {
    "jQuery": re.compile(r"\bjquery(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Angular": re.compile(r"\bangular(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "AngularJS": re.compile(r"\bangular(?:\.js|js)(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "React": re.compile(r"\breact(?:\.production(?:\.min)?)?(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Vue.js": re.compile(r"\bvue(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Bootstrap": re.compile(r"\bbootstrap(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Lodash": re.compile(r"\blodash(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Moment.js": re.compile(r"\bmoment(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Axios": re.compile(r"\baxios(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "DOMPurify": re.compile(r"\bdompurify(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Next.js": re.compile(r"\bnext(?:\.js)?(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
    "Vite": re.compile(r"\bvite(?:[.\-/@]v?|\s+v)(\d+\.\d+(?:\.\d+)*)\b", re.I),
}

_VULNERABLE_LIBRARIES: dict[str, list[dict[str, Any]]] = {
    "jQuery": [
        {
            "cve": "CVE-2020-11022",
            "max_version": (3, 5, 0),
            "desc": "Cross-site scripting (XSS) in jQuery.htmlPrefilter",
            "fixed": "3.5.0",
            "severity": "medium",
            "cwe": "CWE-79",
        },
        {
            "cve": "CVE-2019-11358",
            "max_version": (3, 4, 0),
            "desc": "Prototype Pollution in jQuery.extend(true, {}, ...)",
            "fixed": "3.4.0",
            "severity": "medium",
            "cwe": "CWE-1321",
        },
    ],
    "Lodash": [
        {
            "cve": "CVE-2020-8203",
            "max_version": (4, 17, 19),
            "desc": "Prototype Pollution in zipObjectDeep function",
            "fixed": "4.17.19",
            "severity": "high",
            "cwe": "CWE-1321",
        },
        {
            "cve": "CVE-2021-23337",
            "max_version": (4, 17, 21),
            "desc": "Command Injection in template function",
            "fixed": "4.17.21",
            "severity": "high",
            "cwe": "CWE-94",
        },
        {
            "cve": "CVE-2025-13465",
            "max_version": (4, 18, 0),
            "desc": "Prototype pollution / property deletion in _.unset and _.omit and RCE in _.template (CVE-2026-4800)",
            "fixed": "4.18.0",
            "severity": "high",
            "cwe": "CWE-1321",
        },
    ],
    "AngularJS": [
        {
            "cve": "CVE-2020-7676",
            "max_version": (1, 8, 0),
            "desc": "Universal XSS via angular.copy() and prototype pollution",
            "fixed": "1.8.0",
            "severity": "high",
            "cwe": "CWE-79",
        },
    ],
    "Moment.js": [
        {
            "cve": "CVE-2022-31129",
            "max_version": (2, 29, 4),
            "desc": "Regular Expression Denial of Service (ReDoS) in rfc2822 parser",
            "fixed": "2.29.4",
            "severity": "high",
            "cwe": "CWE-1333",
        },
    ],
    "Bootstrap": [
        {
            "cve": "CVE-2019-8331",
            "max_version": (4, 3, 1),
            "desc": "XSS via tooltip or popover data-template attribute",
            "fixed": "4.3.1",
            "severity": "medium",
            "cwe": "CWE-79",
        },
    ],
    "Axios": [
        {
            "cve": "CVE-2026-101898",
            "min_version": (1, 0, 0),
            "max_version": (1, 20, 0),
            "desc": "Proxy bypass, SSRF, and HTTP redirect / form-data serialization vulnerabilities",
            "fixed": "1.20.0",
            "severity": "high",
            "cwe": "CWE-444",
        },
    ],
    "DOMPurify": [
        {
            "cve": "CVE-2026-116802",
            "max_version": (3, 4, 17),
            "desc": "XSS sanitizer bypass in IN_PLACE / SMIL / DOM clobbering modes",
            "fixed": "3.4.17",
            "severity": "high",
            "cwe": "CWE-79",
        },
    ],
    "React": [
        {
            "cve": "CVE-2025-55182",
            "min_version": (19, 0, 0),
            "max_version": (19, 2, 1),
            "excluded_versions": {(19, 0, 1), (19, 1, 2)},
            "desc": "React2Shell: Server Components Flight protocol deserialization RCE",
            "fixed": "19.2.1",
            "severity": "critical",
            "cwe": "CWE-502",
        },
    ],
    "Next.js": [
        {
            "cve": "CVE-2025-29927",
            "min_version": (11, 1, 5),
            "max_version": (15, 2, 3),
            "excluded_versions": {(12, 3, 5), (13, 5, 9), (14, 2, 25)},
            "desc": "Middleware authorization bypass via x-middleware-subrequest header",
            "fixed": "15.2.3",
            "severity": "critical",
            "cwe": "CWE-287",
        },
        {
            "cve": "CVE-2025-55182",
            "min_version": (15, 0, 0),
            "max_version": (15, 5, 7),
            "desc": "React2Shell: App Router React Server Components Flight RCE",
            "fixed": "15.5.7",
            "severity": "critical",
            "cwe": "CWE-502",
        },
        {
            "cve": "CVE-2026-96889",
            "min_version": (15, 5, 7),
            "max_version": (15, 5, 28),
            "desc": "Image Optimization SVG use-after-free RCE via sharp/librsvg",
            "fixed": "15.5.28",
            "severity": "critical",
            "cwe": "CWE-416",
        },
    ],
    "Vite": [
        {
            "cve": "CVE-2025-30208",
            "max_version": (6, 2, 3),
            "desc": "Dev server server.fs.deny bypass arbitrary file read (?raw??)",
            "fixed": "6.2.3",
            "severity": "high",
            "cwe": "CWE-200",
        },
        {
            "cve": "CVE-2026-39364",
            "min_version": (7, 1, 0),
            "max_version": (7, 3, 2),
            "desc": "Dev server server.fs.deny canonicalization bypass arbitrary file read",
            "fixed": "7.3.2",
            "severity": "high",
            "cwe": "CWE-180",
        },
    ],
}


class SupplyChainAnalyzer:
    """Analyze third-party scripts for secrets, SRI, and outdated libraries."""

    def __init__(self, http: Any = None) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")

        # Get main page HTML
        try:
            response = await self.http.get(target + "/", retries=1)
            html_body = response.text()
        except Exception:
            return findings

        # Extract all script sources
        js_urls, inline_scripts = self._extract_scripts(html_body, target)

        # Test 1: Missing SRI on CDN scripts
        sri_findings = self._check_missing_sri(html_body, target)
        findings.extend(sri_findings)

        # Test 2: Mixed content (HTTP scripts on HTTPS page)
        if target.startswith("https"):
            mixed_findings = self._check_mixed_content(html_body)
            findings.extend(mixed_findings)

        # Test 3: Secrets in JS files
        all_js = "\n".join(inline_scripts)
        for js_url in js_urls[:20]:
            try:
                js_response = await self.http.get(js_url, retries=1)
                all_js += "\n" + js_response.text()
            except Exception:
                continue

        secret_findings = self._scan_for_secrets(all_js, target)
        findings.extend(secret_findings)

        # Test 4: Outdated libraries
        lib_findings = self._detect_outdated_libraries(all_js + html_body)
        findings.extend(lib_findings)

        return findings

    def _extract_scripts(
        self, html: str, target: str
    ) -> tuple[list[str], list[str]]:
        js_urls: list[str] = []
        inline_scripts: list[str] = []

        # External scripts
        for match in re.finditer(
            r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I
        ):
            src = match.group(1)
            if src.startswith("//"):
                src = "https:" + src
            elif src.startswith("/"):
                src = target + src
            elif not src.startswith("http"):
                src = target + "/" + src
            js_urls.append(src)

        # Inline scripts
        for match in re.finditer(
            r"<script[^>]*>(.*?)</script>", html, re.I | re.S
        ):
            content = match.group(1).strip()
            if content:
                inline_scripts.append(content)

        return js_urls, inline_scripts

    def _check_missing_sri(
        self, html: str, target: str
    ) -> list[dict[str, Any]]:
        from urllib.parse import urlparse
        findings: list[dict[str, Any]] = []
        no_sri_scripts: list[str] = []
        clean_html = re.sub(r"<!--.*?-->", "", html, flags=re.S)
        target_host = (urlparse(target).hostname or "").lower()

        for match in re.finditer(
            r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>', clean_html, re.I
        ):
            tag = match.group(0)
            src = match.group(1)
            if src.startswith("//"):
                src_abs = "https:" + src
            elif src.startswith("/"):
                src_abs = target.rstrip("/") + src
            else:
                src_abs = src
            src_host = (urlparse(src_abs).hostname or "").lower()
            # Only check genuinely external third-party CDN scripts (never same-origin or /cdn-cgi/)
            if not src_host or src_host == target_host:
                continue
            src_lower = src_abs.lower()
            if (
                "/cdn-cgi/" in src_lower
                or "challenges.cloudflare.com" in src_lower
                or "cloudflareinsights.com" in src_lower
                or any(stub in src_lower for stub in ("cookielaw.org", "onetrust.com", "cookiebot.com", "googletagmanager.com", "segment.com", "hotjar.com"))
            ):
                continue
            if ("cdn" in src_host or "unpkg" in src_host
                or "jsdelivr" in src_host or "cdnjs" in src_host
                or "cloudflare" in src_host):
                if "integrity=" not in tag.lower():
                    no_sri_scripts.append(src)

        if no_sri_scripts:
            findings.append({
                "id": "SC-MISSING-SRI",
                "title": "CDN Scripts Missing Subresource Integrity (SRI)",
                "severity": "medium",
                "confidence": "high",
                "category": "supply-chain",
                "target": target,
                "evidence": (
                    f"{len(no_sri_scripts)} CDN script(s) loaded without SRI:\n" +
                    "\n".join(f"  - {s}" for s in no_sri_scripts[:10])
                ),
                "recommendation": (
                    "Add integrity= and crossorigin= attributes to all "
                    "third-party script tags. Use tools like srihash.org "
                    "to generate hashes."
                ),
            })
        return findings

    def _check_mixed_content(self, html: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        http_scripts: list[str] = []

        for match in re.finditer(
            r'<script[^>]+src=["\'](http://[^"\']+)["\']', html, re.I
        ):
            http_scripts.append(match.group(1))

        if http_scripts:
            findings.append({
                "id": "SC-MIXED-CONTENT",
                "title": "Third-Party Scripts Loaded Over HTTP (Mixed Content)",
                "severity": "high",
                "confidence": "high",
                "category": "supply-chain",
                "target": "",
                "evidence": (
                    f"{len(http_scripts)} script(s) loaded over HTTP:\n" +
                    "\n".join(f"  - {s}" for s in http_scripts[:10])
                ),
                "recommendation": (
                    "Load all scripts over HTTPS. Use protocol-relative "
                    "URLs or explicit HTTPS."
                ),
            })
        return findings

    def _scan_for_secrets(
        self, js_content: str, target: str
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        found_types: set[str] = set()
        seen_values: set[str] = set()
        ai_keywords = ("gemini", "generativeai", "google_ai", "googleai", "genai", "vertex")

        for pattern, secret_type in _SECRET_PATTERNS:
            for match_obj in pattern.finditer(js_content):
                raw_val = (
                    match_obj.group(match_obj.lastindex)
                    if match_obj.lastindex
                    else match_obj.group(0)
                ).strip()
                if not raw_val or raw_val in seen_values:
                    continue
                if self._is_false_positive(raw_val, secret_type):
                    continue

                effective_type = secret_type
                if secret_type == "Google AI API Key":
                    start = max(0, match_obj.start() - 200)
                    end = min(len(js_content), match_obj.end() + 200)
                    ctx = js_content[start:end].lower()
                    if not any(kw in ctx for kw in ai_keywords):
                        effective_type = "Google Public API Key"

                if effective_type in found_types:
                    continue
                found_types.add(effective_type)
                seen_values.add(raw_val)

                is_public_id = effective_type == "Google Public API Key"
                findings.append({
                    "id": f"SC-SECRET-{effective_type.upper().replace(' ', '-')}",
                    "title": f"{effective_type} Exposed in JavaScript" if is_public_id else f"Hardcoded {effective_type} Exposed in JavaScript",
                    "severity": "low" if is_public_id else ("high" if "live" in effective_type.lower() or "AWS" in effective_type else "medium"),
                    "confidence": "high" if effective_type in ("AWS Access Key ID", "Stripe Live Secret Key", "GitHub Personal Token", "Google Public API Key") else "medium",
                    "verification_method": "passive_observation",
                    "category": "supply-chain",
                    "target": target,
                    "evidence": (
                        f"Found potential {effective_type} in JavaScript source code.\n"
                        f"Sample (redacted): {self._redact(raw_val)}"
                    ),
                    "recommendation": (
                        "Verify that this public client API key is restricted to authorized "
                        "HTTP referrers, origins, and API scopes in its cloud provider console."
                        if is_public_id
                        else (
                            "Remove all secrets from client-side JavaScript. "
                            "Use environment variables and server-side proxy "
                            "endpoints instead. Rotate exposed credentials "
                            "immediately."
                        )
                    ),
                })
        return findings

    def _detect_outdated_libraries(
        self, content: str
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for lib_name, pattern in _KNOWN_LIBRARIES.items():
            match = pattern.search(content)
            if match:
                version = match.group(1) if match.lastindex else match.group(0)
                # Validation: version must have digits and not be just punctuation or short invalid string
                if not version or not any(c.isdigit() for c in version) or version.strip(".") == "":
                    continue

                # Check if version matches known vulnerabilities
                v_nums = tuple(int(p) for p in re.findall(r"\d+", version))
                vuln_records = _VULNERABLE_LIBRARIES.get(lib_name, [])
                matched_vuln = None
                for vr in vuln_records:
                    max_v = vr["max_version"]
                    min_v = vr.get("min_version")
                    excluded = vr.get("excluded_versions", set())
                    max_len = max(len(v_nums), len(max_v), len(min_v) if min_v else 0)
                    v_pad = v_nums + (0,) * (max_len - len(v_nums))
                    m_pad = max_v + (0,) * (max_len - len(max_v))
                    if v_pad in {ev + (0,) * (max_len - len(ev)) for ev in excluded}:
                        continue
                    if min_v is not None:
                        min_pad = min_v + (0,) * (max_len - len(min_v))
                        if v_pad < min_pad:
                            continue
                    if v_pad < m_pad:
                        matched_vuln = vr
                        break

                if matched_vuln:
                    findings.append({
                        "id": f"SC-VULN-{matched_vuln['cve']}",
                        "title": f"Vulnerable Library {lib_name} {version} ({matched_vuln['cve']})",
                        "severity": matched_vuln["severity"],
                        "confidence": "high",
                        "category": "supply-chain",
                        "target": "",
                        "evidence": (
                            f"Detected {lib_name} version {version} which is vulnerable to "
                            f"{matched_vuln['cve']}: {matched_vuln['desc']}.\n"
                            f"Fixed in {lib_name} {matched_vuln['fixed']} or newer."
                        ),
                        "recommendation": (
                            f"Update {lib_name} to {matched_vuln['fixed']} or later immediately to mitigate {matched_vuln['cve']}."
                        ),
                        "cwe": matched_vuln.get("cwe", "CWE-937"),
                    })
                else:
                    findings.append({
                        "id": f"SC-LIBRARY-{lib_name.upper().replace('.', '')}",
                        "title": f"Third-Party Library Detected: {lib_name} {version}",
                        "severity": "info",
                        "confidence": "high",
                        "category": "supply-chain",
                        "target": "",
                        "evidence": (
                            f"Detected {lib_name} version {version}. "
                            f"Check for known CVEs for this version."
                        ),
                        "recommendation": (
                            f"Verify {lib_name} {version} against known "
                            f"vulnerabilities. Update to the latest stable version."
                        ),
                    })
        return findings

    @staticmethod
    def _is_false_positive(match: str, secret_type: str) -> bool:
        if isinstance(match, str):
            lower = match.lower()
            if lower in ("undefined", "null", "true", "false", "none",
                          "placeholder", "example", "your_api_key",
                          "insert_key_here", "xxx"):
                return True
            if any(p in lower for p in ("placeholder", "example", "changeme", "dummy", "fake", "your_")):
                return True
            if len(match) < 8:
                return True
            if len(set(match)) <= 4:
                return True
            if secret_type == "JWT Token":
                # Supabase public 'anon' JWTs are meant for client bundles when RLS is configured
                try:
                    import base64, json
                    parts = match.split(".")
                    if len(parts) >= 2:
                        padded = parts[1] + "=" * (-len(parts[1]) % 4)
                        payload = json.loads(base64.urlsafe_b64decode(padded))
                        if isinstance(payload, dict) and payload.get("role") == "anon":
                            return True
                except Exception:
                    pass
            # Bearer Token FP: JavaScript variable/function names that contain
            # 'token' as a substring (e.g., validationToken, inputToken,
            # csrfTokenField, accessTokenExpiry) are code identifiers, not secrets.
            if secret_type == "Bearer Token":
                # Real bearer tokens contain numbers, hex, or base64 chars — plain words are identifiers
                if not any(c.isdigit() for c in match):
                    return True
                # If the match looks like a camelCase/snake_case identifier rather than an actual token value, reject it.
                _CODE_IDENTIFIER_PATTERNS = [
                    r"(?:validation|input|csrf|access|refresh|session|auth|form|"
                    r"reset|verify|confirm|request|response|header|field|element|"
                    r"name|type|value|config|setting|option|param|expir|timeout|"
                    r"handler|listener|callback|manager|service|provider|factory|"
                    r"store|state|action|reducer|selector|dispatch|middleware|vali|gen)"
                    r".*token",
                    r"token.*(?:field|input|name|type|value|header|expir|timeout|"
                    r"handler|listener|callback|manager|validator|checker|verify)",
                ]
                import re as _re
                if any(_re.search(pat, lower) for pat in _CODE_IDENTIFIER_PATTERNS):
                    return True

            if secret_type == "Password":
                # Reject placeholders, HTML form field types, and code keywords
                if lower in ("password", "password123", "placeholder", "your_password",
                             "current_password", "new_password", "confirm_password",
                             "credential", "passphrase"):
                    return True
                if any(c in match for c in (";", "\n", "\r", "{", "}", ",")):
                    return True

            if secret_type == "API Key":
                # Google API keys starting with AIza are public client keys, classified separately
                if match.startswith("AIza"):
                    return True

            if secret_type in ("Secret Key", "Password", "API Key"):
                import math
                prob = [match.count(c) / len(match) for c in set(match)]
                entropy = -sum(p * math.log2(p) for p in prob if p > 0)
                if entropy < 3.0:
                    return True
        return False

    @staticmethod
    def _redact(value: str) -> str:
        if len(value) <= 8:
            return "****"
        return value[:4] + "****" + value[-4:]
