"""JavaScript bundle analyzer & SPA endpoint extractor.

Scrapes frontend JavaScript bundles (.js) and inline scripts to extract
hidden REST API routes, endpoints, query parameters, and sensitive strings.
Essential for modern Single Page Applications (SPAs) like Angular, React, Vue.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from phantomscan.http_client import RobustHTTPClient
from phantomscan.models import Observation

logger = logging.getLogger(__name__)

# Regex patterns for extracting endpoints from JavaScript
_ROUTE_PATTERNS = [
    # Explicit REST/API routes: "/rest/...", "/api/...", "/v1/..."
    re.compile(r"""["'`]((?:/(?:rest|api|v\d+|b2b|ftp|auth|oauth|admin|graphql|user|users|products|basket|order|order-history|feedback|snippets|encryptionkeys|profile|file-upload|app|dashboard|account|settings|checkout)[a-zA-Z0-9_/\-.:?=&#\[\]$]*)?)["'`]"""),

    # Generic API paths
    re.compile(r"""["'`](/api/[a-zA-Z0-9_/\-.:?=&#\[\]$]+)["'`]"""),

    # Common JS fetch / axios / xhr calls: fetch('/...') or .get('/...')
    re.compile(r"""(?:fetch|\.get|\.post|\.put|\.delete|\.patch|\.request|\$http)\s*\(\s*["'`]((?:/[^"'`\s]+|https?://[^"'`\s]+))["'`]"""),

    # Angular / Vue / React / Next.js route definitions: path: '...'
    re.compile(r"""(?:path|url|endpoint|route|href|to)\s*:\s*["'`]((?:/[^"'`\s]+))["'`]"""),

    # HTML / SPA hash routes: /#/search, /#/login
    re.compile(r"""["'`](/#[a-zA-Z0-9_/\-.:?=&#]*)["'`]"""),

    # GraphQL operation names
    re.compile(r"""(?:query|mutation|subscription)\s+([A-Za-z0-9_]+)\s*(?:\([^\)]*\))?\s*\{"""),
]

# Sensitive keywords / exposed secrets in JavaScript
_SECRET_PATTERNS = [
    # Confidential Server Secrets (High Severity)
    (re.compile(r"""(?:secret[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']([a-zA-Z0-9_\-]{16,})["']""", re.IGNORECASE), "Exposed Auth Secret", "high"),
    (re.compile(r"""["'](eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]*)["']"""), "Hardcoded JWT Token", "high"),
    (re.compile(r"""["']((?:AKIA|ASIA)[0-9A-Z]{16})["']"""), "Hardcoded AWS Access Key", "high"),
    (re.compile(r"""sk_(?:live|test)_[0-9a-zA-Z]{24,}"""), "Stripe Secret Key", "high"),
    (re.compile(r"""ghp_[a-zA-Z0-9]{36}"""), "GitHub Personal Token", "high"),
    # Public Client-Side Identifiers (Low/Info Severity - Designed to be in frontend JS)
    (re.compile(r"""(?:api[_-]?key|apikey)\s*[:=]\s*["'](AIza[0-9A-Za-z\-_]{35})["']""", re.IGNORECASE), "Public Google Client API Key", "low"),
    (re.compile(r"""AIza[0-9A-Za-z\-_]{35}"""), "Public Google Client API Key", "low"),
    (re.compile(r"""pk_(?:live|test)_[0-9a-zA-Z]{24,}"""), "Stripe Publishable Key", "low"),
    # Generic API key pattern fallback (if not matching known public patterns)
    (re.compile(r"""(?:api[_-]?key|apikey)\s*[:=]\s*["']([a-zA-Z0-9_\-]{16,})["']""", re.IGNORECASE), "Exposed API Key", "medium"),
]


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    import math
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_secret(val: str) -> str:
    """Mask secret token according to Rule 6.3 (First 8 chars + '***')."""
    s = str(val).strip()
    if not s:
        return ""
    if len(s) <= 8:
        return s[:3] + "***"
    return s[:8] + "***"


def _load_secret_patterns() -> list[tuple[re.Pattern, str, str]]:
    """Load and compile patterns from data/secret_patterns.json merged with defaults."""
    patterns: list[tuple[re.Pattern, str, str]] = list(_SECRET_PATTERNS)
    candidates = [
        Path(__file__).resolve().parents[1] / "data" / "secret_patterns.json",
        Path.cwd() / "data" / "secret_patterns.json",
    ]
    for c in candidates:
        if c.exists():
            try:
                data = json.loads(c.read_text(encoding="utf-8"))
                for entry in data:
                    reg = entry.get("regex")
                    vendor = entry.get("vendor", "")
                    stype = entry.get("type", "Secret")
                    sev = entry.get("severity", "high")
                    if reg:
                        try:
                            case_sensitive_prefixes = (
                                "re_", "hf_", "sk-", "sk_live_", "sk_test_", "rk_live_",
                                "ghp_", "gho_", "github_pat_", "glpat-", "AIza", "AKIA",
                                "ASIA", "AC[", "SK[", "gsk_", "pplx-", "xai-", "fw_",
                                "r8_", "sb_", "xox", "SG\\.", "dop_v1_", "npm_", "phc_", "rzp_",
                            )
                            flags = 0 if any(p in reg for p in case_sensitive_prefixes) else re.IGNORECASE
                            compiled = re.compile(reg, flags)
                            label = f"{vendor} {stype}".strip()
                            patterns.append((compiled, label, sev))
                        except re.error:
                            pass
                break
            except Exception as exc:
                logger.debug("Failed to load secret_patterns.json in js_analyzer: %s", exc)
    return patterns


class JSRouteExtractor:
    """Extracts hidden endpoints and routes from SPA JavaScript files."""

    def __init__(self, http: RobustHTTPClient, max_scripts: int = 12) -> None:
        self.http = http
        self.max_scripts = max_scripts
        self.secret_patterns = _load_secret_patterns()

    async def analyze(
        self, base_url: str, html_body: str, logger_inst: logging.Logger | None = None
    ) -> tuple[list[str], list[Observation], list[dict[str, Any]]]:
        """Analyze page HTML and linked JavaScript bundles.

        Returns:
            discovered_urls: List of full URLs found in JS code.
            observations: List of Observation objects.
            secret_findings: List of potential secrets or sensitive disclosures found in JS.
        """
        log = logger_inst or logger
        base = base_url.rstrip("/")
        parsed_base = urlparse(base)
        domain = parsed_base.netloc.lower()

        # Step 1: Find script sources
        script_srcs = set()
        for match in re.finditer(r"""<script[^>]+src=["']([^"']+)["']""", html_body, re.IGNORECASE):
            src = match.group(1).strip()
            if src:
                full_src = urljoin(base + "/", src)
                parsed_src = urlparse(full_src)
                # Keep same-origin scripts or relative scripts
                if not parsed_src.netloc or parsed_src.netloc.lower() == domain or "localhost" in parsed_src.netloc:
                    script_srcs.add(full_src)

        log.info("Discovered %d JavaScript bundle(s) in %s", len(script_srcs), base)

        # Also analyze inline script tags from HTML, or full body if raw JS was passed directly
        scripts_to_fetch = list(script_srcs)[: self.max_scripts]
        body_prefix = (html_body or "")[:600].lower()
        is_html_doc = "<html" in body_prefix or "<!doctype" in body_prefix
        if is_html_doc:
            inline_blocks = re.findall(r"<script(?:\s[^>]*)?>([\s\S]*?)</script>", html_body, re.IGNORECASE)
            inline_code = "\n".join(b.strip() for b in inline_blocks if b and b.strip())
            js_contents: list[tuple[str, str]] = [("inline_html", inline_code)] if inline_code else []
        else:
            js_contents = [("inline_html", html_body)] if html_body else []

        # Fetch scripts concurrently (rejecting HTML SPA catch-all responses)
        async def fetch_js(url: str) -> tuple[str, str] | None:
            try:
                res = await self.http.get(url, retries=1)
                if res.status == 200 and res.body:
                    ct = str((getattr(res, "headers", {}) or {}).get("content-type", "")).lower()
                    if "text/html" in ct:
                        return None
                    txt = res.text()
                    if txt[:200].lstrip().lower().startswith(("<!doctype", "<html")):
                        return None
                    return (url, txt)
            except Exception as exc:
                log.debug("Failed to fetch JS bundle %s: %s", url, exc)
            return None

        if scripts_to_fetch:
            results = await asyncio.gather(*(fetch_js(u) for u in scripts_to_fetch), return_exceptions=True)
            for r in results:
                if isinstance(r, tuple):
                    js_contents.append(r)

        # Step 2: Extract routes & endpoints from all JS content
        discovered_paths: set[str] = set()
        secret_findings: list[dict[str, Any]] = []
        seen_secret_values: set[str] = set()

        for source_name, content in js_contents:
            if not content:
                continue

            for pattern in _ROUTE_PATTERNS:
                for m in pattern.finditer(content):
                    raw_path = m.group(1).strip()
                    # Filter out common false-positives
                    if (
                        raw_path.startswith("//")
                        or raw_path.startswith("http://")
                        or raw_path.startswith("https://")
                    ):
                        p_parsed = urlparse(raw_path)
                        if p_parsed.netloc and p_parsed.netloc.lower() != domain:
                            continue
                        raw_path = p_parsed.path + (f"?{p_parsed.query}" if p_parsed.query else "")

                    # Clean up path
                    if not raw_path.startswith("/") and not raw_path.startswith("#"):
                        raw_path = "/" + raw_path

                    # Filter out static asset extensions (images, css, fonts)
                    if any(raw_path.lower().endswith(ext) for ext in [".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".eot"]):
                        continue

                    # Validate reasonable path length and format
                    if 2 <= len(raw_path) <= 150 and not any(c in raw_path for c in "<>{};"):
                        discovered_paths.add(raw_path)

            # Check for exposed secrets
            for pattern, sec_name, severity in self.secret_patterns:
                for sm in pattern.finditer(content):
                    secret_val = (sm.group(sm.lastindex) if sm.lastindex else sm.group(0)).strip().strip("\"'`")
                    # Skip common test/dummy/placeholder values
                    val_low = secret_val.lower()
                    if val_low in {"null", "undefined", "true", "false", "test", "your_key_here", "example", "placeholder"}:
                        continue
                    if any(ph in val_low for ph in ("your_", "placeholder", "insert_", "changeme", "<your", "xxxx")):
                        continue

                    sec_name_lower = sec_name.lower()

                    # Generic pattern noise filtering: reject low-entropy / UI prose / env-name placeholders
                    if any(g in sec_name_lower for g in ("exposed api key", "generic api key", "generic secret", "exposed auth secret")):
                        if " " in secret_val or _shannon_entropy(secret_val) < 3.2:
                            continue

                    # Filter out English PascalCase/camelCase identifiers starting with re_ (e.g., re_MicrosoftTeamsApp)
                    if secret_val.startswith("re_"):
                        suffix = secret_val[3:]
                        if re.match(r"^[A-Z][a-zA-Z]+$", suffix) and not any(c.isdigit() for c in suffix):
                            continue

                    if secret_val in seen_secret_values:
                        continue
                    seen_secret_values.add(secret_val)

                    # Supabase JWT role check: skip or downgrade intentionally public role="anon" keys
                    if "supabase" in sec_name_lower and "jwt" in sec_name_lower:
                        try:
                            import base64
                            jwt_parts = secret_val.split(".")
                            if len(jwt_parts) >= 2:
                                padded = jwt_parts[1] + "=" * ((4 - len(jwt_parts[1]) % 4) % 4)
                                claims = json.loads(base64.urlsafe_b64decode(padded))
                                if isinstance(claims, dict) and claims.get("role") == "anon":
                                    severity = "info"
                        except Exception:
                            pass

                    # Context validation: Google API Keys are public client identifiers unless
                    # explicit AI-specific context (Gemini, Vertex) is present.
                    if "aiza" in secret_val.lower() or "google" in sec_name_lower:
                        start = max(0, sm.start() - 200)
                        end = min(len(content), sm.end() + 200)
                        context = content[start:end].lower()
                        ai_keywords = ("gemini", "generativeai", "google_ai", "googleai", "genai", "vertex")
                        if not any(kw in context for kw in ai_keywords):
                            sec_name = "Public Google Client API Key"
                            severity = "low"

                    # Context validation: Twilio SIDs require proximity to
                    # Twilio-related keywords to confirm it's an actual SID
                    # rather than a random hex string in base64/hash data.
                    sec_name_lower = sec_name.lower()
                    if "twilio" in sec_name_lower and "sid" in sec_name_lower:
                        # Search for Twilio context within ±200 chars of match
                        start = max(0, sm.start() - 200)
                        end = min(len(content), sm.end() + 200)
                        context = content[start:end].lower()
                        twilio_keywords = ("twilio", "accountsid", "account_sid",
                                           "twlo", "messaging", "programmable")
                        if not any(kw in context for kw in twilio_keywords):
                            continue

                    # Context validation: Generic password matches must not be
                    # JavaScript property accesses, variable references, or
                    # form field name assignments.
                    if "password" in sec_name_lower or "generic password" in sec_name_lower:
                        # Value cannot contain statement or block terminators
                        if any(c in secret_val for c in (";", "\n", "\r", "{", "}", ",")):
                            continue
                        context_start = max(0, sm.start() - 50)
                        pre_context = content[context_start:sm.start()].strip()
                        # Skip object property accesses like: a.password, obj.password, el.password
                        if re.search(r"\.\s*$", pre_context) or re.search(r"\.\w+$", pre_context):
                            continue
                        # Skip form field references like: getElementById("password")
                        if re.search(r"(?:getElementById|querySelector|getElementsByName)\s*\(\s*$", pre_context):
                            continue
                        # Skip validation patterns like: password.length, password ===
                        post_context_end = min(len(content), sm.end() + 30)
                        post_context = content[sm.end():post_context_end].strip()
                        if re.search(r"^\s*(?:\.length|===|!==|\|\||&&)", post_context):
                            continue

                    is_public_id = severity in ("low", "info")

                    rec = (
                        "Verify that this client-side API identifier is locked to authorized "
                        "HTTP referrers, origins, and IP constraints in its management console."
                        if is_public_id
                        else "Remove hardcoded credentials, secret keys, and tokens from client-accessible JavaScript files."
                    )
                    masked = _mask_secret(secret_val)
                    raw_loc = source_name if source_name != "inline_html" else base
                    display_loc = raw_loc if len(raw_loc) <= 200 else raw_loc[:197] + "..."
                    secret_findings.append({
                        "id": "JS-PUBLIC-IDENTIFIER" if is_public_id else "JS-EXPOSED-SECRET",
                        "title": f"{sec_name} Disclosed in Client-Side JavaScript",
                        "severity": severity,
                        "confidence": "high",
                        "verification_method": "passive_observation",
                        "category": "web",
                        "target": display_loc,
                        "evidence": f"Pattern matched: {sec_name}\nLocation: {display_loc}\nSnippet: ...{masked}...",
                        "recommendation": rec,
                    })

        discovered_urls: list[str] = []
        for p in sorted(discovered_paths):
            if p.startswith("#"):
                discovered_urls.append(f"{base}/{p}")
            else:
                discovered_urls.append(f"{base}{p}")

        log.info("Extracted %d unique endpoints/routes from JavaScript bundles", len(discovered_urls))

        observations: list[Observation] = [
            Observation("discovered_js_bundles", list(script_srcs), "js-analyzer"),
            Observation("discovered_api_routes", list(sorted(discovered_paths)), "js-analyzer"),
            Observation("discovered_urls", discovered_urls, "js-analyzer"),
        ]

        return discovered_urls, observations, secret_findings
