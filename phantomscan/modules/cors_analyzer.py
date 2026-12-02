"""CORS Misconfiguration Analyzer.

Detects CORS misconfigurations including wildcard origins, null origin trust,
and dynamic origin reflection allowing arbitrary external origins with credentials.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

from phantomscan.models import Finding

logger = logging.getLogger(__name__)


class CORSAnalyzer:
    """Analyzer for Cross-Origin Resource Sharing (CORS) misconfigurations."""

    TEST_ORIGIN = "https://evil-phantomscan.com"

    def __init__(self, http: Any = None) -> None:
        self.http = http

    def analyze_headers(self, headers: dict[str, str], url: str = "") -> list[Finding]:
        """Passive analysis of CORS response headers."""
        findings: list[Finding] = []
        lowered = {k.lower(): str(v) for k, v in headers.items()}
        cors_origin = lowered.get("access-control-allow-origin", "").strip()
        cors_creds = lowered.get("access-control-allow-credentials", "false").strip().lower()

        if not cors_origin:
            return findings

        # Exclude WAF / Bot protection challenge endpoints from CORS findings
        # AWS WAF sets 'access-control-allow-origin: *' and 'x-amzn-waf-action: challenge'
        if (
            "x-amzn-waf-action" in lowered
            or lowered.get("access-control-expose-headers") == "x-amzn-waf-action"
            or lowered.get("cf-mitigated") == "challenge"
        ):
            logger.debug("Skipping CORS analysis for WAF challenge response on %s", url)
            return findings

        if cors_origin == "*":
            if cors_creds == "true":
                findings.append(Finding(
                    id="CORS-WILDCARD-WITH-CREDENTIALS",
                    title="CORS Wildcard with Credentials Enabled",
                    severity="high",
                    confidence="high",
                    verification_method="passive_observation",
                    category="web",
                    target=url,
                    evidence=f"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: {cors_creds}",
                    recommendation="Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. Use an explicit whitelist of trusted origins.",
                ))
            else:
                findings.append(Finding(
                    id="CORS-WILDCARD-ORIGIN",
                    title="CORS Wildcard Origin Advertised",
                    severity="low",
                    confidence="high",
                    verification_method="passive_observation",
                    category="web",
                    target=url,
                    evidence="Access-Control-Allow-Origin: *",
                    recommendation="Restrict Access-Control-Allow-Origin to trusted application domains if private data is served.",
                ))
        elif cors_origin.lower() == "null":
            findings.append(Finding(
                id="CORS-NULL-ORIGIN-ALLOWED",
                title="CORS Trusts 'null' Origin",
                severity="medium",
                confidence="high",
                verification_method="passive_observation",
                category="web",
                target=url,
                evidence=f"Access-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: {cors_creds}",
                recommendation="Do not allow origin 'null'. Attackers can exploit sandboxed iframes or local HTML files to access resources.",
            ))

        return findings

    async def test_origin_reflection(self, http_client: Any, url: str) -> list[Finding]:
        """Actively test if an arbitrary origin is reflected with or without credentials."""
        findings: list[Finding] = []
        if not http_client or not url:
            return findings

        parsed_target = urlparse(url)
        host = parsed_target.hostname or ""
        test_origins: list[tuple[str, str]] = [
            (self.TEST_ORIGIN, "arbitrary"),
            ("null", "null"),
        ]
        if host:
            test_origins.extend([
                (f"https://{host}.evil.com", "prefix"),
                (f"https://evil{host}", "suffix"),
            ])

        for test_origin, kind in test_origins:
            try:
                res = await http_client.get(url, headers={"Origin": test_origin})
                status_code = getattr(res, "status", 0)
                if not res or status_code < 200 or status_code >= 300:
                    continue

                headers = getattr(res, "headers", {})
                lowered = {k.lower(): str(v) for k, v in headers.items()}
                if "x-amzn-waf-action" in lowered or lowered.get("cf-mitigated") == "challenge":
                    continue

                acao = lowered.get("access-control-allow-origin", "").strip()
                acac = lowered.get("access-control-allow-credentials", "false").strip().lower()
                # Static public assets without credentials reflecting Origin are benign CDN behavior
                url_path = urlparse(url).path.lower()
                if acac != "true" and url_path.endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico")):
                    continue

                if acao == test_origin:
                    if kind == "arbitrary":
                        if acac == "true":
                            findings.append(Finding(
                                id="CORS-ARBITRARY-ORIGIN-WITH-CREDENTIALS",
                                title="Critical CORS Origin Reflection with Credentials",
                                severity="critical",
                                confidence="high",
                                verification_method="active_confirmation",
                                category="web",
                                target=url,
                                evidence=(
                                    f"Sent Origin: {test_origin}\n"
                                    f"Received Access-Control-Allow-Origin: {acao}\n"
                                    f"Received Access-Control-Allow-Credentials: {acac}"
                                ),
                                recommendation="Validate Origin headers against an explicit, strict server-side whitelist. Never blindly reflect the Origin header when credentials are supported.",
                            ))
                        else:
                            findings.append(Finding(
                                id="CORS-ARBITRARY-ORIGIN-REFLECTED",
                                title="Insecure CORS Arbitrary Origin Reflection",
                                severity="medium",
                                confidence="high",
                                verification_method="active_confirmation",
                                category="web",
                                target=url,
                                evidence=(
                                    f"Sent Origin: {test_origin}\n"
                                    f"Received Access-Control-Allow-Origin: {acao}"
                                ),
                                recommendation="Ensure the Origin header is validated against an allowed whitelist instead of being reflected.",
                            ))
                    elif kind == "null" and not any(f.id == "CORS-ARBITRARY-ORIGIN-WITH-CREDENTIALS" for f in findings):
                        findings.append(Finding(
                            id="CORS-NULL-ORIGIN-ALLOWED",
                            title="CORS Allows 'null' Origin",
                            severity="high" if acac == "true" else "medium",
                            confidence="high",
                            verification_method="active_confirmation",
                            category="web",
                            target=url,
                            evidence=(
                                f"Sent Origin: null\n"
                                f"Received Access-Control-Allow-Origin: {acao}\n"
                                f"Received Access-Control-Allow-Credentials: {acac}"
                            ),
                            recommendation="Disallow the 'null' Origin in CORS policies, as sandboxed iframes and local files send Origin: null.",
                        ))
                    elif kind in ("prefix", "suffix") and not any(
                        f.id in ("CORS-ARBITRARY-ORIGIN-WITH-CREDENTIALS", "CORS-ARBITRARY-ORIGIN-REFLECTED")
                        for f in findings
                    ):
                        findings.append(Finding(
                            id="CORS-ORIGIN-WHITELIST-BYPASS",
                            title="Weak CORS Origin Regex / Allowlist Bypass",
                            severity="high" if acac == "true" else "medium",
                            confidence="high",
                            verification_method="active_confirmation",
                            category="web",
                            target=url,
                            evidence=(
                                f"Bypass Origin ({kind}): {test_origin}\n"
                                f"Received Access-Control-Allow-Origin: {acao}\n"
                                f"Received Access-Control-Allow-Credentials: {acac}"
                            ),
                            recommendation="Anchor origin regexes cleanly (^https://...) with exact hostname matching rather than prefix/suffix substring checks.",
                        ))
            except Exception as exc:
                logger.debug("CORS active reflection test failed for %s (%s): %s", url, test_origin, exc)

        return findings

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """DAG pipeline execution method for CORS analysis."""
        findings: list[Finding] = []
        tested_urls: set[str] = set()

        # 1. Passive analysis from observations
        for obs in observations:
            name = obs.get("name", "")
            val = obs.get("value")
            if name in ("headers", "http_headers", "response_headers") and isinstance(val, dict):
                findings.extend(self.analyze_headers(val, url=base_url))

        # 2. Active origin reflection testing
        if self.http:
            import asyncio
            from urllib.parse import urljoin, urlparse
            targets_to_test = [base_url]
            static_exts = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico")
            for obs in observations:
                name = obs.get("name", "")
                val = obs.get("value")
                if name in ("discovered_urls", "api_endpoints", "discovered_api_routes") and isinstance(val, list):
                    for item in val:
                        cand_url = ""
                        if isinstance(item, dict):
                            cand_url = str(item.get("url", ""))
                        elif isinstance(item, str):
                            cand_url = item
                        if cand_url and not cand_url.startswith("http") and cand_url.startswith("/"):
                            cand_url = urljoin(base_url.rstrip("/") + "/", cand_url.lstrip("/"))
                        if cand_url.startswith("http") and cand_url not in targets_to_test:
                            if urlparse(cand_url).path.lower().endswith(static_exts):
                                continue
                            targets_to_test.append(cand_url)
                            if len(targets_to_test) >= 6:
                                break
                if len(targets_to_test) >= 6:
                    break

            sem = asyncio.Semaphore(6)

            async def _probe_url(u: str) -> list[Finding]:
                async with sem:
                    return await self.test_origin_reflection(self.http, u)

            unique_urls = []
            for u in targets_to_test:
                if u not in tested_urls:
                    tested_urls.add(u)
                    unique_urls.append(u)

            results = await asyncio.gather(*(_probe_url(u) for u in unique_urls), return_exceptions=True)
            for active_res in results:
                if isinstance(active_res, list):
                    findings.extend(active_res)

        # Deduplicate findings by id + target
        deduped: dict[str, Finding] = {}
        for f in findings:
            key = f"{f.id}:{f.target}"
            if key not in deduped:
                deduped[key] = f

        return [f.to_dict() if hasattr(f, "to_dict") else f for f in deduped.values()]

