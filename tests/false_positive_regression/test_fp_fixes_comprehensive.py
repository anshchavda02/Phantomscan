"""Comprehensive regression tests for false-positive fixes across engines, modules, and YAML rules."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from phantomscan.http_client import HTTPResult, RobustHTTPClient


def _resp(
    url: str = "https://example.com/",
    status: int = 200,
    body: str | bytes = "",
    headers: dict[str, str] | None = None,
    ct: str = "text/html",
    elapsed_ms: int = 20,
) -> HTTPResult:
    b = body.encode("utf-8") if isinstance(body, str) else body
    hdrs = dict(headers or {})
    hdrs.setdefault("content-type", ct)
    return HTTPResult(
        url=url,
        status=status,
        headers=hdrs,
        cookies={},
        body=b,
        raw_set_cookies=[],
        redirect_chain=[],
        response_time_ms=elapsed_ms,
        content_type=ct,
    )


class TestCoreEngineFalsePositiveFixes:
    """Verify P0/P1/P2 fixes across RuleEngine, CVE, VulnChain, Compliance, Postprocess, and Gate."""

    @pytest.mark.asyncio
    async def test_rules_engine_defaults_and_negative_matcher(self, tmp_path: Path):
        from phantomscan.rules_engine import RuleEngine

        rule_file = tmp_path / "test-rule.yaml"
        rule_file.write_text(
            "id: test-strict-rule\n"
            "info:\n"
            "  name: Test Strict Rule\n"
            "  severity: high\n"
            "requests:\n"
            "  - method: GET\n"
            "    path:\n"
            "      - '{{BaseURL}}/secret'\n"
            "    matchers:\n"
            "      - type: status\n"
            "        status: [200]\n"
            "      - type: word\n"
            "        part: header\n"
            "        words: ['x-custom-leak']\n"
            "      - type: word\n"
            "        negative: true\n"
            "        words: ['<!DOCTYPE']\n",
            encoding="utf-8",
        )
        engine = RuleEngine(rules_dir=str(tmp_path))
        req_def = engine.rules[0]["requests"][0]

        # Missing/blocked because negative DOCTYPE is present (must NOT match under default AND + negative)
        matched_html = await engine._match_response(
            req_def,
            status=200,
            body="<!DOCTYPE html><html>Hello</html>",
            headers={"x-custom-leak": "1"},
        )
        assert not matched_html

        # Positive match only when DOCTYPE is absent and header matcher matches
        matched_ok = await engine._match_response(
            req_def,
            status=200,
            body="secret_payload=1",
            headers={"x-custom-leak": "1"},
        )
        assert matched_ok

    def test_cve_engine_strict_aliases_and_coarse_patch_confidence(self):
        from modules.cve_engine import CVEEngine, TechnologyVersion

        engine = CVEEngine()
        # Substring lookalike vendor/product must NOT alias into Apache/PHP/WordPress CVEs
        fake_wp = TechnologyVersion(vendor="wordpress-plugin-foo", product="elementor", version="3.0.0", evidence_methods=2)
        assert engine._match_curated_cves(fake_wp, "example.com") == []

        # 2-part coarse PHP version matching a 3-part fix boundary gets downgraded confidence
        coarse_php = TechnologyVersion(vendor="php", product="php", version="8.2", evidence_methods=2)
        findings = engine._match_curated_cves(coarse_php, "example.com")
        php2shell = [f for f in findings if f.id == "CVE-2026-109618"]
        assert php2shell and php2shell[0].confidence == "medium"

    def test_vuln_chain_skips_info_low_and_substring_fp(self):
        from phantomscan.modules.vuln_chain import VulnChainEngine

        engine = VulnChainEngine()
        noise = [
            {"id": "INFO-REDIRECT", "title": "HTTP to HTTPS redirect detected", "severity": "info"},
            {"id": "INFO-LOGIN", "title": "Login page found", "severity": "info"},
            {"id": "LOW-ADMIN", "title": "Admin link in footer", "severity": "low"},
            {"id": "XSS-FP", "title": "Reflected XSS", "severity": "medium", "suppressed": True},
        ]
        assert engine.analyze_chains(noise) == []

    def test_compliance_ignores_rce_substring_and_evidence_text(self):
        from phantomscan.modules.compliance import ComplianceReporter

        reporter = ComplianceReporter()
        findings = [
            {
                "id": "TLS-CERT-NOTICE",
                "title": "TLS Certificate Enforced Notice",
                "severity": "medium",
                "category": "ssl",
                "evidence": "Certificate enforced; sql injection and xss protections verified OK",
            }
        ]
        comp = reporter.generate_compliance_report(findings, "https://example.com")
        owasp = next(c for c in comp if c["id"] == "COMPLIANCE-OWASP-TOP10")
        assert "FAIL: 0/10" in owasp["evidence"]

    def test_score_clean_scan_with_meta_findings_scores_100(self):
        from phantomscan.postprocess import score

        obs = [
            {"name": "scheme", "value": "https"},
            {"name": "ssl_grade", "value": "A+"},
            {"name": "waf", "value": "Cloudflare"},
            {"name": "cdn", "value": "Cloudflare CDN"},
            {"name": "open_tcp_ports", "value": [443]},
        ]
        meta_only = [
            {"id": "COMPLIANCE-OWASP-TOP10", "title": "OWASP", "severity": "info", "category": "compliance"},
            {"id": "AI-NARRATIVE-SUMMARY", "title": "Narrative", "severity": "info", "category": "reporting"},
        ]
        assert score(meta_only, observations=obs) == 100

    def test_postprocess_wildcards_and_analytics_cookie_scope(self, tmp_path: Path):
        from phantomscan.postprocess import load_known_platform, post_process

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        (data_dir / "known_platforms.json").write_text(
            json.dumps({
                "platforms": [
                    {
                        "domain": "amazonaws.com",
                        "aliases": ["*.s3.amazonaws.com"],
                        "suppress_findings": ["No Rate Limiting Detected"],
                        "minimum_score": 70,
                    }
                ]
            }),
            encoding="utf-8",
        )
        platform = load_known_platform(data_dir, "bucket.s3.amazonaws.com")
        assert platform is not None

        findings = [
            {
                "id": "AUTH-NO-BRUTE-FORCE-PROTECTION",
                "title": "No Rate Limiting or Brute-Force Protection on Login",
                "severity": "high",
                "confidence": "high",
                "category": "auth",
                "evidence": "provider check without csrf",
            },
            {
                "id": "SQLI-PROVIDER-NID",
                "title": "SQL Injection in provider parameter",
                "severity": "critical",
                "confidence": "high",
                "category": "injection",
                "evidence": "parameter nid / provider triggered MySQL error",
            },
        ]
        kept, suppressed, _ = post_process(
            findings, [], data_dir=data_dir, target_host="bucket.s3.amazonaws.com",
            include_medium=True, include_low=True,
        )
        assert len(suppressed) == 1
        assert len(kept) == 1 and kept[0]["severity"] == "critical"

    def test_finding_gate_xss_checks_payload_not_response(self):
        from phantomscan.modules.finding_gate import gate_finding

        rejected = gate_finding({
            "id": "XSS-REFLECTED",
            "title": "Reflected XSS in q",
            "severity": "high",
            "confidence": "high",
            "evidence": "Payload: benign123 | Response: <html><body>benign123</body></html>",
        })
        assert rejected is None


class TestYamlTemplateAndModuleFalsePositives:
    """Verify tightened YAML matchers, injection detectors, and disclosure scanners."""

    def test_yaml_templates_reject_false_positives(self):
        from modules.matcher_engine import MatcherEngine
        from modules.template_loader import TemplateLoader

        loader = TemplateLoader(templates_dir=Path("rules"))
        templates = {t.id: t for t in loader.load_directory()}
        matcher = MatcherEngine()

        # spring-core-rce must NOT fire on plain 400 Whitelabel referencing org.springframework
        s4s = templates["spring-core-rce"]
        res = matcher.evaluate(
            _resp(status=400, body='{"error":"Bad Request","trace":"org.springframework.web"}', ct="application/json"),
            s4s.requests[0].matchers,
            s4s.requests[0].matchers_condition,
        )
        assert not res.matched

        # spring-boot-actuator-exposure must NOT fire on plain "SIGN UP" / "UP" text
        act = templates["spring-boot-actuator-exposure"]
        res_act = matcher.evaluate(
            _resp(status=200, body="SIGN UP for updates", ct="text/plain"),
            act.requests[0].matchers,
            act.requests[0].matchers_condition,
        )
        assert not res_act.matched

        # php-cgi-arg-injection-rce must NOT fire if raw <?php payload is echoed back
        phpcgi = templates["php-cgi-arg-injection-rce"]
        res_php = matcher.evaluate(
            _resp(status=200, body="<?php echo 'php_cgi_cve_2024_4577_confirmed'; die(); ?>", ct="text/plain"),
            phpcgi.requests[0].matchers,
            phpcgi.requests[0].matchers_condition,
        )
        assert not res_php.matched

    @pytest.mark.asyncio
    async def test_second_order_rejects_plain_echo(self):
        from phantomscan.modules.second_order import SecondOrderDetector

        stored_values: list[str] = []
        mock_http = MagicMock(spec=RobustHTTPClient)

        async def mock_post(url: str, **kwargs):
            data = kwargs.get("json") or kwargs.get("data") or {}
            stored_values.extend(str(v) for v in data.values())
            return _resp(url, status=201, body='{"ok": true}', ct="application/json")

        async def mock_get(url: str, **kwargs):
            # Safely HTML-escape & echo comments verbatim without evaluating SSTI/SQLi/XSS
            escaped = " | ".join(
                v.replace("<", "&lt;").replace(">", "&gt;") for v in stored_values
            )
            return _resp(url, status=200, body=f"<html><body>{escaped}</body></html>")

        mock_http.post = AsyncMock(side_effect=mock_post)
        mock_http.get = AsyncMock(side_effect=mock_get)

        findings = await SecondOrderDetector(mock_http).run("https://example.com", [])
        assert findings == []

    @pytest.mark.asyncio
    async def test_race_condition_ignores_429_rate_limits(self):
        from phantomscan.modules.race_condition import RaceConditionDetector

        calls = 0
        mock_http = MagicMock(spec=RobustHTTPClient)

        async def mock_post(url: str, **kwargs):
            nonlocal calls
            calls += 1
            st = 200 if calls <= 5 else 429
            return _resp(url, status=st, body="ok" if st == 200 else "Too Many Requests", ct="application/json")

        mock_http.post = AsyncMock(side_effect=mock_post)
        detector = RaceConditionDetector(mock_http)
        assert await detector._test_race("https://example.com/api/redeem", 20) is None

    @pytest.mark.asyncio
    async def test_env_debug_scanner_skips_env_example_and_public_config(self):
        from modules.env_debug_scanner import EnvDebugScanner

        scanner = EnvDebugScanner(MagicMock())
        assert scanner._classify("/.env.example", "https://example.com/.env.example", "DB_PASSWORD=changeme", "text/plain") is None
        assert scanner._classify("/api/config", "https://example.com/api/config", '{"appName": "Shop"}', "application/json") is None
        assert scanner._classify("/package.json", "https://example.com/package.json", '{"name": "widget"}', "application/json") is None

    @pytest.mark.asyncio
    async def test_firebase_auditor_rejects_empty_collections_and_null_newline(self):
        from phantomscan.modules.ai_app_security import FirebaseAuditorV2

        mock_http = MagicMock(spec=RobustHTTPClient)

        async def mock_get(url: str, **kwargs):
            if url.endswith("/.json"):
                return _resp(url, status=200, body="null\n", ct="application/json")
            if "firestore" in url:
                return _resp(url, status=200, body='{"documents": []}', ct="application/json")
            if "firebasestorage" in url:
                return _resp(url, status=200, body='{"items": []}', ct="application/json")
            return _resp(url, status=404)

        mock_http.get = AsyncMock(side_effect=mock_get)
        mock_http.request = AsyncMock(return_value=_resp(status=401))

        auditor = FirebaseAuditorV2(mock_http)
        findings = await auditor.audit({
            "databaseURL": "https://demo.firebaseio.com",
            "projectId": "demo",
            "storageBucket": "demo.appspot.com",
        })
        assert findings == []
