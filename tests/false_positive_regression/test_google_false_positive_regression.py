"""False-Positive Regression Tests for Google.com and modern SPA scan accuracy.

Covers:
1. SSTI multi-stage dynamic math verification (no false flags from coincidental numbers in HTML).
2. JS Analyzer public client key classification (AIza... keys as Low/Info public IDs vs High private secrets).
3. Supply-chain library version extraction without single-dot matches.
4. IDOR / BOLA baseline differential checks against HTML pages.
5. Compliance & AI Narrative clean finding filtering.
"""

from __future__ import annotations

import asyncio
import pytest
from unittest.mock import AsyncMock, MagicMock

from phantomscan.http_client import RobustHTTPClient, HTTPResult
from phantomscan.injection_target import InjectionTarget
from phantomscan.js_analyzer import JSRouteExtractor
from phantomscan.modules.business_logic import BusinessLogicAnalyzer
from phantomscan.modules.compliance import ComplianceReporter
from phantomscan.modules.ai_narrative import AINarrativeReporter
from phantomscan.modules.idor_detector import IDORDetector
from phantomscan.modules.ssti_detector import SSTIDetector
from phantomscan.modules.supply_chain import SupplyChainAnalyzer


# ── 1. SSTI Multi-Stage Dynamic Math Verification ─────────────────────────────

@pytest.mark.asyncio
async def test_ssti_rejects_coincidental_numbers_in_dynamic_html():
    """Verify that SSTI detector does not trigger when dynamic responses happen to contain numbers."""
    http = MagicMock(spec=RobustHTTPClient)

    # Baseline response (no 49, no random products)
    baseline_resp = MagicMock(spec=HTTPResult)
    baseline_resp.text.return_value = "<html><body>Google Search Preferences Version 100</body></html>"
    baseline_resp.status = 200

    # Probe response: contains random numbers like '49' and a timestamp, but doesn't compute math
    probe_resp = MagicMock(spec=HTTPResult)
    probe_resp.text.return_value = "<html><body>Preferences saved at timestamp 1740949000 with offset 49</body></html>"
    probe_resp.status = 200

    http.get = AsyncMock(side_effect=[baseline_resp, probe_resp, probe_resp, probe_resp, probe_resp, probe_resp, probe_resp])

    detector = SSTIDetector(http=http)
    target = InjectionTarget(
        url="https://www.google.com/setprefs",
        method="GET",
        param_name="sig",
        original_value="0_test",
        all_params={"sig": "0_test", "hl": "en"},
    )

    result = await detector._test_ssti(target, "sig", "0_test")
    assert result is None, "SSTI detector falsely triggered on coincidental numbers in HTML"


@pytest.mark.asyncio
async def test_ssti_confirms_genuine_template_evaluation():
    """Verify that SSTI detector confirms genuine mathematical evaluation across two stages."""
    http = MagicMock(spec=RobustHTTPClient)

    baseline_resp = MagicMock(spec=HTTPResult)
    baseline_resp.text.return_value = "<html>Hello Guest</html>"
    baseline_resp.status = 200

    async def mock_get(url, **kwargs):
        resp = MagicMock(spec=HTTPResult)
        resp.status = 200
        # If expression is Jinja math, dynamically evaluate and reflect
        import re
        from urllib.parse import unquote_plus
        raw_url = unquote_plus(url)
        m = re.search(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", raw_url)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            resp.text.return_value = f"<html>Result: {a * b}</html>"
        else:
            resp.text.return_value = "<html>Hello Guest</html>"
        return resp

    http.get = AsyncMock(side_effect=mock_get)

    detector = SSTIDetector(http=http)
    target = InjectionTarget(
        url="https://vulnerable.local/profile",
        method="GET",
        param_name="name",
        original_value="guest",
        all_params={"name": "guest"},
    )

    result = await detector._test_ssti(target, "name", "guest")
    assert result is not None, "SSTI detector failed to confirm genuine template evaluation"
    assert result["id"] == "SSTI-INJECTION"
    assert result["severity"] == "critical"
    assert "Confirmation Probe 2:" in result["evidence"]


# ── 2. JS Secret vs Public Identifier Classification ──────────────────────────

@pytest.mark.asyncio
async def test_js_analyzer_classifies_google_api_key_as_low_public_id():
    """Verify Google Public API Key (AIza...) is classified as Low severity public identifier, not High secret."""
    http = MagicMock(spec=RobustHTTPClient)

    js_code = """
    var config = {
        apiKey: "AIzaSyBwQcjgmXUAsw5r4FZXO5t8_EZ_aUm_TGE",
        authDomain: "app.firebaseapp.com",
        projectId: "google-test"
    };
    """
    extractor = JSRouteExtractor(http=http)
    _, _, secrets = await extractor.analyze("https://www.google.com", js_code)

    assert len(secrets) == 1
    sec = secrets[0]
    assert sec["id"] == "JS-PUBLIC-IDENTIFIER"
    assert sec["severity"] == "low"
    assert "Public Google Client API Key" in sec["title"]


@pytest.mark.asyncio
async def test_js_analyzer_classifies_private_keys_as_high_severity():
    """Verify confidential private secrets (AWS, Stripe secret) remain High severity."""
    http = MagicMock(spec=RobustHTTPClient)

    js_code = """
    const awsKey = "AKIAIOSFODNN7EXAMPLE";
    const stripeSecret = "sk_test_51Abcdefghijklmnopqrstuvw";
    """
    extractor = JSRouteExtractor(http=http)
    _, _, secrets = await extractor.analyze("https://example.com", js_code)

    assert len(secrets) == 2
    for sec in secrets:
        assert sec["severity"] == "high"
        assert sec["id"] == "JS-EXPOSED-SECRET"


# ── 3. Supply Chain Library Regex Precision ───────────────────────────────────

def test_supply_chain_ignores_lone_dots_in_minified_code():
    """Verify that angular. or triangular. in JS does not extract '.' as a library version."""
    analyzer = SupplyChainAnalyzer(http=MagicMock(spec=RobustHTTPClient))

    minified_js = """
    var x = {angular: {}};
    function isTriangular(n) { return triangular.calculate(n); }
    angular.element(document).ready(function() {});
    """

    findings = analyzer._detect_outdated_libraries(minified_js)
    assert len(findings) == 0, f"False positive library detections found: {findings}"


def test_supply_chain_extracts_valid_library_version():
    """Verify that genuine version strings like angular.js v1.8.2 are properly detected."""
    analyzer = SupplyChainAnalyzer(http=MagicMock(spec=RobustHTTPClient))

    js_with_ver = """
    /*! AngularJS v1.8.2 | (c) 2010-2020 Google, Inc. | angularjs.org/license */
    """
    findings = analyzer._detect_outdated_libraries(js_with_ver)
    assert len(findings) >= 1
    assert any("1.8.2" in f["title"] for f in findings)


# ── 4. IDOR / BOLA Differential Verification ──────────────────────────────────

@pytest.mark.asyncio
async def test_idor_ignores_static_html_pages_with_numeric_params():
    """Verify IDOR detector ignores HTML search/preference pages where numbers vary but content is static."""
    http = MagicMock(spec=RobustHTTPClient)

    html_page = """
    <html>
        <head><title>Google Preferences</title></head>
        <body>
            <form action="/setprefs">
                <input name="username" type="text" />
                <button name="submit">Save Account Preferences</button>
            </form>
            <p>Profile description and category options.</p>
        </body>
    </html>
    """

    resp = MagicMock(spec=HTTPResult)
    resp.status = 200
    resp.body = html_page.encode("utf-8")
    resp.text.return_value = html_page
    resp.headers = {"content-type": "text/html; charset=utf-8"}

    http.get = AsyncMock(return_value=resp)

    detector = IDORDetector(http=http)
    obs = [{
        "name": "discovered_urls",
        "value": ["https://www.google.com/setprefs?sig=0_test&fg=1&ictx=0"],
    }]

    findings = await detector.run("https://www.google.com", obs)
    assert len(findings) == 0, f"False positive IDOR findings emitted: {findings}"


# ── 5. Compliance & Narrative Clean Finding Filtering ─────────────────────────

def test_compliance_and_narrative_filter_suppressed_findings():
    """Verify compliance reports and AI narrative do not include suppressed or meta findings."""
    raw_findings = [
        {
            "id": "XSS-REFLECTED",
            "title": "Reflected Cross-Site Scripting (XSS)",
            "severity": "high",
            "confidence": "high",
            "category": "injection",
            "evidence": "Injected <script>alert(1)</script>",
        },
        {
            "id": "IDOR-BOLA",
            "title": "Potential IDOR / BOLA — Object ID Manipulation",
            "severity": "high",
            "confidence": "medium",
            "category": "idor",
            "suppression_reason": "Below confidence filter: medium",
        },
        {
            "id": "AI-NARRATIVE-SUMMARY",
            "title": "Executive Summary & Remediation Narrative",
            "severity": "info",
            "confidence": "high",
            "category": "reporting",
        },
    ]

    narrative_rep = AINarrativeReporter()
    text = narrative_rep.generate_narrative(raw_findings, "https://example.com")
    assert "identified 1 vulnerabilities" in text
    assert "idor" not in text.lower()

    compliance_rep = ComplianceReporter()
    comp_findings = compliance_rep.generate_compliance_report(raw_findings, "https://example.com")
    assert len(comp_findings) == 3
    # Check that OWASP Top 10 only counts the 1 real injection finding
    owasp_evidence = comp_findings[0]["evidence"]
    assert "Injection — FAIL (1 findings)" in owasp_evidence
    assert "Broken Access Control — PASS" in owasp_evidence


def test_compliance_benchmarks_no_meta_self_matching():
    """Verify that parse_compliance_data does not fail controls due to COMPLIANCE-* or AI-NARRATIVE evidence."""
    from phantomscan.reporting import parse_compliance_data

    # Simulate google.com scan result with 3 real findings and meta findings
    findings = [
        {
            "id": "SECURITY-HEADERS-GROUPED",
            "title": "Security headers policy incomplete",
            "severity": "medium",
            "category": "web",
            "evidence": "Missing: HSTS, Content-Security-Policy, X-Content-Type-Options",
        },
        {
            "id": "JS-PUBLIC-IDENTIFIER",
            "title": "Public Google Client API Key Disclosed in Client-Side JavaScript",
            "severity": "low",
            "category": "web",
            "evidence": "Pattern matched: Public Google Client API Key",
        },
        {
            "id": "SC-SECRET-GOOGLE-PUBLIC-API-KEY",
            "title": "Google Public API Key Exposed in JavaScript",
            "severity": "low",
            "category": "supply-chain",
            "evidence": "Found 4 potential Google Public API Key(s)",
        },
        {
            "id": "COMPLIANCE-OWASP-TOP10",
            "title": "OWASP Top 10 (2021) Compliance Status",
            "severity": "info",
            "category": "compliance",
            "evidence": "OWASP Top 10 Compliance Assessment:\n  PASS: 9/10  FAIL: 1/10\n  ✓ A01:2021: Broken Access Control — PASS\n  ✓ A02:2021: Cryptographic Failures — PASS\n  ✓ A03:2021: Injection — PASS\n  ✓ A04:2021: Insecure Design — PASS\n  ✗ A05:2021: Security Misconfiguration — FAIL (1 findings)\n  ✓ A06:2021: Vulnerable Components — PASS\n  ✓ A07:2021: Auth Failures — PASS\n  ✓ A08:2021: Software and Data Integrity — PASS\n  ✓ A09:2021: Logging and Monitoring — PASS\n  ✓ A10:2021: SSRF — PASS",
        },
        {
            "id": "COMPLIANCE-PCIDSS",
            "title": "PCI DSS v4.0 Compliance Status",
            "severity": "info",
            "category": "compliance",
            "evidence": "PCI DSS v4.0 Compliance Assessment:\n  PASS: 6/8  FAIL: 2/8",
        },
        {
            "id": "COMPLIANCE-NIST",
            "title": "NIST 800-53 Control Mapping",
            "severity": "info",
            "category": "compliance",
            "evidence": "NIST 800-53 Compliance Assessment:\n  PASS: 6/7  FAIL: 1/7",
        },
        {
            "id": "AI-NARRATIVE-SUMMARY",
            "title": "Executive Summary & Remediation Narrative",
            "severity": "info",
            "category": "reporting",
            "evidence": "The assessment identified 3 vulnerabilities...",
        },
    ]

    comp_data = parse_compliance_data(findings)
    assert len(comp_data.frameworks) == 3

    owasp_fw = next(f for f in comp_data.frameworks if f["name"] == "OWASP Top 10")
    # OWASP should pass 9 out of 10 controls (only A05 Security Misconfiguration fails due to missing headers)
    assert owasp_fw["passed"] == 9
    assert owasp_fw["failed"] == 1
    assert any("A05:2021" in c for c in owasp_fw["failing_controls"])
    # Injection, Broken Access Control, SSRF, etc. MUST NOT be in failing controls
    assert not any("A01:2021" in c for c in owasp_fw["failing_controls"])
    assert not any("A03:2021" in c for c in owasp_fw["failing_controls"])
    assert not any("A10:2021" in c for c in owasp_fw["failing_controls"])

    pci_fw = next(f for f in comp_data.frameworks if f["name"] == "PCI DSS v4.0")
    # PCI DSS should have high pass rate, and not fail on network security, vuln scanning, etc.
    assert pci_fw["passed"] >= 6
    assert not any("1.3" in c for c in pci_fw["failing_controls"])
    assert not any("11.3" in c for c in pci_fw["failing_controls"])

    nist_fw = next(f for f in comp_data.frameworks if f["name"] == "NIST 800-53")
    # NIST 800-53 should have high pass rate
    assert nist_fw["passed"] >= 6
    assert not any("AC-3" in c for c in nist_fw["failing_controls"])
    assert not any("SI-10" in c for c in nist_fw["failing_controls"])


# ── 6. Business Logic Method Tampering Static Terms & Baseline Diff ───────────

def test_business_logic_ignores_static_legal_terms_pages():
    """Verify that static legal/terms URLs are not harvested as business-logic targets."""
    analyzer = BusinessLogicAnalyzer(http=MagicMock(spec=RobustHTTPClient))
    observations = [
        {
            "name": "discovered_urls",
            "value": [
                "https://www.google.com/intl/en_us/ads/coupons/terms/cyoi/",
                "https://www.google.com/intl/en_in/ads/coupons/terms/cyoi/",
                "https://www.google.com/policies/privacy/",
                "https://www.google.com/api/v1/coupons/apply",
            ],
        }
    ]
    endpoints = analyzer._extract_endpoints("https://www.google.com", observations)
    assert "https://www.google.com/api/v1/coupons/apply" in endpoints
    assert "https://www.google.com/intl/en_us/ads/coupons/terms/cyoi/" not in endpoints
    assert "https://www.google.com/intl/en_in/ads/coupons/terms/cyoi/" not in endpoints
    assert "https://www.google.com/policies/privacy/" not in endpoints


@pytest.mark.asyncio
async def test_business_logic_method_tampering_baseline_differential_suppresses_dynamic_html():
    """Verify that method tampering on HTML pages with small variance (<15%) is suppressed."""
    http = MagicMock(spec=RobustHTTPClient)

    baseline_html = "<html><head><title>Terms</title></head><body>Nonce: 12345678</body></html>" * 10
    put_html = "<html><head><title>Terms</title></head><body>Nonce: 87654321</body></html>" * 10

    baseline_resp = MagicMock(spec=HTTPResult)
    baseline_resp.status = 200
    baseline_resp.body = baseline_html.encode("utf-8")
    baseline_resp.text.return_value = baseline_html
    baseline_resp.headers = {"content-type": "text/html; charset=utf-8"}

    put_resp = MagicMock(spec=HTTPResult)
    put_resp.status = 200
    put_resp.body = put_html.encode("utf-8")
    put_resp.text.return_value = put_html
    put_resp.headers = {"content-type": "text/html; charset=utf-8"}

    http.get = AsyncMock(return_value=baseline_resp)
    http.request = AsyncMock(return_value=put_resp)

    analyzer = BusinessLogicAnalyzer(http=http)
    findings = await analyzer._test_method_tampering(
        "https://www.google.com",
        ["https://www.google.com/terms"],
    )
    assert len(findings) == 0, f"Method tampering falsely triggered on static HTML page: {findings}"


@pytest.mark.asyncio
async def test_business_logic_method_tampering_confirms_valid_api_state_change():
    """Verify that method tampering confirms genuine state changes on APIs (e.g. JSON success / 204)."""
    http = MagicMock(spec=RobustHTTPClient)

    baseline_resp = MagicMock(spec=HTTPResult)
    baseline_resp.status = 200
    baseline_resp.body = b'{"status": "ready"}'
    baseline_resp.text.return_value = '{"status": "ready"}'
    baseline_resp.headers = {"content-type": "application/json"}

    api_resp = MagicMock(spec=HTTPResult)
    api_resp.status = 200
    api_resp.body = b'{"success": true, "message": "Coupon applied via PUT"}'
    api_resp.text.return_value = '{"success": true, "message": "Coupon applied via PUT"}'
    api_resp.headers = {"content-type": "application/json"}

    http.get = AsyncMock(return_value=baseline_resp)
    http.request = AsyncMock(return_value=api_resp)

    analyzer = BusinessLogicAnalyzer(http=http)
    findings = await analyzer._test_method_tampering(
        "https://www.google.com",
        ["https://www.google.com/api/v1/coupons/apply"],
    )
    assert len(findings) >= 1
    assert any(f["id"] == "BL-METHOD-TAMPER-PUT" for f in findings)


# ── 7. Supply Chain Password & Generic API Key Precision ───────────────────────

def test_supply_chain_password_ignores_minified_syntax_and_property_access():
    """Verify that supply_chain password detector ignores JS property accesses and minified flags."""
    analyzer = SupplyChainAnalyzer(http=MagicMock(spec=RobustHTTPClient))

    minified_js = """
    b.password;a.hostname=c;
    PASSWORD:!0,USERNAME:!1
    password="";a.hash=""
    """
    findings = analyzer._scan_for_secrets(minified_js, "https://www.google.com")
    password_findings = [f for f in findings if "Password" in f.get("title", "")]
    assert len(password_findings) == 0, f"False positive password findings: {password_findings}"


def test_supply_chain_password_detects_real_hardcoded_password():
    """Verify that supply_chain password detector finds genuine string literal passwords."""
    analyzer = SupplyChainAnalyzer(http=MagicMock(spec=RobustHTTPClient))

    js_code = """
    const db_password = "SuperSecretAdminPassword2026!";
    """
    findings = analyzer._scan_for_secrets(js_code, "https://example.com")
    password_findings = [f for f in findings if "Password" in f.get("title", "")]
    assert len(password_findings) == 1
    assert "Supe" in password_findings[0]["evidence"]


def test_supply_chain_suppresses_generic_api_key_when_google_public_key():
    """Verify generic API Key pattern does not report AIza... keys already covered by Google Public API Key."""
    analyzer = SupplyChainAnalyzer(http=MagicMock(spec=RobustHTTPClient))

    js_code = """
    var clientKey = "AIzaSyBwQcjgmXUAsw5r4FZXO5t8_EZ_aUm_TGE";
    """
    findings = analyzer._scan_for_secrets(js_code, "https://www.google.com")
    titles = [f["title"] for f in findings]
    assert "Google Public API Key Exposed in JavaScript" in titles
    assert "Hardcoded API Key Exposed in JavaScript" not in titles


# ── 8. JS Analyzer Password Cross-Statement Precision ──────────────────────────

@pytest.mark.asyncio
async def test_js_analyzer_rejects_empty_quote_multi_statement_password_match():
    """Verify js_analyzer does not match across empty strings spanning multiple statements."""
    http = MagicMock(spec=RobustHTTPClient)
    extractor = JSRouteExtractor(http=http)

    minified_js = """
    function reset(){a.password="";a.hash="";a.token="";}
    """
    _, _, secrets = await extractor.analyze("https://www.google.com", minified_js)
    pwd_secrets = [s for s in secrets if "password" in s.get("title", "").lower()]
    assert len(pwd_secrets) == 0, f"False positive password disclosure in js_analyzer: {pwd_secrets}"


# ── 9. Report Audit Fixes (Google.com Report Bugs & False Findings) ───────────

def test_supply_chain_google_key_context_and_no_duplicate():
    """AIzaSy keys without Gemini/Vertex context must map only to Low Public API Key, never duplicate or medium AI key."""
    analyzer = SupplyChainAnalyzer(http=MagicMock(spec=RobustHTTPClient))

    public_js = 'window.__init = { apiKey: "AIzaSyBwQcjgmXUAsw5r4FZXO5t8_EZ_aUm_TGE" };'
    findings_pub = analyzer._scan_for_secrets(public_js, "https://www.google.com")
    assert len(findings_pub) == 1
    assert findings_pub[0]["id"] == "SC-SECRET-GOOGLE-PUBLIC-API-KEY"
    assert findings_pub[0]["severity"] == "low"
    assert findings_pub[0]["verification_method"] == "passive_observation"

    gemini_js = 'const gemini = new GoogleGenerativeAI("AIzaSyBwQcjgmXUAsw5r4FZXO5t8_EZ_aUm_TGE");'
    findings_ai = analyzer._scan_for_secrets(gemini_js, "https://example.com")
    assert len(findings_ai) == 1
    assert findings_ai[0]["id"] == "SC-SECRET-GOOGLE-AI-API-KEY"
    assert findings_ai[0]["severity"] == "medium"


def test_postprocess_deduplicates_cross_module_public_google_keys():
    """Cross-module JS-PUBLIC-IDENTIFIER and SC-SECRET-GOOGLE-PUBLIC-API-KEY on the same host collapse to one."""
    from phantomscan.postprocess import deduplicate_findings

    deduped = deduplicate_findings([
        {
            "id": "JS-PUBLIC-IDENTIFIER",
            "title": "Public Google Client API Key Disclosed in Client-Side JavaScript",
            "severity": "low",
            "target": "https://www.google.com/xjs/_/js/bundle.js",
            "evidence": "Snippet: ...AIzaSyBw***...",
        },
        {
            "id": "SC-SECRET-GOOGLE-PUBLIC-API-KEY",
            "title": "Google Public API Key Exposed in JavaScript",
            "severity": "low",
            "target": "https://www.google.com",
            "evidence": "Sample: AIza****_TGE",
        },
    ])
    assert len(deduped) == 1


def test_compliance_does_not_fail_pci_34_on_public_client_api_key():
    """Public browser API keys must not trigger PCI DSS 3.4 Protect Stored Data failure."""
    reporter = ComplianceReporter()
    comp = reporter.generate_compliance_report([
        {
            "id": "JS-PUBLIC-IDENTIFIER",
            "title": "Public Google Client API Key Disclosed in Client-Side JavaScript",
            "severity": "low",
            "category": "web",
        },
        {
            "id": "SC-SECRET-GOOGLE-PUBLIC-API-KEY",
            "title": "Google Public API Key Exposed in JavaScript",
            "severity": "low",
            "category": "supply-chain",
        },
    ], "https://www.google.com/")
    pci = next(c for c in comp if c["id"] == "COMPLIANCE-PCIDSS")
    assert "3.4: Protect Stored Data — PASS" in pci["evidence"]


@pytest.mark.asyncio
async def test_js_analyzer_truncates_oversized_bundle_urls_and_sets_passive_vm():
    """Very long bundle URLs must be truncated in target/evidence and marked passive_observation."""
    http = MagicMock(spec=RobustHTTPClient)
    long_url = "https://www.google.com/xjs/_/js/" + ("A" * 1500) + "/m=csi"
    bundle_resp = MagicMock(spec=HTTPResult)
    bundle_resp.status = 200
    bundle_resp.body = b'var k="AIzaSyBwQcjgmXUAsw5r4FZXO5t8_EZ_aUm_TGE";'
    bundle_resp.headers = {"content-type": "application/javascript"}
    bundle_resp.text.return_value = 'var k="AIzaSyBwQcjgmXUAsw5r4FZXO5t8_EZ_aUm_TGE";'
    http.get = AsyncMock(return_value=bundle_resp)

    extractor = JSRouteExtractor(http=http)
    html = f'<html><script src="{long_url}"></script></html>'
    _, _, secrets = await extractor.analyze("https://www.google.com", html)
    assert len(secrets) == 1
    assert len(secrets[0]["target"]) <= 200
    assert secrets[0]["target"].endswith("...")
    assert secrets[0]["verification_method"] == "passive_observation"


def test_headers_passive_verification_and_report_only_csp_note():
    """SECURITY-HEADERS-GROUPED must use passive_observation and note Content-Security-Policy-Report-Only."""
    from phantomscan.recon import analyze_security_headers

    findings = analyze_security_headers(
        "https://www.google.com/",
        {
            "content-security-policy-report-only": "object-src 'none';",
            "x-frame-options": "SAMEORIGIN",
            "permissions-policy": "unload=()",
        },
    )
    assert len(findings) == 1
    assert findings[0].verification_method == "passive_observation"
    assert "Content-Security-Policy-Report-Only" in findings[0].evidence


def test_ai_narrative_skips_secret_rotation_warning_for_low_public_keys():
    """AINarrativeReporter must not warn to revoke/rotate secrets when only a low public client key exists."""
    narr = AINarrativeReporter().generate_narrative(
        [
            {
                "id": "SC-SECRET-GOOGLE-PUBLIC-API-KEY",
                "title": "Google Public API Key Exposed in JavaScript",
                "severity": "low",
                "category": "supply-chain",
            },
        ],
        "https://www.google.com/",
    )
    assert "Revoke and rotate" not in narr


@pytest.mark.asyncio
async def test_idor_ignores_google_authuser_and_boilerplate_html_diffs():
    """Verify IDORDetector skips authuser=0 and static HTML diffs on public search forms."""
    http = MagicMock(spec=RobustHTTPClient)

    def _make_html(nonce: str, authuser: str) -> str:
        return (
            f"<html><head><script nonce='{nonce}'>/* nonces differ per request */</script></head>"
            f"<body><form action='/advanced_search'><input name='q'/><a href='/prefs?authuser={authuser}'>Prefs</a></form>"
            "<footer>Contact email, phone, address, account owner support center.</footer>"
            + ("<div>help text padding</div>" * 20)
            + "</body></html>"
        )

    async def mock_get(url, **kwargs):
        resp = MagicMock(spec=HTTPResult)
        resp.status = 200
        resp.headers = {"content-type": "text/html; charset=utf-8"}
        if "authuser=-1" in url or "authuser=1" in url:
            body = _make_html("NONCE_B_CHANGED_1234567890", "-1")
        else:
            body = _make_html("NONCE_A_ORIGINAL_0987654321", "0")
        resp.body = body.encode("utf-8")
        resp.text.return_value = body
        return resp

    http.get = AsyncMock(side_effect=mock_get)

    detector = IDORDetector(http=http)
    obs = [{
        "name": "discovered_urls",
        "value": ["https://www.google.com/advanced_search?hl=en-IN&authuser=0"],
    }]

    findings = await detector.run("https://www.google.com", obs)
    assert findings == [], f"False positive IDOR findings on authuser search page: {findings}"


def test_web_crawler_deduplicates_parameter_templates_and_forms():
    """WebCrawler must collapse hundreds of localized /setprefs?... URLs and identical forms."""
    from phantomscan.web_crawler import CrawlResult, DiscoveredForm, FormField, WebCrawler

    crawler = WebCrawler(http=MagicMock(spec=RobustHTTPClient))
    res = CrawlResult()
    for lang in ("en", "hi", "bn", "ta", "te", "mr", "gu", "kn", "ml", "pa"):
        crawler._add_parameterized_url(
            res,
            f"https://www.google.com/setprefs?sig=0_abc&hl={lang}&source=homepage&sa=X",
        )
    assert len(res.parameterized_urls) == 2

    duplicate_forms = [
        DiscoveredForm(
            action="https://www.google.com/search",
            method="GET",
            fields=[FormField(name="q", field_type="text"), FormField(name="hl", field_type="hidden")],
        )
        for _ in range(15)
    ]
    crawler._add_forms_deduped(res, duplicate_forms)
    assert len(res.forms) == 1


@pytest.mark.asyncio
async def test_email_security_detects_dkim_via_common_selector():
    """analyze_email must probe common DKIM selectors rather than only bare _domainkey."""
    from phantomscan import email_security
    from phantomscan.scope import Target

    async def fake_resolve_txt(resolver, qname: str):
        if qname == "google.com":
            return ["v=spf1 include:_spf.google.com ~all"]
        if qname == "_dmarc.google.com":
            return ["v=DMARC1; p=reject;"]
        if qname == "20230601._domainkey.google.com":
            return ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"]
        return []

    target = Target(original="google.com", scheme="https", host="google.com", port=443)
    orig = email_security._resolve_txt
    orig_mx = email_security._resolve_mx
    email_security._resolve_txt = fake_resolve_txt
    email_security._resolve_mx = AsyncMock(return_value=["smtp.google.com"])
    try:
        obs, _ = await email_security.analyze_email(target, MagicMock())
    finally:
        email_security._resolve_txt = orig
        email_security._resolve_mx = orig_mx

    dkim_obs = next(o for o in obs if o.name == "dkim_present")
    assert dkim_obs.value is True


def test_degradation_matrix_distinguishes_smart_app_control_block():
    """Degradation table must not report 'binary not found' when skipped for Smart App Control."""
    from modules.degradation_matrix import build_health_status

    rows = build_health_status(
        {"go_scanner": False, "rust_tls": False, "nodejs": True, "internet": True},
        engine_details={
            "go_scanner": "Skipped unsigned native binary 'phantomscan-go.exe' under Windows Smart App Control; using built-in pure-Python fallback",
            "rust_tls": "Skipped unsigned native binary 'phantomscan-rust.exe' under Windows Smart App Control; using built-in pure-Python fallback",
        },
    )
    conditions = {k: entry.condition for k, entry, _ in rows}
    assert "Smart App Control" in conditions["go_scanner_binary_missing"]
    assert "not found" not in conditions["go_scanner_binary_missing"].lower()
    assert "Smart App Control" in conditions["rust_ssl_binary_missing"]
    assert "not found" not in conditions["rust_ssl_binary_missing"].lower()


def test_xss_context_ignores_bare_single_quote_in_double_quoted_attr_or_text():
    """Bare single quotes reflected in HTML text or double-quoted attributes must not score High XSS."""
    from phantomscan.modules.xss_scanner import _determine_context

    double_attr_html = '<a href="https://www.google.com/imghp?hl=phantomscan\'xss">Images</a>'
    sev1, ctx1 = _determine_context("phantomscan'xss", double_attr_html)
    assert sev1 == "info", f"Expected info inside double-quoted attr, got {(sev1, ctx1)}"

    plain_text_html = "<html><body><span>Language: phantomscan'xss</span></body></html>"
    sev2, ctx2 = _determine_context("phantomscan'xss", plain_text_html)
    assert sev2 == "info", f"Expected info in plain text, got {(sev2, ctx2)}"

    single_attr_html = "<a href='https://example.com?q=phantomscan'xss'>Link</a>"
    sev3, ctx3 = _determine_context("phantomscan'xss", single_attr_html)
    assert sev3 == "high" and ctx3 == "html_attribute"

    tag_body_html = "<html><body><div><phantomscan-xss-test></div></body></html>"
    sev4, ctx4 = _determine_context("<phantomscan-xss-test>", tag_body_html)
    assert sev4 == "high" and ctx4 == "html_body"


@pytest.mark.asyncio
async def test_idor_ignores_u_account_paths_and_minified_spa_script_bundles():
    """Verify IDORDetector skips /u/0/ paths and ignores data-signal words inside minified <script> tags."""
    http = MagicMock(spec=RobustHTTPClient)

    def _spa_html(ver: str) -> str:
        js_blob = (
            f"var cfg={{nonce:'{ver}',fields:['email','phone','address','password','owner','account']}};"
            * 50
        )
        return (
            f"<html><head><title>Google for Nonprofits</title></head>"
            f"<body><main><h1>Google for Nonprofits</h1><p>Eligibility info</p></main>"
            f"<script>{js_blob}</script></body></html>"
        )

    async def mock_get(url, **kwargs):
        resp = MagicMock(spec=HTTPResult)
        resp.status = 200
        resp.headers = {"content-type": "text/html; charset=utf-8"}
        body = _spa_html("V1" if "/1/" in url else "V0")
        resp.body = body.encode("utf-8")
        resp.text.return_value = body
        return resp

    http.get = AsyncMock(side_effect=mock_get)

    detector = IDORDetector(http=http)
    obs = [{
        "name": "discovered_urls",
        "value": ["https://www.google.com/nonprofits/account/u/0/home"],
    }]
    findings = await detector.run("https://www.google.com", obs)
    assert findings == [], f"False positive IDOR on /u/0/ SPA shell: {findings}"

    # Direct check on _is_differential_data_leak if path wasn't filtered
    assert not detector._is_differential_data_leak(_spa_html("V0"), _spa_html("V1"), False, "path_numeric")





