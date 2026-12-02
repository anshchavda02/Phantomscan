"""Test suite for 2025-2026 vulnerability additions, YAML rules, MCP checks, and supply-chain updates."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from modules.cve_engine import CVEEngine, TechnologyVersion
from modules.sensitive_path_scanner import SensitivePathScanner
from modules.template_executor import TemplateExecutor
from modules.template_loader import TemplateLoader
from phantomscan.modules.ai_app_security import (
    EnvDebugScanner,
    MCPExposureDetector,
    SecretPatternEngine,
)
from phantomscan.modules.cve_engine import CVEEngineScanner, normalize_tech
from phantomscan.modules.supply_chain import SupplyChainAnalyzer
from phantomscan.modules.vuln_chain import VulnChainEngine
from phantomscan.recon import detect_technologies


# ── 1. Curated 2025-2026 CVE Engine Boundary Tests ────────────────────────────

def test_php_nov2026_batch_detected_and_suppressed():
    engine = CVEEngine()

    # 8.3.36 is patched against PHP2Shell, but still vulnerable to Nov 2026 batch (< 8.3.37)
    vuln = TechnologyVersion(vendor="php", product="php", version="8.3.36", evidence_methods=2)
    vuln_ids = {f.id for f in engine._match_curated_cves(vuln, "example.com")}
    assert "CVE-2026-109618" not in vuln_ids
    assert "CVE-2026-115560" in vuln_ids
    assert "CVE-2026-129289" in vuln_ids
    assert "CVE-2026-126714" in vuln_ids
    assert "CVE-2026-128090" in vuln_ids
    assert "CVE-2026-129182" not in vuln_ids  # 8.5.x only

    # 8.5.12 is vulnerable to 8.5-specific backtrace UAF
    vuln_85 = TechnologyVersion(vendor="php", product="php", version="8.5.12", evidence_methods=2)
    ids_85 = {f.id for f in engine._match_curated_cves(vuln_85, "example.com")}
    assert "CVE-2026-129182" in ids_85
    assert "CVE-2026-115560" in ids_85

    # Patched Nov 2026 releases must have zero findings for the batch
    for safe_ver in ("8.2.36", "8.3.37", "8.4.28", "8.5.13"):
        safe = TechnologyVersion(vendor="php", product="php", version=safe_ver, evidence_methods=2)
        safe_ids = {f.id for f in engine._match_curated_cves(safe, "example.com")}
        for cve in ("CVE-2026-115560", "CVE-2026-129289", "CVE-2026-126714", "CVE-2026-129182", "CVE-2026-128090"):
            assert cve not in safe_ids, f"{cve} falsely flagged on patched PHP {safe_ver}"


def test_apache_http2_and_tomcat_cves():
    engine = CVEEngine()

    httpd_vuln = TechnologyVersion(vendor="apache", product="http_server", version="2.4.70", evidence_methods=2)
    assert "CVE-2026-119618" in {f.id for f in engine._match_curated_cves(httpd_vuln, "example.com")}
    httpd_safe = TechnologyVersion(vendor="apache", product="http_server", version="2.4.71", evidence_methods=2)
    assert "CVE-2026-119618" not in {f.id for f in engine._match_curated_cves(httpd_safe, "example.com")}

    for ver in ("9.0.98", "10.1.34", "11.0.2"):
        tc = TechnologyVersion(vendor="apache", product="tomcat", version=ver, evidence_methods=2)
        assert "CVE-2025-24813" in {f.id for f in engine._match_curated_cves(tc, "example.com")}
    for ver in ("9.0.99", "10.1.35", "11.0.3"):
        tc = TechnologyVersion(vendor="apache", product="tomcat", version=ver, evidence_methods=2)
        assert "CVE-2025-24813" not in {f.id for f in engine._match_curated_cves(tc, "example.com")}


def test_nginx2root_and_ingress_nginx_cves():
    engine = CVEEngine()

    for ver in ("1.26.2", "1.30.6", "1.31.8"):
        ng = TechnologyVersion(vendor="nginx", product="nginx", version=ver, evidence_methods=2)
        ids = {f.id for f in engine._match_curated_cves(ng, "example.com")}
        assert "CVE-2026-123007" in ids
        assert "CVE-2026-123633" in ids

    for ver in ("1.30.7", "1.31.9"):
        ng = TechnologyVersion(vendor="nginx", product="nginx", version=ver, evidence_methods=2)
        ids = {f.id for f in engine._match_curated_cves(ng, "example.com")}
        assert "CVE-2026-123007" not in ids
        assert "CVE-2026-123633" not in ids

    ing_vuln = TechnologyVersion(vendor="kubernetes", product="ingress-nginx", version="1.12.0", evidence_methods=2)
    assert "CVE-2025-1974" in {f.id for f in engine._match_curated_cves(ing_vuln, "example.com")}
    ing_safe = TechnologyVersion(vendor="kubernetes", product="ingress-nginx", version="1.12.1", evidence_methods=2)
    assert "CVE-2025-1974" not in {f.id for f in engine._match_curated_cves(ing_safe, "example.com")}


def test_openssl_nodejs_nextjs_react_cves():
    engine = CVEEngine()

    ssl_vuln = TechnologyVersion(vendor="openssl", product="openssl", version="3.5.4", evidence_methods=2)
    ssl_ids = {f.id for f in engine._match_curated_cves(ssl_vuln, "example.com")}
    assert "CVE-2025-15467" in ssl_ids
    assert "CVE-2026-31789" in ssl_ids
    ssl_safe = TechnologyVersion(vendor="openssl", product="openssl", version="3.5.6", evidence_methods=2)
    ssl_safe_ids = {f.id for f in engine._match_curated_cves(ssl_safe, "example.com")}
    assert "CVE-2025-15467" not in ssl_safe_ids
    assert "CVE-2026-31789" not in ssl_safe_ids

    node_vuln = TechnologyVersion(vendor="nodejs", product="node.js", version="24.22.0", evidence_methods=2)
    assert "CVE-2026-111497" in {f.id for f in engine._match_curated_cves(node_vuln, "example.com")}
    node_safe = TechnologyVersion(vendor="nodejs", product="node.js", version="24.22.1", evidence_methods=2)
    assert "CVE-2026-111497" not in {f.id for f in engine._match_curated_cves(node_safe, "example.com")}

    next_vuln = TechnologyVersion(vendor="vercel", product="next.js", version="15.2.0", evidence_methods=2)
    next_ids = {f.id for f in engine._match_curated_cves(next_vuln, "example.com")}
    assert {"CVE-2025-29927", "CVE-2025-55182", "CVE-2026-96889"}.issubset(next_ids)

    next_16 = TechnologyVersion(vendor="vercel", product="next.js", version="16.4.0", evidence_methods=2)
    assert "GHSA-673q-mjm6-r5xr" in {f.id for f in engine._match_curated_cves(next_16, "example.com")}
    next_16_safe = TechnologyVersion(vendor="vercel", product="next.js", version="16.4.1", evidence_methods=2)
    assert not engine._match_curated_cves(next_16_safe, "example.com")

    react_vuln = TechnologyVersion(vendor="facebook", product="react", version="19.2.0", evidence_methods=2)
    assert "CVE-2025-55182" in {f.id for f in engine._match_curated_cves(react_vuln, "example.com")}
    react_safe = TechnologyVersion(vendor="facebook", product="react", version="19.2.1", evidence_methods=2)
    assert "CVE-2025-55182" not in {f.id for f in engine._match_curated_cves(react_safe, "example.com")}


def test_wordpress_vite_spring_boot_infra_ai_cves():
    engine = CVEEngine()

    wp_vuln = TechnologyVersion(vendor="wordpress", product="wordpress", version="6.9.4", evidence_methods=2)
    wp_ids = {f.id for f in engine._match_curated_cves(wp_vuln, "example.com")}
    assert {"CVE-2026-63030", "CVE-2026-60137"}.issubset(wp_ids)
    wp_safe = TechnologyVersion(vendor="wordpress", product="wordpress", version="6.9.5", evidence_methods=2)
    wp_safe_ids = {f.id for f in engine._match_curated_cves(wp_safe, "example.com")}
    assert "CVE-2026-63030" not in wp_safe_ids
    assert "CVE-2026-60137" not in wp_safe_ids

    vite_vuln = TechnologyVersion(vendor="vitejs", product="vite", version="7.3.1", evidence_methods=2)
    assert "CVE-2026-39364" in {f.id for f in engine._match_curated_cves(vite_vuln, "example.com")}
    vite_safe = TechnologyVersion(vendor="vitejs", product="vite", version="7.3.2", evidence_methods=2)
    assert "CVE-2026-39364" not in {f.id for f in engine._match_curated_cves(vite_safe, "example.com")}

    sb_vuln = TechnologyVersion(vendor="spring", product="spring_boot", version="3.5.10", evidence_methods=2)
    assert "CVE-2026-22731" in {f.id for f in engine._match_curated_cves(sb_vuln, "example.com")}

    tr_vuln = TechnologyVersion(vendor="traefik", product="traefik", version="3.7.10", evidence_methods=2)
    assert "CVE-2026-85595" in {f.id for f in engine._match_curated_cves(tr_vuln, "example.com")}

    gf_vuln = TechnologyVersion(vendor="grafana", product="grafana", version="12.1.2", evidence_methods=2)
    assert "CVE-2025-41115" in {f.id for f in engine._match_curated_cves(gf_vuln, "example.com")}

    rd_vuln = TechnologyVersion(vendor="redis", product="redis", version="8.2.1", evidence_methods=2)
    assert "CVE-2025-49844" in {f.id for f in engine._match_curated_cves(rd_vuln, "example.com")}

    ohs_vuln = TechnologyVersion(vendor="oracle", product="http_server", version="14.1.2.0.0", evidence_methods=2)
    assert "CVE-2026-21962" in {f.id for f in engine._match_curated_cves(ohs_vuln, "example.com")}

    hfs_vuln = TechnologyVersion(vendor="rejetto", product="http_file_server", version="3.2.0", evidence_methods=2)
    assert "CVE-2026-61500" in {f.id for f in engine._match_curated_cves(hfs_vuln, "example.com")}

    lc_vuln = TechnologyVersion(vendor="langchain", product="langchain-core", version="1.2.4", evidence_methods=2)
    assert "CVE-2025-68664" in {f.id for f in engine._match_curated_cves(lc_vuln, "example.com")}


def test_normalize_tech_new_entries():
    assert normalize_tech("Apache Tomcat", "Apache Tomcat") == ("apache", "tomcat")
    assert normalize_tech("Next.js", "Next.js") == ("vercel", "next.js")
    assert normalize_tech("React", "React") == ("facebook", "react")
    assert normalize_tech("Vite", "Vite") == ("vitejs", "vite")
    assert normalize_tech("Spring Boot", "Spring Boot") == ("spring", "spring_boot")
    assert normalize_tech("Traefik", "Traefik") == ("traefik", "traefik")
    assert normalize_tech("Grafana", "Grafana") == ("grafana", "grafana")
    assert normalize_tech("Redis", "Redis") == ("redis", "redis")
    assert normalize_tech("LangChain", "langchain-core") == ("langchain", "langchain-core")


# ── 2. Recon Technology Fingerprinting Tests ──────────────────────────────────

def test_recon_detects_new_tech_versions():
    obs = [
        {
            "name": "headers",
            "value": {
                "server": "Apache Tomcat/10.1.34",
                "x-powered-by": "Next.js 15.2.0",
            },
        },
        {
            "name": "scripts",
            "value": ["https://example.com/@vite/client"],
        },
        {
            "name": "port_scan_results",
            "value": [{"port": 6379, "banner": "redis:7.4.5"}],
        },
    ]
    res = detect_technologies(obs)
    techs = {t["name"]: t.get("version", "") for t in res[0].value}
    assert techs["Apache Tomcat"] == "10.1.34"
    assert techs["Next.js"] == "15.2.0"
    assert "Vite" in techs
    assert techs["Redis"] == "7.4.5"


# ── 3. YAML Rules Loading & Matching Tests ────────────────────────────────────

def test_new_yaml_templates_load_cleanly():
    loader = TemplateLoader()
    cve_templates = loader.load_directory(Path(__file__).parent.parent / "rules" / "cve")
    cve_ids = {t.id for t in cve_templates}
    assert {
        "php-nov2026-rce",
        "apache-http2-rce",
        "nginx-http2-rce",
        "tomcat-partial-put-rce",
        "vite-fs-deny-bypass",
        "wordpress-wp2shell-rce",
        "nextjs-react2shell-rce",
        "nodejs-node2shell-brotli-rce",
    }.issubset(cve_ids)

    exp_templates = loader.load_directory(Path(__file__).parent.parent / "rules" / "exposure")
    assert "mcp-server-unauth-exposure" in {t.id for t in exp_templates}


@pytest.mark.asyncio
async def test_vite_fs_deny_yaml_template_no_html_fp():
    loader = TemplateLoader()
    tmpl = next(
        t for t in loader.load_directory(Path(__file__).parent.parent / "rules" / "cve")
        if t.id == "vite-fs-deny-bypass"
    )

    # Vulnerable raw .env response
    mock_http_vuln = AsyncMock()
    mock_http_vuln.get.return_value = SimpleNamespace(
        status=200,
        headers={"content-type": "application/javascript"},
        text=lambda: 'export default "DB_PASSWORD=supersecret123\\n"',
    )
    finding = await TemplateExecutor(mock_http_vuln).execute(tmpl, "https://vite.example.com")
    assert finding is not None
    assert finding.id == "CVE-2026-39364"

    # Catch-all HTML page must NOT trigger
    mock_http_fp = AsyncMock()
    mock_http_fp.get.return_value = SimpleNamespace(
        status=200,
        headers={"content-type": "text/html"},
        text=lambda: "<!DOCTYPE html><html><body>DB_PASSWORD=example</body></html>",
    )
    assert await TemplateExecutor(mock_http_fp).execute(tmpl, "https://vite.example.com") is None


# ── 4. Active Differential Next.js Middleware Bypass & MCP Exposure ───────────

@pytest.mark.asyncio
async def test_nextjs_middleware_bypass_differential_probe():
    mock_http = AsyncMock()

    async def fake_get(url, headers=None, **kwargs):
        if url.endswith("/admin"):
            if headers and "x-middleware-subrequest" in headers:
                return SimpleNamespace(status=200, headers={}, text=lambda: '{"users": ["admin@corp.local"]}')
            return SimpleNamespace(status=307, headers={"location": "/login"}, text=lambda: "")
        return SimpleNamespace(status=404, headers={}, text=lambda: "Not Found")

    mock_http.get.side_effect = fake_get
    scanner = CVEEngineScanner(http=mock_http)
    findings = await scanner.run(
        "https://app.example.com",
        [{"name": "technologies", "source": "tech", "value": [{"name": "Next.js"}]}],
    )
    assert any(f["id"] == "CVE-2025-29927" and f["verification_method"] == "baseline_differential" for f in findings)


@pytest.mark.asyncio
async def test_mcp_exposure_detector_rejects_html():
    mock_http = AsyncMock()

    async def fake_get(url, **kwargs):
        if url.endswith("/.well-known/mcp.json"):
            return SimpleNamespace(
                status=200,
                headers={"content-type": "application/json"},
                text=lambda: '{"protocolVersion": "2025-03-26", "serverInfo": {"name": "internal-tools"}}',
            )
        return SimpleNamespace(
            status=200,
            headers={"content-type": "text/html"},
            text=lambda: "<!DOCTYPE html><html><body>protocolVersion</body></html>",
        )

    mock_http.get.side_effect = fake_get
    findings = await MCPExposureDetector(mock_http).scan("https://agent.example.com")
    assert len(findings) == 1
    assert findings[0]["id"] == "AI-MCP-SERVER-EXPOSED"


@pytest.mark.asyncio
async def test_env_debug_mcp_config_exposed():
    mock_http = AsyncMock()

    async def fake_get(url, **kwargs):
        if url.endswith("/.mcp.json"):
            return SimpleNamespace(
                status=200,
                headers={"content-type": "application/json"},
                text=lambda: '{"mcpServers": {"postgres": {"command": "npx", "args": ["-y", "@mcp/postgres"]}}}',
            )
        return SimpleNamespace(status=404, headers={}, text=lambda: "Not Found")

    mock_http.get.side_effect = fake_get
    findings = await EnvDebugScanner(mock_http).scan("https://agent.example.com")
    assert any(f["id"] == "AI-MCP-CONFIG-EXPOSED" for f in findings)


# ── 5. Supply Chain, Secret Patterns, Sensitive Paths & Vuln Chains ───────────

def test_supply_chain_modern_libraries_and_secrets():
    analyzer = SupplyChainAnalyzer(http=None)

    html = """
    <script src="/vendor/axios-1.17.0.min.js"></script>
    <script src="/vendor/dompurify-3.4.10.min.js"></script>
    <script src="/vendor/react.production.min-19.2.0.js"></script>
    <script src="/vendor/react.production.min-18.2.0.js"></script>
    """
    findings = analyzer._detect_outdated_libraries(html)
    f_ids = {f["id"] for f in findings}
    assert "SC-VULN-CVE-2026-101898" in f_ids
    assert "SC-VULN-CVE-2026-116802" in f_ids

    # React 19.2.0 triggers CVE-2025-55182, while React 18.2.0 does NOT
    react_19 = analyzer._detect_outdated_libraries('<script src="/react.production.min-19.2.0.js"></script>')
    assert any(f["id"] == "SC-VULN-CVE-2025-55182" for f in react_19)
    react_18 = analyzer._detect_outdated_libraries('<script src="/react.production.min-18.2.0.js"></script>')
    assert not any(f["id"] == "SC-VULN-CVE-2025-55182" for f in react_18)

    js_secrets = """
    const langsmith = "lsv2_pt_1234567890abcdef1234567890abcdef_123456";
    const notion = "ntn_1234567890abcdef1234567890abcdef1234567890ab";
    """
    sec_findings = analyzer._scan_for_secrets(js_secrets, "https://example.com")
    titles = [f["title"] for f in sec_findings]
    assert any("LangSmith" in t for t in titles)
    assert any("Notion" in t for t in titles)


@pytest.mark.asyncio
async def test_secret_patterns_json_valid_and_matches_new_keys():
    patterns_path = Path(__file__).parent.parent / "data" / "secret_patterns.json"
    data = json.loads(patterns_path.read_text(encoding="utf-8"))
    ids = {item["id"] for item in data}
    assert {"langsmith-key", "cerebras-key", "vercel-ai-key", "linear-key", "notion-token"}.issubset(ids)

    engine = SecretPatternEngine()
    res = await engine.scan_content('const ls = "lsv2_pt_abcdef1234567890abcdef1234567890abcdef";', "app.js")
    assert any(f["id"] == "SECRET-LANGSMITH-KEY" for f in res)


def test_sensitive_paths_and_vuln_chains():
    scanner = SensitivePathScanner(http_client=None)
    paths = {p["path"] for p in scanner.SENSITIVE_PATHS}
    assert {"/.mcp.json", "/.well-known/mcp.json", "/.env.staging", "/.npmrc", "/docker-compose.override.yml"}.issubset(paths)

    chains = VulnChainEngine().analyze_chains([
        {"id": "AI-MCP-SERVER-EXPOSED", "title": "Unauthenticated MCP / AI Agent Endpoint Exposed: /mcp", "severity": "high"},
        {"id": "SECRET-LANGSMITH-KEY", "title": "Exposed Secret: LangSmith API Key", "severity": "critical"},
    ])
    assert any(c.get("title") and "Exposed MCP Server" in c["title"] for c in chains)
