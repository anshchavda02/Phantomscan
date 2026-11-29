"""Regression and capability tests for the codebase audit fixes and scanner upgrades."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest

from modules.cve_engine import CVEEngine, TechnologyVersion, parse_version_tuple
from phantomscan.asset_graph import AssetGraph
from phantomscan.http_client import HTTPResult, RobustHTTPClient
from phantomscan.modules.auth_session import AuthSessionManager
from phantomscan.modules.cors_analyzer import CORSAnalyzer
from phantomscan.modules.finding_gate import gate_finding
from phantomscan.modules.idor_detector import IDORDetector
from phantomscan.modules.info_disclosure import InfoDisclosureDetector
from phantomscan.modules.jwt_oauth import JWTOAuthTester, _b64url_decode, _b64url_encode
from phantomscan.modules.oob_detector import OOBDetector
from phantomscan.modules.race_condition import RaceConditionDetector
from phantomscan.modules.ssl_analyzer import SSLAnalyzer
from phantomscan.modules.ssrf_detector import SSRFDetector
from phantomscan.modules.subdomain_takeover import SubdomainTakeoverDetector
from phantomscan.modules.websocket_tester import WebSocketTester
from phantomscan.modules.xss_scanner import XSSScanner
from phantomscan.oob import OOBServer
from phantomscan.pipeline import PipelineDAG
from phantomscan.rules_engine import RuleEngine, run_yaml_rules
from tests.false_positive_regression.conftest import MockHTTPClient, MockHTTPResult


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], secret: str = "secret") -> str:
    h_str = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_str = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(
        hmac.new(secret.encode("utf-8"), f"{h_str}.{p_str}".encode("ascii"), hashlib.sha256).digest()
    )
    return f"{h_str}.{p_str}.{sig}"


# ── 1. HTTP Client Rate Limiter, Retries=0 & Auth Context ─────────────────────


@pytest.mark.asyncio
async def test_http_client_semaphore_bounds_in_flight_requests():
    """Rate limiter semaphore must wrap actual network I/O, bounding active concurrency."""
    client = RobustHTTPClient(max_requests_per_second=2, max_response_size_mb=2)
    active = 0
    max_observed = 0

    class FakeResp:
        status = 200
        url = "https://example.com/test"
        headers: Any = MagicMock()
        cookies: dict[str, Any] = {}
        history: list[Any] = []
        content_type = "text/plain"

        def __init__(self) -> None:
            self.headers.items = lambda: [("content-type", "text/plain")]
            self.headers.getall = lambda k, d=None: []

    class FakeCtx:
        async def __aenter__(self):
            nonlocal active, max_observed
            active += 1
            max_observed = max(max_observed, active)
            await asyncio.sleep(0.03)
            return FakeResp()

        async def __aexit__(self, exc_type, exc, tb):
            nonlocal active
            active -= 1

    fake_session = MagicMock()
    fake_session.closed = False
    fake_session.request = MagicMock(return_value=FakeCtx())
    client.session = fake_session
    client._read_limited = AsyncMock(return_value=b"ok")
    client._check_redirect_scope = MagicMock()

    await asyncio.gather(*(client.get("https://example.com/test", retries=0) for _ in range(6)))

    assert client._request_count == 6
    assert max_observed <= 2


@pytest.mark.asyncio
async def test_http_client_auth_context_and_size_limit():
    """Auth headers inject cleanly without overwriting caller-supplied headers, honoring max_response_size_mb."""
    client = RobustHTTPClient(max_response_size_mb=2)
    client.set_auth_context(
        headers={"Authorization": "Bearer default-tok", "Cookie": "sid=abc"},
    )
    captured_calls: list[dict[str, Any]] = []

    class FakeResp:
        status = 200
        url = "https://example.com/"
        headers: Any = MagicMock()
        cookies: dict[str, Any] = {}
        history: list[Any] = []
        content_type = "text/plain"

        def __init__(self) -> None:
            self.headers.items = lambda: []
            self.headers.getall = lambda k, d=None: []

    class FakeCtx:
        async def __aenter__(self):
            return FakeResp()

        async def __aexit__(self, exc_type, exc, tb):
            return None

    def fake_request(method, url, **kwargs):
        captured_calls.append(kwargs)
        return FakeCtx()

    fake_session = MagicMock()
    fake_session.closed = False
    fake_session.request = fake_request
    client.session = fake_session
    client._read_limited = AsyncMock(return_value=b"x" * 1_500_000)
    client._check_redirect_scope = MagicMock()

    res = await client.get("https://example.com/", headers={"Authorization": "Bearer override"})
    assert captured_calls[0]["headers"]["Cookie"] == "sid=abc"
    assert captured_calls[0]["headers"]["Authorization"] == "Bearer override"
    # No longer capped at 1_000_000 when max_response_size_mb=2
    assert len(res.body) == 1_500_000


# ── 2. OOB Listener Ephemeral Fallback & Forensic Details ─────────────────────


def test_oob_server_ephemeral_fallback_on_port_conflict():
    """OOBServer falls back cleanly to a free OS port if the requested port is busy."""
    srv1 = OOBServer(host="127.0.0.1", port=0)
    url1 = srv1.start()
    try:
        assert srv1.port > 0
        srv2 = OOBServer(host="127.0.0.1", port=srv1.port)
        url2 = srv2.start()
        try:
            assert srv2.port != srv1.port
            assert f":{srv2.port}/callback" in url2
            uid, callback = srv2.generate_payload_url()
            import urllib.request
            with urllib.request.urlopen(callback, timeout=3) as r:
                assert r.status == 200
            assert srv2.check_hit(uid) is True
            details = srv2.get_hit_details(uid)
            assert len(details) == 1
            assert details[0]["method"] == "GET"
        finally:
            srv2.stop()
    finally:
        srv1.stop()


# ── 3. AssetGraph Port Scan & Modern Observation Ingestion ────────────────────


def test_asset_graph_ingests_port_scan_results_and_api_endpoints():
    obs = [
        {
            "name": "port_scan_results",
            "value": [
                {"host": "app.local", "port": 8443, "state": "open", "service": "https-alt"},
                {"host": "app.local", "port": 9999, "state": "closed", "service": "unknown"},
            ],
        },
        {
            "name": "open_tcp_ports",
            "value": [80],
        },
        {
            "name": "api_endpoints",
            "value": [{"url": "https://app.local/v2/users", "method": "POST"}],
        },
        {
            "name": "browser_discovered_urls",
            "value": ["https://app.local/search?query=abc"],
        },
    ]
    graph = AssetGraph.from_observations(obs, base_url="https://app.local")
    assert "app.local:8443/tcp" in graph.services
    assert graph.services["app.local:8443/tcp"].tls_enabled is True
    assert "app.local:9999/tcp" not in graph.services
    assert "app.local:80/tcp" in graph.services
    assert any(ep.path == "/v2/users" and ep.method == "POST" for ep in graph.endpoints.values())
    assert any(p.param_name == "query" for p in graph.parameters.values())


# ── 4. InfoDisclosure Bytes Decoding, XSS Encoded Stored & FindingGate ────────


@pytest.mark.asyncio
async def test_info_disclosure_handles_http_result_bytes_body():
    """InfoDisclosureDetector.run must decode HTTPResult bytes cleanly without TypeError."""
    http = MagicMock(spec=RobustHTTPClient)
    http.get = AsyncMock(
        return_value=HTTPResult(
            url="https://example.com",
            status=200,
            headers={"x-powered-by": "Express"},
            cookies={},
            body=b"<html>Fatal error: Uncaught Exception in /var/www/app.php on line 42</body>",
            raw_set_cookies=[],
            redirect_chain=[],
            response_time_ms=10,
            content_type="text/html",
        )
    )
    detector = InfoDisclosureDetector(http=http)
    findings = await detector.run("https://example.com", [])
    assert isinstance(findings, list)
    assert len(findings) >= 1


@pytest.mark.asyncio
async def test_xss_stored_rejects_html_encoded_marker_in_fields():
    """Stored XSS must NOT trigger when payload marker is rendered with HTML-encoded angle brackets."""

    class EncodedStoredClient:
        def __init__(self) -> None:
            self.stored = ""

        async def get(self, url: str, **kwargs: Any) -> MockHTTPResult:
            encoded = (
                self.stored.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )
            return MockHTTPResult(
                status=200,
                body=f"<html><body><div>{encoded}</div></body></html>".encode(),
                headers={"content-type": "text/html"},
            )

        async def post(self, url: str, data: Any = None, **kwargs: Any) -> MockHTTPResult:
            if isinstance(data, dict):
                self.stored = " ".join(str(v) for v in data.values())
            return await self.get(url)

    scanner = XSSScanner(http=EncodedStoredClient())
    obs = [{
        "name": "discovered_forms",
        "value": [{
            "action": "http://test.local/guestbook.php",
            "method": "POST",
            "fields": [{"name": "comment", "type": "textarea", "value": ""}],
        }],
    }]
    findings = await scanner.run("http://test.local", obs)
    assert [f for f in findings if f.get("id") == "XSS-STORED"] == []


def test_finding_gate_requires_syntax_breaking_chars_for_stored_xss():
    rejected = gate_finding({
        "id": "XSS-STORED",
        "title": "Stored Cross-Site Scripting (XSS)",
        "severity": "high",
        "confidence": "high",
        "category": "injection",
        "target": "http://test.local/guestbook",
        "evidence": "Marker psxss12345 reflected safely without angle brackets",
    })
    assert rejected is None


# ── 5. IDOR JSON Error/Static Filtering & Right-Most Path Replacement ─────────


def test_idor_json_rejects_error_wrappers_and_static_healthchecks():
    assert not IDORDetector._is_differential_data_leak(
        '{"error": "Object not found"}',
        '{"error": "Object not found for order 2", "status": "error"}',
        is_json=True,
        kind="path_numeric",
    )
    assert not IDORDetector._is_differential_data_leak(
        '{"ok": true, "version": "2.4.1", "uptime": 1000}',
        '{"ok": true, "version": "2.4.1", "uptime": 1000}',
        is_json=True,
        kind="path_numeric",
    )
    assert IDORDetector._is_differential_data_leak(
        '{"order_id": 1001, "owner": "alice"}',
        '{"order_id": 1002, "owner": "bob"}',
        is_json=True,
        kind="path_numeric",
    )


def test_idor_build_test_url_preserves_api_version_prefix():
    url = IDORDetector._build_test_url(
        "https://api.example.com/v1/users/1", "path_numeric", None, "1", "2"
    )
    assert url == "https://api.example.com/v1/users/2"


# ── 6. CVE Alphanumeric Patch Level Comparison (OpenSSL 1.1.1s vs 1.1.1t) ────


def test_cve_openssl_patch_letter_comparison():
    assert parse_version_tuple("8.3.10") == (8, 3, 10)
    engine = CVEEngine()

    vuln_s = TechnologyVersion(vendor="openssl", product="openssl", version="1.1.1s", evidence_methods=2)
    assert any(f.id == "CVE-2023-0286" for f in engine._match_curated_cves(vuln_s, "example.com"))

    patched_t = TechnologyVersion(vendor="openssl", product="openssl", version="1.1.1t", evidence_methods=2)
    assert not any(f.id == "CVE-2023-0286" for f in engine._match_curated_cves(patched_t, "example.com"))

    patched_w = TechnologyVersion(vendor="openssl", product="openssl", version="1.1.1w", evidence_methods=2)
    assert not any(f.id == "CVE-2023-0286" for f in engine._match_curated_cves(patched_w, "example.com"))


# ── 7. Auth Default Credentials Negative Baseline Guard & JSON Support ────────


@pytest.mark.asyncio
async def test_auth_default_creds_no_fp_on_failed_redirect_and_navbar():
    """Redirect back to /login?error=1 with CSRF cookie and static navbar must NOT flag default creds."""
    http = MagicMock(spec=RobustHTTPClient)
    http.get = AsyncMock(return_value=MockHTTPResult(status=200, body=b"<form><input name='username'></form>"))
    http.post = AsyncMock(
        return_value=MockHTTPResult(
            status=302,
            headers={"location": "/login?error=invalid"},
            cookies={"session_csrf": "tok1"},
            body=b"<html><nav>My Account</nav><p>Invalid username or password</p></html>",
        )
    )
    mgr = AuthSessionManager(http=http)
    assert await mgr._audit_default_credentials("https://app.example.com/login") is None


@pytest.mark.asyncio
async def test_auth_default_creds_detects_real_admin_login():
    """Confirm default creds when login succeeds cleanly vs negative baseline."""
    http = MagicMock(spec=RobustHTTPClient)
    http.get = AsyncMock(return_value=MockHTTPResult(status=200, body=b"{}", headers={"content-type": "application/json"}))

    async def mock_post(url: str, json: dict[str, Any] | None = None, **kwargs: Any):
        if json and json.get("username") == "admin" and json.get("password") == "admin":
            return HTTPResult(
                url="https://app.example.com/api/login",
                status=200,
                headers={"content-type": "application/json"},
                cookies={"auth_token": "real-sess"},
                body=b'{"access_token": "abc", "user": "admin"}',
                raw_set_cookies=[],
                redirect_chain=[],
                response_time_ms=15,
                content_type="application/json",
            )
        return HTTPResult(
            url="https://app.example.com/api/login",
            status=401,
            headers={"content-type": "application/json"},
            cookies={},
            body=b'{"error": "Invalid credentials"}',
            raw_set_cookies=[],
            redirect_chain=[],
            response_time_ms=10,
            content_type="application/json",
        )

    http.post = AsyncMock(side_effect=mock_post)
    mgr = AuthSessionManager(http=http)
    finding = await mgr._audit_default_credentials("https://app.example.com/api/login")
    assert finding is not None
    assert finding["id"] == "AUTH-DEFAULT-CREDENTIALS"


# ── 8. JWT Decode, Expiry Isolation & kid Traversal ───────────────────────────


@pytest.mark.asyncio
async def test_jwt_b64_and_expiry_uses_real_signature():
    # Length divisible by 4 previously appended ==== breaking decoding
    sample = base64_no_pad = _b64url_encode(b"abc")  # len == 4
    assert _b64url_decode(sample) == b"abc"

    http = MagicMock(spec=RobustHTTPClient)
    # Endpoint rejects unauthenticated requests, rejects alg:none, accepts HS256 signed with "secret" even expired
    async def mock_get(url: str, headers: dict[str, str] | None = None, **kwargs: Any):
        auth = (headers or {}).get("Authorization", "")
        if not auth:
            return HTTPResult(url, 401, {}, {}, b'{"error":"unauthorized"}', [], [], 5, "application/json")
        token = auth.split(" ", 1)[1]
        hdr_json = json.loads(_b64url_decode(token.split(".")[0]))
        if str(hdr_json.get("alg", "")).lower() == "none":
            return HTTPResult(url, 401, {}, {}, b'{"error":"none disallowed"}', [], [], 5, "application/json")
        if hdr_json.get("alg") == "HS256" and "kid" not in hdr_json:
            return HTTPResult(url, 200, {"content-type": "application/json"}, {}, b'{"user":"alice"}', [], [], 5, "application/json")
        return HTTPResult(url, 401, {}, {}, b'{"error":"rejected"}', [], [], 5, "application/json")

    http.get = AsyncMock(side_effect=mock_get)
    tester = JWTOAuthTester(http=http)
    tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": 9999999999}, secret="secret")
    findings = await tester._test_jwt(tok, "https://api.example.com/api/me")
    fids = {f["id"] for f in findings}
    assert "JWT-WEAK-SECRET" in fids
    assert "JWT-EXPIRY-NOT-ENFORCED" in fids
    assert "JWT-NONE-ALG" not in fids


@pytest.mark.asyncio
async def test_jwt_expiry_never_faked_via_alg_none():
    """Un-cracked RS256 token with valid future exp must NOT emit JWT-EXPIRY-NOT-ENFORCED."""
    http = MagicMock(spec=RobustHTTPClient)
    http.get = AsyncMock(
        return_value=HTTPResult(
            "https://api.example.com/api/me", 200, {"content-type": "application/json"}, {}, b'{"ok": true}', [], [], 5, "application/json"
        )
    )
    tester = JWTOAuthTester(http=http)
    rs_tok = _make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "alice", "exp": 9999999999}, secret="strong")
    findings = await tester._test_jwt(rs_tok, "https://api.example.com/api/me")
    fids = {f["id"] for f in findings}
    assert "JWT-NONE-ALG" in fids
    assert "JWT-EXPIRY-NOT-ENFORCED" not in fids


@pytest.mark.asyncio
async def test_jwt_kid_traversal_and_missing_expiry():
    http = MagicMock(spec=RobustHTTPClient)

    async def mock_get(url: str, headers: dict[str, str] | None = None, **kwargs: Any):
        auth = (headers or {}).get("Authorization", "")
        if not auth:
            return HTTPResult(url, 401, {}, {}, b'{"error":"auth"}', [], [], 5, "application/json")
        token = auth.split(" ", 1)[1]
        hdr = json.loads(_b64url_decode(token.split(".")[0]))
        if hdr.get("kid") == "../../../../../../dev/null":
            return HTTPResult(url, 200, {"content-type": "application/json"}, {}, b'{"user":"root"}', [], [], 5, "application/json")
        return HTTPResult(url, 401, {}, {}, b'{"error":"nope"}', [], [], 5, "application/json")

    http.get = AsyncMock(side_effect=mock_get)
    tester = JWTOAuthTester(http=http)
    tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"}, secret="ultra-strong-secret-9999!")
    findings = await tester._test_jwt(tok, "https://api.example.com/api/me")
    fids = {f["id"] for f in findings}
    assert "JWT-MISSING-EXPIRY" in fids
    assert "JWT-KID-TRAVERSAL" in fids


# ── 9. CORS, SSRF, WebSocket, SSL, Subdomain Takeover, OOB, Race, RuleEngine ─


@pytest.mark.asyncio
async def test_cors_null_and_dict_api_endpoints():
    http = MagicMock(spec=RobustHTTPClient)

    async def mock_get(url: str, headers: dict[str, str] | None = None, **kwargs: Any):
        origin = (headers or {}).get("Origin", "")
        if origin == "null" and "/api/v1/user" in url:
            return HTTPResult(
                url, 200,
                {"access-control-allow-origin": "null", "access-control-allow-credentials": "true"},
                {}, b"{}", [], [], 5, "application/json",
            )
        return HTTPResult(url, 200, {}, {}, b"{}", [], [], 5, "application/json")

    http.get = AsyncMock(side_effect=mock_get)
    analyzer = CORSAnalyzer(http=http)
    findings = await analyzer.run(
        "https://example.com",
        [{"name": "api_endpoints", "value": [{"url": "https://example.com/api/v1/user", "method": "GET"}]}],
    )
    assert any(f["id"] == "CORS-NULL-ORIGIN-ALLOWED" for f in findings)


def test_ssrf_and_ws_and_oob_param_discovery():
    ssrf = SSRFDetector(http=MagicMock())
    params = ssrf._find_url_params(
        "https://example.com",
        [{"name": "discovered_urls", "value": ["https://example.com/home", "https://example.com/render?callback=https://x"]}],
    )
    assert any(p["url"] == "https://example.com/proxy" and p["name"] == "url" for p in params)
    assert any(p["name"] == "callback" for p in params)

    ws = WebSocketTester(http=MagicMock())
    ws_urls = ws._discover_ws_endpoints(
        "example.com",
        "wss",
        [{"name": "js_content", "value": 'connect("wss://example.com/ws?Token=MixedCaseABC");'}],
    )
    assert "wss://example.com/ws?Token=MixedCaseABC" in ws_urls

    oob_params = OOBDetector._extract_params([
        {"name": "parameterized_urls", "value": ["https://example.com/export?reportUrl=1"]}
    ])
    assert any(p["name"] == "reportUrl" for p in oob_params)


def test_ssl_analyzer_handles_singular_protocol_and_cipher():
    analyzer = SSLAnalyzer()
    findings = analyzer.analyze(
        {"protocol": "TLSv1.0", "cipher": "TLS_RSA_WITH_RC4_128_SHA"},
        host="legacy.example.com",
        port=443,
    )
    fids = {f.id for f in findings}
    assert "TLS-DEPRECATED-PROTOCOL-TLSv1_0" in fids
    assert "TLS-WEAK-CIPHER-SUITES" in fids


@pytest.mark.asyncio
async def test_subdomain_takeover_falls_back_to_http():
    http = MagicMock(spec=RobustHTTPClient)

    async def mock_request(method: str, url: str, **kwargs: Any):
        if url.startswith("https://"):
            raise aiohttp.ClientConnectorError(MagicMock(), OSError("TLS handshake failed"))
        return HTTPResult(url, 404, {}, {}, b"<Error><Code>NoSuchBucket</Code></Error>", [], [], 10, "application/xml")

    http.request = AsyncMock(side_effect=mock_request)
    det = SubdomainTakeoverDetector(http=http)
    det._get_cname = AsyncMock(return_value="assets.example.com.s3.amazonaws.com")
    findings = await det.detect(["assets.example.com"])
    assert len(findings) == 1
    assert findings[0]["id"] == "SUBDOMAIN-TAKEOVER"


@pytest.mark.asyncio
async def test_race_condition_barrier_detects_mixed_status():
    http = MagicMock(spec=RobustHTTPClient)
    call_num = 0

    async def mock_post(url: str, **kwargs: Any):
        nonlocal call_num
        call_num += 1
        status = 200 if call_num <= 2 else 409
        return HTTPResult(url, status, {}, {}, b"{}", [], [], 5, "application/json")

    http.post = AsyncMock(side_effect=mock_post)
    det = RaceConditionDetector(http=http)
    findings = await det.run(
        "https://shop.example.com",
        [{"name": "discovered_urls", "value": ["https://shop.example.com/api/redeem"]}],
        concurrent=6,
    )
    assert len(findings) == 1
    assert findings[0]["id"] == "RACE-CONDITION"


@pytest.mark.asyncio
async def test_pipeline_dag_propagates_auth_context_to_http_client(monkeypatch):
    monkeypatch.setattr("phantomscan.pipeline.get_all_modules", lambda: {})
    dag = PipelineDAG()
    client = RobustHTTPClient()
    await dag.execute_pipeline(
        target="example.com",
        base_url="https://example.com",
        http_client=client,
        observations=[],
        findings=[],
        profile="api",
        auth_cookie="session=xyz",
        auth_token="tok123",
    )
    assert client._auth_headers.get("Cookie") == "session=xyz"
    assert client._auth_headers.get("Authorization") == "Bearer tok123"


@pytest.mark.asyncio
async def test_rule_engine_suppresses_catchall_404():
    engine = RuleEngine(rules_dir="__nonexistent_dir__")
    fake_rule = {
        "id": "exposed-secret",
        "info": {"name": "Exposed Secret", "severity": "high"},
        "requests": [{"method": "GET", "path": ["{{BaseURL}}/.env"], "matchers": [{"type": "status", "status": [200]}]}],
    }

    class FakeResp:
        status = 200

        def __init__(self, body: str) -> None:
            self._body = body

        async def text(self, **kwargs: Any) -> str:
            return self._body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args: Any):
            return None

    class FakeSession:
        def request(self, method: str, url: str, **kwargs: Any):
            return FakeResp("<html>SPA Index Catchall</html>")

    sig = hashlib.sha256(b"<html>SPA Index Catchall</html>").hexdigest()
    obs: list[Any] = []
    matches = await engine._execute_rule(
        FakeSession(), "https://example.com", fake_rule, obs, catchall_signatures={"baseline": (200, sig)}
    )
    assert matches == []


# ── 10. Launcher, Pipeline Profiles, Single-Module Isolation & Time Budget ────


def test_cli_parser_includes_monitor_and_launcher_consistency():
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent.parent
    spec = importlib.util.spec_from_file_location("phantomscan_cli_mod", root / "phantomscan.py")
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    parser = cli_mod.build_parser()
    for profile in ("quick", "full", "passive", "owasp", "bug-bounty", "api", "network", "advanced", "deep", "deepscan", "monitor"):
        args = parser.parse_args(["--target", "example.com", "--profile", profile])
        assert args.profile == profile

    launcher_text = (root / "PhantomScan-Launcher.ps1").read_text(encoding="utf-8")
    assert '"api", "owasp", "bug-bounty"' in launcher_text
    assert "--test-login-protection" in (root / "phantomscan.py").read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_pipeline_single_module_isolation_and_api_graphql(monkeypatch):
    from phantomscan.pipeline import PROFILE_MODULE_MAP

    executed: list[str] = []

    def _make_stub(mod_name: str):
        class _Stub:
            def __init__(self, http=None) -> None:
                pass

            async def run(self, **kwargs: Any) -> list[dict[str, Any]]:
                executed.append(mod_name)
                return []

        return _Stub

    stub_modules = {
        "ssl_analyzer": _make_stub("ssl_analyzer"),
        "xss_scanner": _make_stub("xss_scanner"),
        "graphql": _make_stub("graphql"),
        "ssrf": _make_stub("ssrf"),
    }
    monkeypatch.setattr("phantomscan.pipeline.get_all_modules", lambda: stub_modules)

    dag = PipelineDAG()
    client = RobustHTTPClient()
    await dag.execute_pipeline(
        target="example.com",
        base_url="https://example.com",
        http_client=client,
        observations=[],
        findings=[],
        profile="ssl_analyzer",
    )
    assert executed == ["ssl_analyzer"]

    executed.clear()
    await dag.execute_pipeline(
        target="example.com",
        base_url="https://example.com",
        http_client=client,
        observations=[],
        findings=[],
        profile="api",
    )
    assert "graphql" in executed
    assert "ssrf" in executed
    assert {"anti_automation", "cve_engine", "ssl_analyzer"}.issubset(PROFILE_MODULE_MAP["owasp"])
    assert {"ssrf", "sqli_detector", "race_condition", "graphql"}.issubset(PROFILE_MODULE_MAP["api"])
    assert {"jwt_oauth", "graphql", "websocket", "ssti_detector"}.issubset(PROFILE_MODULE_MAP["bug-bounty"])


def test_injection_target_extracts_browser_urls_and_inputs_fallback():
    from phantomscan.injection_target import extract_injection_targets

    obs = [
        {"name": "browser_discovered_urls", "value": ["https://spa.local/search?filter=active"]},
        {"name": "discovered_api_routes", "value": ["/api/v1/export?format=csv"]},
        {
            "name": "discovered_forms",
            "value": [{
                "action": "https://spa.local/feedback",
                "method": "POST",
                "inputs": [{"name": "msg", "type": "text", "value": ""}],
            }],
        },
    ]
    targets = extract_injection_targets(obs, "https://spa.local")
    names = {(t.url, t.param_name) for t in targets}
    assert ("https://spa.local/search", "filter") in names
    assert ("https://spa.local/api/v1/export", "format") in names
    assert ("https://spa.local/feedback", "msg") in names


@pytest.mark.asyncio
async def test_cve_scanner_respects_cvss_min():
    from phantomscan.modules.cve_engine import CVEEngineScanner

    scanner = CVEEngineScanner()
    obs = [{
        "name": "technologies",
        "source": "tech",
        "value": [{"name": "PHP", "version": "8.3.10", "evidence_methods": 2}],
    }]
    all_cves = await scanner.run("https://app.example.com", obs, cvss_min=0.0)
    high_cves = await scanner.run("https://app.example.com", obs, cvss_min=9.5)
    assert len(all_cves) >= 1
    assert all((f.get("cvss_score") or 0.0) >= 9.5 for f in high_cves)


@pytest.mark.asyncio
async def test_timed_step_and_attack_path_builder_integration():
    import importlib.util
    import logging
    import time
    from pathlib import Path
    from phantomscan.modules.attack_path import AttackPathBuilder
    from phantomscan.modules.vuln_chain import VulnChainEngine

    root = Path(__file__).resolve().parent.parent.parent
    spec = importlib.util.spec_from_file_location("phantomscan_cli_mod2", root / "phantomscan.py")
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    obs: list[dict[str, Any]] = []
    token = cli_mod._SCAN_DEADLINE.set(time.perf_counter() - 1.0)
    try:
        async def _never_called():
            raise AssertionError("Should be skipped when deadline expired")

        res = await cli_mod.timed_step(
            "Expensive check", logging.getLogger("test"), obs, True, _never_called
        )
        assert res == []
        assert any(o.get("name") == "expensive_check_skipped" for o in obs)
    finally:
        cli_mod._SCAN_DEADLINE.reset(token)

    chains = VulnChainEngine().analyze_chains([
        {"id": "XSS-REFLECTED", "title": "Reflected XSS", "severity": "medium"},
        {"id": "CSRF-TOKEN-MISSING", "title": "Missing CSRF Token", "severity": "medium"},
    ])
    paths = await AttackPathBuilder().run(base_url="https://example.com", observations=[], findings=chains)
    assert any(p["id"] == "ATTACK-PATH-GRAPH" for p in paths)


@pytest.mark.asyncio
async def test_deep_analyze_web_cleartext_redirect_suppression(monkeypatch):
    from contextlib import asynccontextmanager
    from phantomscan import recon
    from phantomscan.scope import normalize_target

    def _make_client(http_root_result):
        class _Client:
            async def get(self, url, **kwargs):
                if url.rstrip("/") == "http://redirect.example":
                    return http_root_result
                return HTTPResult(
                    url=url,
                    status=404,
                    headers={},
                    cookies={},
                    body=b"Not Found",
                    raw_set_cookies=[],
                    redirect_chain=[],
                    response_time_ms=5,
                    content_type="text/plain",
                )

        @asynccontextmanager
        async def _cm(*args, **kwargs):
            yield _Client()

        return _cm

    target = normalize_target("redirect.example")

    redirect_res = HTTPResult(
        url="http://redirect.example",
        status=301,
        headers={"location": "https://redirect.example/"},
        cookies={},
        body=b"",
        raw_set_cookies=[],
        redirect_chain=[],
        response_time_ms=5,
        content_type="text/html",
    )
    monkeypatch.setattr(recon, "http_client", _make_client(redirect_res))
    findings_redirect = await recon.deep_analyze_web(target, "http://redirect.example")
    assert not any(f.id == "CLEARTEXT-HTTP-TRANSMISSION" for f in findings_redirect)

    plain_http_res = HTTPResult(
        url="http://redirect.example",
        status=200,
        headers={},
        cookies={},
        body=b"<html><body>Insecure Portal</body></html>",
        raw_set_cookies=[],
        redirect_chain=[],
        response_time_ms=5,
        content_type="text/html",
    )
    monkeypatch.setattr(recon, "http_client", _make_client(plain_http_res))
    findings_plain = await recon.deep_analyze_web(target, "http://redirect.example")
    assert any(f.id == "CLEARTEXT-HTTP-TRANSMISSION" for f in findings_plain)


@pytest.mark.asyncio
async def test_sensitive_path_suppresses_cloudflare_waf_403():
    from modules.sensitive_path_scanner import SensitivePathScanner
    from tests.false_positive_regression.conftest import MockHTTPClient, MockHTTPResult

    cf_403_html = (
        "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head>"
        "<body>Sorry, you have been blocked</body></html>"
    ).encode("utf-8")
    client = MockHTTPClient(
        default_response=MockHTTPResult(status=404, body=b"Not Found"),
        responses={
            "/wp-config.php": MockHTTPResult(
                status=403,
                body=cf_403_html,
                headers={"server": "cloudflare", "cf-ray": "a6170438bd28f93b-SIN", "content-type": "text/html"},
            ),
        },
    )
    findings = await SensitivePathScanner(http_client=client).scan("https://nextjs.example")
    assert not any(f.id == "SENSITIVE-PATH-BLOCKED-WP-CONFIG.PHP" for f in findings)


@pytest.mark.asyncio
async def test_score_and_pipeline_recover_after_initial_http_timeout():
    from phantomscan.pipeline import ModuleMetadata, PipelineDAG
    from phantomscan.postprocess import score

    obs = [
        {"name": "http_error", "value": "Connection timeout", "source": "http"},
        {"name": "browser_status", "value": 200, "source": "node-browser"},
        {"name": "tls_port_reachable", "value": True, "source": "rust-tls"},
        {"name": "ssl_grade", "value": "A+", "source": "rust-tls"},
        {"name": "open_tcp_ports", "value": [80, 443], "source": "go-portscan"},
        {"name": "port_scan_results", "value": [{"port": 443, "banner": "cloudflare"}], "source": "go-portscan"},
        {"name": "browser_discovered_urls", "value": ["https://univ.example/"], "source": "node-browser"},
    ]
    calc = score([{"id": "EMAIL-DMARC-WEAK", "severity": "low"}], observations=obs)
    assert calc >= 90

    class _DummyMod:
        def __init__(self, http=None):
            pass

        async def run(self, **kwargs):
            return []

    seen_timeouts: list[float] = []
    orig_wait_for = asyncio.wait_for

    async def _spy_wait_for(aw, timeout):
        seen_timeouts.append(timeout)
        return await orig_wait_for(aw, timeout)

    pipe = PipelineDAG(metadata_registry={
        "dummy_active_mod": ModuleMetadata(name="dummy_active_mod", phase="active", timeout_seconds=30.0)
    })
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("phantomscan.pipeline.asyncio.wait_for", _spy_wait_for)
        mp.setattr("phantomscan.pipeline.get_all_modules", lambda: {"dummy_active_mod": _DummyMod})
        await pipe.execute_pipeline(
            target="https://univ.example",
            base_url="https://univ.example",
            http_client=None,
            observations=obs,
            findings=[],
            profile="dummy_active_mod",
        )
    assert seen_timeouts and seen_timeouts[0] == 30.0


def test_detect_technologies_from_browser_bundles_and_ports():
    from phantomscan.recon import detect_technologies

    obs = [
        {
            "name": "browser_js_bundles",
            "value": [
                "https://univ.example/_next/static/chunks/main-123.js",
                "https://www.googletagmanager.com/gtag/js?id=G-TEST123",
            ],
        },
        {
            "name": "port_scan_results",
            "value": [{"port": 443, "service": "https", "banner": "cloudflare"}],
        },
    ]
    result = detect_technologies(obs)
    names = {t["name"] for t in result[0].value}
    assert {"Next.js", "React", "Google Tag Manager", "Cloudflare CDN/WAF"}.issubset(names)


def test_parse_intel_extracts_rust_cert_not_after():
    from phantomscan.reporting import parse_intel

    intel = parse_intel([
        {
            "name": "tls_inspection",
            "value": {
                "protocol": "TLSv1.3",
                "grade": "A+",
                "days_remaining": 38,
                "cert_not_after": "~2027 (unix: 1799128525)",
                "cert_issuer": "C=US, O=Google Trust Services, CN=WE1",
                "cert_subject": "CN=silveroakuni.ac.in",
            },
        }
    ])
    assert intel.ssl.grade == "A+"
    assert intel.ssl.expiry_days == 38
    assert intel.ssl.valid_until == "2027-01-05 05:55 UTC"



