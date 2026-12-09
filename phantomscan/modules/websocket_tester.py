"""Module 11 — WebSocket Security Tester.

Tests WebSocket endpoints for origin validation bypass, XSS injection
in messages, and authentication-less connections using aiohttp's built-in
WebSocket support (no extra dependency).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any
from urllib.parse import urlparse

import aiohttp

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)

_WS_PATHS = ["/ws", "/websocket", "/socket", "/ws/", "/realtime",
              "/socket.io/", "/sockjs/", "/cable", "/hub"]

_XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "'-alert(1)-'",
    '<svg onload=alert(1)>',
]


class WebSocketTester:
    """Test WebSocket endpoints for security issues."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        parsed = urlparse(base_url)
        host = parsed.netloc or parsed.hostname or ""
        scheme = "wss" if parsed.scheme == "https" else "ws"

        ws_endpoints = self._discover_ws_endpoints(host, scheme, observations)
        module_timeout = float(kwargs.get("module_timeout", 30.0) or 30.0)
        deadline = time.perf_counter() + max(5.0, module_timeout * 0.78)

        async def _probe_ws(ws_url: str) -> list[dict[str, Any]]:
            if time.perf_counter() >= deadline:
                return []
            ep_findings: list[dict[str, Any]] = []
            connected, origin_result = await self._test_origin_validation(ws_url)
            if not connected:
                return []
            if origin_result:
                ep_findings.append(origin_result)
            if time.perf_counter() < deadline:
                xss_result = await self._test_xss_injection(ws_url)
                if xss_result:
                    ep_findings.append(xss_result)
            if time.perf_counter() < deadline:
                noauth_result = await self._test_no_auth(ws_url)
                if noauth_result:
                    ep_findings.append(noauth_result)
            return ep_findings

        results = await asyncio.gather(*(_probe_ws(u) for u in ws_endpoints[:5]), return_exceptions=True)
        for item in results:
            if isinstance(item, list):
                findings.extend(item)

        return findings

    async def _test_origin_validation(self, ws_url: str) -> tuple[bool, dict[str, Any] | None]:
        proxy = getattr(self.http, "proxy", None)
        auth_headers = dict(getattr(self.http, "_auth_headers", {}) or {})
        auth_headers["Origin"] = "https://evil.com"
        auth_cookies = dict(getattr(self.http, "_auth_cookies", {}) or {})
        try:
            connector = aiohttp.TCPConnector(ssl=False, resolver=aiohttp.ThreadedResolver())
            async with aiohttp.ClientSession(connector=connector, cookies=auth_cookies) as session:
                async with session.ws_connect(
                    ws_url,
                    headers=auth_headers,
                    proxy=proxy,
                    timeout=aiohttp.ClientWSTimeout(ws_receive=4.0, ws_close=2.0),
                    ssl=False,
                ) as ws:
                    await ws.send_str(json.dumps({"type": "ping"}))
                    try:
                        msg = await asyncio.wait_for(ws.receive(), timeout=3)
                        if msg.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                            return True, {
                                "id": "WS-NO-ORIGIN-CHECK",
                                "title": "WebSocket No Origin Validation",
                                "severity": "medium",
                                "confidence": "high",
                                "category": "websocket",
                                "target": ws_url,
                                "evidence": (
                                    f"Connected from Origin: https://evil.com\n"
                                    f"Server accepted connection and responded: "
                                    f"{str(msg.data)[:200]}"
                                ),
                                "recommendation": (
                                    "Validate the Origin header on WebSocket "
                                    "handshake. Only accept connections from "
                                    "trusted origins. CWE-346."
                                ),
                                "references": [
                                    "https://cwe.mitre.org/data/definitions/346.html",
                                ],
                            }
                    except asyncio.TimeoutError:
                        return True, None
                    return True, None
        except Exception as exc:
            logger.debug("WS origin test failed for %s: %s", ws_url, exc)
        return False, None

    async def _test_xss_injection(self, ws_url: str) -> dict[str, Any] | None:
        proxy = getattr(self.http, "proxy", None)
        auth_headers = dict(getattr(self.http, "_auth_headers", {}) or {})
        auth_cookies = dict(getattr(self.http, "_auth_cookies", {}) or {})
        try:
            async with aiohttp.ClientSession(cookies=auth_cookies) as session:
                async with session.ws_connect(
                    ws_url,
                    headers=auth_headers or None,
                    proxy=proxy,
                    timeout=aiohttp.ClientWSTimeout(ws_receive=8.0),
                    ssl=False,
                ) as ws:
                    for payload in _XSS_PAYLOADS:
                        await ws.send_str(
                            json.dumps({"message": payload, "content": payload})
                        )
                        try:
                            msg = await asyncio.wait_for(ws.receive(), timeout=3)
                            if msg.type == aiohttp.WSMsgType.TEXT and payload in str(msg.data):
                                return {
                                    "id": "WS-XSS-REFLECTION",
                                    "title": "WebSocket XSS Reflection",
                                    "severity": "high",
                                    "confidence": "high",
                                    "category": "websocket",
                                    "target": ws_url,
                                    "evidence": (
                                        f"XSS payload reflected in WebSocket response.\n"
                                        f"Payload: {payload}\n"
                                        f"Response: {str(msg.data)[:300]}"
                                    ),
                                    "recommendation": (
                                        "Sanitize and encode all WebSocket message "
                                        "content before rendering in the browser. "
                                        "CWE-79."
                                    ),
                                    "references": [
                                        "https://cwe.mitre.org/data/definitions/79.html",
                                    ],
                                }
                        except asyncio.TimeoutError:
                            continue
        except Exception as exc:
            logger.debug("WS XSS test failed for %s: %s", ws_url, exc)
        return None

    async def _test_no_auth(self, ws_url: str) -> dict[str, Any] | None:
        """Check if WebSocket accepts connections without any auth."""
        proxy = getattr(self.http, "proxy", None)
        try:
            async with aiohttp.ClientSession() as session:
                async with session.ws_connect(
                    ws_url, proxy=proxy, timeout=aiohttp.ClientWSTimeout(ws_receive=8.0), ssl=False,
                ) as ws:
                    # Try to receive any data without sending auth
                    await ws.send_str(json.dumps({"type": "subscribe", "channel": "all"}))
                    try:
                        msg = await asyncio.wait_for(ws.receive(), timeout=5)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = str(msg.data).lower()
                            # Reject auth errors and generic invalid/unrecognized-command/pong rejections
                            non_data_errors = (
                                "unauthorized", "auth", "forbidden", "denied", "login",
                                "invalid", "unknown", "unrecognized", "bad request", "error", "failed",
                            )
                            if len(data.strip()) > 2 and data.strip() != "pong" and not any(w in data for w in non_data_errors):
                                return {
                                    "id": "WS-NO-AUTH",
                                    "title": "WebSocket Accepts Unauthenticated Connections",
                                    "severity": "medium",
                                    "confidence": "medium",
                                    "category": "websocket",
                                    "target": ws_url,
                                    "evidence": (
                                        f"WebSocket accepted connection and returned "
                                        f"data without authentication.\n"
                                        f"Response: {str(msg.data)[:300]}"
                                    ),
                                    "recommendation": (
                                        "Require authentication before establishing "
                                        "WebSocket connections. Validate session "
                                        "tokens during the handshake. CWE-306."
                                    ),
                                    "references": [
                                        "https://cwe.mitre.org/data/definitions/306.html",
                                    ],
                                }
                    except asyncio.TimeoutError:
                        pass
        except Exception:
            pass
        return None

    def _discover_ws_endpoints(
        self, host: str, scheme: str, observations: list[dict[str, Any]]
    ) -> list[str]:
        endpoints: list[str] = []
        ws_re = re.compile(r"wss?://[^\s\"'<>`]+")
        # Check observations for WebSocket indicators (preserving case in tokens/paths)
        for obs in observations:
            raw_val = str(obs.get("value", ""))
            lower_val = raw_val.lower()
            if "websocket" in lower_val or "ws://" in lower_val or "wss://" in lower_val:
                for match in ws_re.findall(raw_val):
                    cleaned = match.rstrip(".,;:)']}\"\\")
                    if cleaned:
                        endpoints.append(cleaned)
            # Also promote discovered WS-related HTTP routes
            if "discovered_api" in str(obs.get("name", "")) and isinstance(obs.get("value"), list):
                for ep in obs["value"]:
                    route = ep.get("url") if isinstance(ep, dict) else (ep if isinstance(ep, str) else "")
                    if isinstance(route, str) and any(k in route.lower() for k in ("/ws", "/socket", "/cable", "/hub", "/stream", "/realtime")):
                        if route.startswith("http"):
                            endpoints.append(re.sub(r"^https?", scheme, route, count=1))
                        elif route.startswith("/"):
                            endpoints.append(f"{scheme}://{host}{route}")

        # Generate common WS paths
        for path in _WS_PATHS:
            endpoints.append(f"{scheme}://{host}{path}")

        return list(dict.fromkeys(endpoints))
