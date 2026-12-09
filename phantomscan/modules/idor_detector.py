"""Module 2 — IDOR / BOLA Detector.

Detects Insecure Direct Object References and Broken Object Level
Authorization by manipulating numeric IDs, UUIDs, and query parameters
in discovered URLs with baseline differential comparison.
"""

from __future__ import annotations

import difflib
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from phantomscan.http_client import RobustHTTPClient

logger = logging.getLogger(__name__)

_ID_PATTERNS = [
    (r"/(\d{1,10})(?:/|$|\?)", "path_numeric"),
    (r"/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})", "path_uuid"),
    (r"/([a-f0-9]{24})(?:/|$|\?)", "path_objectid"),
    (r"[?&](id)=(\d+)", "param_id"),
    (r"[?&](user_id)=(\d+)", "param_user_id"),
    (r"[?&](order[_-]?id)=(\d+)", "param_order"),
    (r"[?&](account)=(\d+)", "param_account"),
    (r"[?&](artist)=(\d+)", "param_artist"),
    (r"[?&](cat)=(\d+)", "param_cat"),
    (r"[?&](pic)=(\d+)", "param_pic"),
    (r"[?&](aid)=(\d+)", "param_aid"),
    (r"[?&](file)=(\w+)", "param_file"),
    (r"[?&](doc(?:ument)?)=(\d+)", "param_doc"),
    (r"[?&](invoice)=(\d+)", "param_invoice"),
    (r"[?&]([a-zA-Z0-9_-]+)=(\d+)", "param_numeric"),
]

# Non-object / UI parameters that should never trigger IDOR probes
_IGNORED_PARAMS = frozenset({
    "hl", "gl", "fg", "ictx", "page", "pagesize", "per_page", "limit", "count",
    "v", "sig", "cb", "sa", "source", "ved", "bih", "biw", "dpr", "tbm", "tbo",
    "sclient", "oq", "cp", "gs_lcp", "ei", "sxsrf", "uact", "d", "ed", "dg",
    "br", "rs", "ee", "m", "width", "height", "size", "offset", "step", "tab",
    "sort", "order", "lang", "locale", "theme", "view", "mode", "version",
    "p", "pg", "year", "month", "day", "active", "ts", "utm_source", "utm_medium",
    "utm_campaign", "category_id", "product_id", "authuser", "client", "start",
    "end", "num", "idx", "pos", "level", "lvl", "channel", "ref", "redirect",
})

_DATA_SIGNALS = frozenset({
    "email", "username", "phone", "address", "balance", "password",
    "ssn", "credit", "invoice", "user_id",
    "tax_id", "billing", "private_key", "owner",
})

# Public content routes that serve open, unauthenticated content by ID
_PUBLIC_CONTENT_PATHS = frozenset({
    "news", "readnews", "article", "articles", "blog", "blogs",
    "post", "posts", "catalog", "catalogue", "category", "categories",
    "item", "product", "products", "shop", "store", "listings",
    "events", "docs", "forum", "gallery", "jobs", "courses",
    "reviews", "photos", "wp-json", "about", "contact", "faq",
    "terms", "privacy", "help",
})


class IDORDetector:
    """Detect IDOR / BOLA vulnerabilities by manipulating object IDs."""

    def __init__(self, http: RobustHTTPClient) -> None:
        self.http = http

    async def run(
        self,
        base_url: str,
        observations: list[dict[str, Any]],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        target = base_url.rstrip("/")

        urls = self._collect_urls(target, observations)
        candidates = self._find_id_candidates(urls)

        import asyncio
        sem = asyncio.Semaphore(15)

        async def test_one_candidate(candidate: dict[str, Any]) -> dict[str, Any] | None:
            url = candidate["url"]
            original_id = candidate["id"]
            param_name = candidate.get("param_name")
            kind = candidate.get("kind", "")

            # Step 1: Capture baseline response for original URL
            baseline_status = 0
            baseline_body = ""
            try:
                base_resp = await self.http.get(url, retries=1)
                baseline_status = base_resp.status
                baseline_body = base_resp.text()
            except Exception:
                return None

            if baseline_status != 200:
                return None

            test_ids = self._generate_test_ids(original_id)

            async with sem:
                for test_id in test_ids:
                    if test_id == original_id:
                        continue

                    # Construct test URL accurately based on kind
                    test_url = self._build_test_url(url, kind, param_name, original_id, test_id)
                    if test_url == url:
                        continue

                    try:
                        response = await self.http.get(test_url, retries=1)
                        if response.status != 200:
                            continue

                        test_body = response.text()
                        content_type = response.headers.get("content-type", "").lower()
                        is_json = "application/json" in content_type

                        # Differential Analysis: Check if the response actually returned distinct object data
                        if not self._is_differential_data_leak(baseline_body, test_body, is_json, kind):
                            continue

                        return {
                            "id": "IDOR-BOLA",
                            "title": "Potential IDOR / BOLA — Object ID Manipulation",
                            "severity": "high",
                            "confidence": "high" if is_json else "medium",
                            "category": "idor",
                            "target": url,
                            "verification_method": "baseline_differential",
                            "evidence": (
                                f"Original URL: {url}\n"
                                f"Modified URL: {test_url}\n"
                                f"Response: HTTP {response.status} ({len(response.body)} bytes).\n"
                                f"Differential data content confirmed between object IDs '{original_id}' and '{test_id}'."
                            ),
                            "recommendation": (
                                "Implement proper authorization checks: verify that the "
                                "authenticated user owns the requested object before returning "
                                "data. Never rely solely on object IDs for access control. "
                                "CWE-639, OWASP API1:2023 BOLA."
                            ),
                            "references": [
                                "https://cwe.mitre.org/data/definitions/639.html",
                                "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                            ],
                        }
                    except Exception:
                        continue
            return None

        results = await asyncio.gather(*(test_one_candidate(c) for c in candidates[:30]), return_exceptions=True)
        for r in results:
            if isinstance(r, dict):
                findings.append(r)
        return findings

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _collect_urls(
        self, target: str, observations: list[dict[str, Any]]
    ) -> list[str]:
        base = target.rstrip("/")
        urls: list[str] = []
        seen: set[str] = set()

        def add_url(u: str) -> None:
            full = u if u.startswith("http") else f"{base}{u if u.startswith('/') else '/' + u}"
            if full not in seen:
                seen.add(full)
                urls.append(full)

        add_url(f"{base}/")
        for obs in observations:
            val = obs.get("value", "")
            if isinstance(val, str) and ("http" in val or "/" in val):
                add_url(val)
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and ("http" in item or "/" in item):
                        add_url(item)
                    elif isinstance(item, dict) and "url" in item:
                        add_url(str(item["url"]))
            if isinstance(val, dict):
                for v in val.values():
                    if isinstance(v, str) and ("http" in v or "/" in v):
                        add_url(v)

        # Add common REST resource ID probe paths AFTER discovered URLs so real targets take precedence
        for probe_path in (
            "/api/users/1",
            "/api/user/1",
            "/api/orders/1",
            "/api/accounts/1",
            "/api/profiles/1",
            "/api/invoices/1",
            "/api/documents/1",
            "/users/1",
            "/user/1",
            "/profile/1",
            "/orders/1",
            "/account/1",
            "/rest/user/1",
            "/api/Feedbacks/1",
            "/api/Users/1",
            "/rest/user/authentication-details",
            "/api/BasketItems/1",
            "/rest/order-history/1",
        ):
            add_url(f"{base}{probe_path}")

        return urls

    def _find_id_candidates(self, urls: list[str]) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        seen_endpoints: set[tuple[str, str]] = set()
        for url in urls:
            parsed = urlparse(url)
            # Skip public content routes like /ReadNews.aspx or /articles/
            path_parts = [p.lower().split(".")[0] for p in parsed.path.strip("/").split("/") if p]
            if any(p in _PUBLIC_CONTENT_PATHS for p in path_parts):
                continue

            # Check explicit query parameter patterns
            for pattern, kind in _ID_PATTERNS:
                if kind.startswith("param_"):
                    match = re.search(pattern, url)
                    if match:
                        p_name = match.group(1)
                        val = match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(1)
                        if p_name.lower() in _IGNORED_PARAMS:
                            continue
                        endpoint_key = (parsed.path.lower(), p_name.lower())
                        if endpoint_key not in seen_endpoints:
                            seen_endpoints.add(endpoint_key)
                            candidates.append({
                                "url": url,
                                "id": val,
                                "param_name": p_name,
                                "kind": kind,
                            })

            # Check path patterns (skip client multi-account selectors like Google's /u/0/, /u/1/)
            if re.search(r"/u/\d+(?:/|$)", parsed.path.lower()):
                continue
            for pattern, kind in _ID_PATTERNS:
                if kind.startswith("path_"):
                    match = re.search(pattern, parsed.path)
                    if match:
                        val = match.group(1)
                        path_template = re.sub(r"/\d+", "/{id}", parsed.path.lower())
                        endpoint_key = (path_template, "")
                        if endpoint_key not in seen_endpoints:
                            seen_endpoints.add(endpoint_key)
                            candidates.append({
                                "url": url,
                                "id": val,
                                "param_name": "",
                                "kind": kind,
                            })
        return candidates

    @staticmethod
    def _build_test_url(
        url: str, kind: str, param_name: str | None, original_id: str, test_id: str
    ) -> str:
        parsed = urlparse(url)
        if kind.startswith("param_") and param_name:
            query_params = parse_qs(parsed.query, keep_blank_values=True)
            if param_name in query_params:
                query_params[param_name] = [test_id]
                new_query = urlencode(query_params, doseq=True)
                return urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, new_query, parsed.fragment,
                ))
        elif kind.startswith("path_"):
            segments = parsed.path.split("/")
            for idx in range(len(segments) - 1, -1, -1):
                if segments[idx] == original_id:
                    segments[idx] = test_id
                    break
            new_path = "/".join(segments)
            return urlunparse((
                parsed.scheme, parsed.netloc, new_path,
                parsed.params, parsed.query, parsed.fragment,
            ))
        return url

    @staticmethod
    def _generate_test_ids(original: str) -> list[str]:
        try:
            n = int(original)
            return [str(n + 1), str(n - 1), str(n + 100), "1", "2", "99999"]
        except ValueError:
            # UUID or ObjectId
            if len(original) == 36 and "-" in original:
                return [
                    "00000000-0000-0000-0000-000000000001",
                    "00000000-0000-0000-0000-000000000002",
                ]
            return ["1", "2", "100", "000000000000000000000001"]

    @staticmethod
    def _is_differential_data_leak(baseline: str, test: str, is_json: bool, kind: str = "") -> bool:
        """Verify that the response contains distinct object/user data differences."""
        if not test or len(test) < 20:
            return False

        # Identical baseline and test responses mean ID manipulation had zero effect
        if baseline == test:
            return False

        lower = test.lower()
        hits = sum(1 for s in _DATA_SIGNALS if s in lower)

        if is_json:
            import json as _json
            try:
                parsed_json = _json.loads(test)
            except Exception:
                parsed_json = None
            try:
                parsed_base = _json.loads(baseline)
            except Exception:
                parsed_base = None

            if isinstance(parsed_json, dict):
                has_pii_or_record = any(
                    k in parsed_json
                    for k in ("email", "user", "users", "order_id", "username", "phone", "address", "account", "profile", "ssn", "dob", "owner")
                )
                if any(k in parsed_json for k in ("error", "errors")) and not has_pii_or_record:
                    return False
                msg_text = " ".join(
                    str(parsed_json.get(k, "")).lower()
                    for k in ("error", "errors", "err", "detail", "message", "msg", "reason", "warning", "status")
                    if k in parsed_json
                )
                if any(
                    err in msg_text
                    for err in ("not found", "unauthorized", "forbidden", "invalid", "denied", "does not exist", "no access", "missing", "unknown", "not allowed")
                ) and not has_pii_or_record:
                    return False

                # Ignore diffs consisting solely of volatile metadata timestamps/nonces
                if isinstance(parsed_base, dict):
                    _meta_keys = {"timestamp", "request_id", "req_id", "nonce", "trace_id", "date", "time", "duration"}
                    non_meta_diffs = [
                        k for k in set(parsed_json) | set(parsed_base)
                        if k.lower() not in _meta_keys and parsed_json.get(k) != parsed_base.get(k)
                    ]
                    if not non_meta_diffs:
                        return False
            elif isinstance(parsed_json, list) and len(parsed_json) == 0:
                return False

            if hits >= 1:
                return True
            if isinstance(parsed_json, dict) and len(parsed_json) >= 2 and any(
                k in parsed_json for k in ("email", "user", "users", "order_id", "username", "phone", "address", "account", "profile", "owner")
            ):
                return True
            return False

        # Non-HTML / plain text responses (e.g. key-value profile dumps)
        if "<html" not in lower and "<body" not in lower:
            return hits >= 1

        # Reject auth gates / login pages where unauthenticated /u/0 vs /u/1 both bounce to sign-in
        if any(tok in lower for tok in ("accounts.google.com/v3/signin", "accounts.google.com/servicelogin", 'type="password"', "type='password'")):
            return False

        def _visible_lines(raw_html: str) -> list[str]:
            stripped = re.sub(r"<script\b[^>]*>.*?</script>", "\n", raw_html, flags=re.S | re.I)
            stripped = re.sub(r"<style\b[^>]*>.*?</style>", "\n", stripped, flags=re.S | re.I)
            stripped = re.sub(r"<[^>]+>", "\n", stripped)
            return [ln.strip().lower() for ln in stripped.splitlines() if ln.strip()]

        base_vis = _visible_lines(baseline)
        test_vis = _visible_lines(test)
        diff_lines = [
            line[1:].strip()
            for line in difflib.unified_diff(base_vis, test_vis, lineterm="")
            if line.startswith("+") and not line.startswith("+++")
        ]
        diff_text = " ".join(diff_lines)
        diff_hits = sum(1 for s in _DATA_SIGNALS if s in diff_text)

        # For explicit object parameters (artist, id, user_id, order_id, etc.) on HTML pages
        if kind in ("param_id", "param_user_id", "param_order", "param_account", "param_artist", "param_cat", "param_pic", "param_aid", "param_doc", "param_invoice", "path_numeric", "path_uuid", "path_objectid"):
            return diff_hits >= 1

        # For generic parameters on HTML pages, require differential visible text and record signals
        if baseline == test:
            return False

        ratio = difflib.SequenceMatcher(None, baseline[:2000], test[:2000]).ratio()
        if ratio > 0.98:
            return False

        len_diff = abs(len(test) - len(baseline))
        if len_diff < 50:
            return False

        return diff_hits >= 2


