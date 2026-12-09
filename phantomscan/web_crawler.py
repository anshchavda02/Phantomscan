"""Lightweight async web crawler for parameter and form discovery.

Discovers:
  - Links (``<a href>``) recursively up to configurable depth
  - HTML forms (action, method, input fields) including ASP.NET WebForms
  - URLs with query parameters (e.g., ``?artist=1&id=5``)
  - Common API paths (``/api/``, ``/rest/``, ``/graphql``, etc.)

The observations emitted by this module are consumed by injection scanners
(SQLi, XSS, path traversal) to know *what* to test.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

from phantomscan.http_client import RobustHTTPClient
from phantomscan.models import Observation

logger = logging.getLogger(__name__)

# ── Data types ────────────────────────────────────────────────────────────────


@dataclass
class FormField:
    """A single form input field."""
    name: str
    field_type: str = "text"       # text | password | hidden | email | select | textarea | etc.
    default_value: str = ""
    options: list[str] = field(default_factory=list)
    pattern: str = ""
    required: bool = False
    min_val: str = ""
    max_val: str = ""
    maxlength: int | None = None


def generate_form_baseline_payload(fields: list[FormField]) -> dict[str, str]:
    """Generate valid, realistic dummy values for form inputs to capture clean baselines (PR-D01)."""
    payload: dict[str, str] = {}
    for f in fields:
        if not f.name:
            continue
        ftype = f.field_type.lower()
        if ftype == "hidden":
            payload[f.name] = f.default_value
        elif f.default_value:
            payload[f.name] = f.default_value
        elif ftype == "email":
            payload[f.name] = "testuser@example.com"
        elif ftype in ("number", "range"):
            payload[f.name] = f.min_val or "1"
        elif ftype == "tel":
            payload[f.name] = "5550199283"
        elif ftype == "url":
            payload[f.name] = "https://example.com"
        elif ftype == "password":
            payload[f.name] = "P@ssw0rd123!"
        elif ftype in ("date", "datetime-local"):
            payload[f.name] = "2026-01-01"
        elif ftype == "search":
            payload[f.name] = "test"
        elif ftype == "select" and f.options:
            payload[f.name] = f.options[0]
        elif ftype in ("checkbox", "radio"):
            payload[f.name] = f.default_value or "on"
        else:
            payload[f.name] = "test"
    return payload


@dataclass
class DiscoveredForm:
    """An HTML form discovered during crawling."""
    action: str
    method: str = "GET"
    fields: list[FormField] = field(default_factory=list)

    @property
    def text_fields(self) -> list[FormField]:
        """Return fields suitable for injection testing."""
        injectable = {"text", "search", "email", "password", "tel", "url", "number", "textarea", "select", ""}
        return [f for f in self.fields if f.field_type.lower() in injectable and f.name]


@dataclass
class CrawlResult:
    """Aggregated results from a crawl session."""
    urls: list[str] = field(default_factory=list)
    forms: list[DiscoveredForm] = field(default_factory=list)
    api_endpoints: list[dict[str, Any]] = field(default_factory=list)
    parameterized_urls: list[str] = field(default_factory=list)



# ── Common API paths to probe ────────────────────────────────────────────────

_API_PATHS = [
    "/api/", "/api/v1/", "/api/v2/",
    "/api/users", "/api/products", "/api/orders",
    "/rest/", "/rest/products", "/rest/user",
    "/rest/basket", "/rest/user/login",
    "/graphql",
    "/v1/", "/v2/",
    "/swagger.json", "/openapi.json", "/api-docs",
    # Juice Shop specific
    "/api/SecurityQuestions/", "/api/Challenges/",
    "/api/Feedbacks/", "/api/Complaints/",
    "/api/Users/", "/rest/products/search?q=test",
    "/rest/user/whoami", "/rest/basket/1",
]

_COMMON_APP_PATHS = [
    # Common web application entry points & directories
    "/news", "/blog", "/articles", "/readnews", "/posts",
    "/comments", "/comment", "/feedback", "/forum", "/guestbook",
    "/search", "/find", "/query",
    "/login", "/signin", "/auth", "/signup", "/register",
    "/about", "/contact", "/help", "/profile", "/user",
    "/products", "/items", "/cart", "/catalog",
    # Common ASP.NET / IIS endpoints with seed parameters
    "/ReadNews.aspx", "/ReadNews.aspx?id=0", "/ReadNews.aspx?id=1",
    "/ReadNews.aspx?id=0&NewsAd=ads/def.html", "/ReadNews.aspx?id=1&NewsAd=ads/def.html",
    "/Comments.aspx", "/Comments.aspx?id=0", "/Comments.aspx?id=1",
    "/Search.aspx", "/Search.aspx?tfSearch=test",
    "/News.aspx", "/Articles.aspx", "/Blog.aspx",
    "/Login.aspx", "/login.aspx", "/Signup.aspx", "/signup.aspx",
    "/About.aspx", "/about.aspx", "/Contact.aspx",
    # Common PHP endpoints with seed parameters
    "/search.php", "/search.php?test=query",
    "/artists.php", "/artists.php?artist=1",
    "/listproducts.php", "/listproducts.php?cat=1",
    "/product.php", "/product.php?pic=1",
    "/showimage.php", "/showimage.php?file=./pictures/1.jpg",
    "/comment.php", "/comment.php?aid=1",
    "/guestbook.php", "/login.php", "/userinfo.php",
    "/news.php", "/read.php",
]

_DISCOVERY_PATHS = list(dict.fromkeys(_API_PATHS + _COMMON_APP_PATHS))


# ── Web Crawler ──────────────────────────────────────────────────────────────


class WebCrawler:
    """Async web crawler that discovers links, forms, and API endpoints."""

    def __init__(
        self,
        http: RobustHTTPClient,
        max_pages: int = 50,
        max_depth: int = 2,
    ) -> None:
        self.http = http
        self.max_pages = max_pages
        self.max_depth = max_depth
        self._visited: set[str] = set()
        self._visited_param_shapes: dict[tuple[str, str, tuple[str, ...]], int] = {}
        self._seen_param_shapes: dict[tuple[str, str, tuple[str, ...]], int] = {}
        self._seen_form_sigs: set[tuple[str, str, tuple[str, ...]]] = set()

    @staticmethod
    def _param_shape(url: str) -> tuple[str, str, tuple[str, ...]] | None:
        parsed = urlparse(url)
        if not parsed.query:
            return None
        keys = tuple(sorted(parse_qs(parsed.query, keep_blank_values=True).keys()))
        return (parsed.netloc.lower(), parsed.path or "/", keys)

    def _add_parameterized_url(self, result: CrawlResult, url: str) -> None:
        if "?" not in url or url in result.parameterized_urls:
            return
        shape = self._param_shape(url)
        if shape is not None:
            count = self._seen_param_shapes.get(shape, 0)
            if count >= 2:
                return
            self._seen_param_shapes[shape] = count + 1
        result.parameterized_urls.append(url)

    def _add_forms_deduped(self, result: CrawlResult, forms: list[DiscoveredForm]) -> None:
        for form in forms:
            sig = (
                form.action,
                form.method.upper(),
                tuple(sorted(f.name for f in form.fields if f.name)),
            )
            if sig not in self._seen_form_sigs:
                self._seen_form_sigs.add(sig)
                result.forms.append(form)

    async def crawl(
        self,
        base_url: str,
        seed_urls: list[str] | None = None,
    ) -> CrawlResult:
        """Crawl *base_url* and return discovered links, forms, and APIs."""
        self._visited_param_shapes.clear()
        self._seen_param_shapes.clear()
        self._seen_form_sigs.clear()
        result = CrawlResult()
        base = base_url.rstrip("/")
        parsed_base = urlparse(base)
        allowed_netloc = parsed_base.netloc.lower()

        # Phase 1: Recursive link + form discovery
        await self._crawl_page(base + "/", base, allowed_netloc, 0, result)
        if seed_urls:
            for seed in seed_urls:
                if seed and allowed_netloc in seed.lower():
                    await self._crawl_page(seed, base, allowed_netloc, 0, result)

        # Phase 2: Probe common API & web application paths
        api_results = await self._discover_api_endpoints(base)
        result.api_endpoints.extend(api_results)
        for ep in api_results:
            ep_url = ep.get("url")
            if ep_url:
                if ep_url not in result.urls:
                    result.urls.append(ep_url)
                self._add_parameterized_url(result, ep_url)
                ct = str(ep.get("content_type", "")).lower()
                norm = ep_url.split("#")[0].rstrip("/")
                if ("html" in ct or "text" in ct) and norm not in self._visited and len(self._visited) < self.max_pages:
                    await self._crawl_page(ep_url, base, allowed_netloc, 1, result)

        # Phase 3: Extract parameterized URLs
        for url in result.urls:
            if urlparse(url).query:
                self._add_parameterized_url(result, url)

        logger.info(
            "Crawl complete: %d URLs, %d forms, %d API endpoints, %d parameterized",
            len(result.urls), len(result.forms),
            len(result.api_endpoints), len(result.parameterized_urls),
        )
        return result

    async def _crawl_page(
        self,
        url: str,
        base: str,
        allowed_netloc: str,
        depth: int,
        result: CrawlResult,
    ) -> None:
        """Fetch a page and extract links and forms."""
        if depth > self.max_depth:
            return
        if len(self._visited) >= self.max_pages:
            return

        # Normalize URL for dedup and avoid crawling dozens of identical query templates
        normalized = url.split("#")[0].rstrip("/")
        if normalized in self._visited:
            return
        shape = self._param_shape(normalized)
        if shape is not None:
            shape_count = self._visited_param_shapes.get(shape, 0)
            if shape_count >= 2:
                return
            self._visited_param_shapes[shape] = shape_count + 1
        self._visited.add(normalized)

        import aiohttp as _aiohttp
        try:
            resp = await self.http.get(
                url,
                retries=1,
                timeout=_aiohttp.ClientTimeout(total=5),
            )
        except Exception as exc:
            logger.debug("Crawl fetch failed %s: %s", url, exc)
            return

        if resp.status >= 400:
            return

        content_type = resp.content_type.lower() if resp.content_type else ""
        if "html" not in content_type and "text" not in content_type:
            return

        body = resp.text()
        if url not in result.urls:
            result.urls.append(url)
        if urlparse(url).query:
            self._add_parameterized_url(result, url)

        # Extract links
        links = self._extract_links(body, url, allowed_netloc)
        for link in links:
            if link not in result.urls:
                result.urls.append(link)
            if "?" in link:
                self._add_parameterized_url(result, link)

        # Extract forms (deduplicated across regional/mirror pages)
        forms = self._extract_forms(body, url)
        self._add_forms_deduped(result, forms)
        for f in forms:
            if f.action and f.action not in result.urls:
                result.urls.append(f.action)
            if f.action and "?" in f.action:
                self._add_parameterized_url(result, f.action)

        # Recurse into discovered links
        tasks = []
        for link in links:
            if len(self._visited) >= self.max_pages or len(tasks) >= 20:
                break
            link_norm = link.split("#")[0].rstrip("/")
            if link_norm not in self._visited:
                tasks.append(
                    self._crawl_page(link, base, allowed_netloc, depth + 1, result)
                )

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _extract_links(self, body: str, current_url: str, allowed_netloc: str) -> list[str]:
        """Extract same-origin links from HTML body across <a>, <iframe>, <frame>, <form>, <area>, and <embed> tags."""
        import html
        links: list[str] = []
        tag_patterns = [
            r'<a\s[^>]*href=["\']([^"\'#][^"\']*)',
            r'<iframe\s[^>]*src=["\']([^"\'#][^"\']*)',
            r'<frame\s[^>]*src=["\']([^"\'#][^"\']*)',
            r'<form\s[^>]*action=["\']([^"\'#][^"\']*)',
            r'<area\s[^>]*href=["\']([^"\'#][^"\']*)',
            r'<embed\s[^>]*src=["\']([^"\'#][^"\']*)',
        ]
        for pattern in tag_patterns:
            for match in re.finditer(pattern, body, re.I):
                href = html.unescape(match.group(1).strip())
                if href.startswith(("javascript:", "mailto:", "tel:", "data:")):
                    continue

                full_url = urljoin(current_url, href)
                parsed = urlparse(full_url)

                # Only follow same-origin links
                if parsed.netloc.lower() != allowed_netloc:
                    continue
                # Skip non-HTTP
                if parsed.scheme not in ("http", "https"):
                    continue
                # Skip binary resources
                ext = parsed.path.rsplit(".", 1)[-1].lower() if "." in parsed.path else ""
                if ext in {"jpg", "jpeg", "png", "gif", "svg", "ico", "css", "js",
                           "woff", "woff2", "ttf", "eot", "pdf", "zip", "mp4", "mp3"}:
                    continue

                if full_url not in links:
                    links.append(full_url)

        return links

    def _extract_forms(self, body: str, page_url: str) -> list[DiscoveredForm]:
        """Extract HTML forms and their input fields."""
        import html
        forms: list[DiscoveredForm] = []

        for form_match in re.finditer(
            r"<form\s([^>]*?)>(.*?)</form>", body, re.I | re.S
        ):
            attrs = form_match.group(1)
            form_body = form_match.group(2)

            # Extract action
            action_match = re.search(r'action=["\']([^"\']*)', attrs, re.I)
            action = html.unescape(action_match.group(1).strip()) if action_match else ""
            if action:
                action = urljoin(page_url, action)
            else:
                action = page_url

            # Extract method
            method_match = re.search(r'method=["\']([^"\']*)', attrs, re.I)
            method = (method_match.group(1) if method_match else "GET").upper()

            # Extract input fields
            fields: list[FormField] = []

            # 1. Standard <input> tags
            for input_match in re.finditer(r"<input\s([^>]*?)/?>", form_body, re.I):
                input_attrs = input_match.group(1)
                name_match = re.search(r'name=["\']([^"\']*)', input_attrs, re.I)
                type_match = re.search(r'type=["\']([^"\']*)', input_attrs, re.I)
                value_match = re.search(r'value=["\']([^"\']*)', input_attrs, re.I)
                pattern_match = re.search(r'pattern=["\']([^"\']*)', input_attrs, re.I)
                min_match = re.search(r'min=["\']([^"\']*)', input_attrs, re.I)
                max_match = re.search(r'max=["\']([^"\']*)', input_attrs, re.I)
                maxlength_match = re.search(r'maxlength=["\'](\d+)["\']', input_attrs, re.I)
                required = bool(re.search(r'\brequired\b', input_attrs, re.I))

                if name_match:
                    fname = html.unescape(name_match.group(1).strip())
                    ftype = type_match.group(1).lower() if type_match else "text"
                    fvalue = html.unescape(value_match.group(1).strip()) if value_match else ""
                    if ftype in ("image", "reset", "file"):
                        continue

                    fields.append(FormField(
                        name=fname,
                        field_type=ftype,
                        default_value=fvalue or ("Submit" if ftype in ("submit", "button") else ""),
                        pattern=pattern_match.group(1) if pattern_match else "",
                        required=required,
                        min_val=min_match.group(1) if min_match else "",
                        max_val=max_match.group(1) if max_match else "",
                        maxlength=int(maxlength_match.group(1)) if maxlength_match else None,
                    ))

            # 2. <textarea> tags
            for ta_match in re.finditer(r"<textarea\s([^>]*?)>(.*?)</textarea>", form_body, re.I | re.S):
                ta_attrs = ta_match.group(1)
                ta_content = html.unescape(ta_match.group(2).strip())
                name_match = re.search(r'name=["\']([^"\']*)', ta_attrs, re.I)
                required = bool(re.search(r'\brequired\b', ta_attrs, re.I))

                if name_match:
                    fname = html.unescape(name_match.group(1).strip())
                    fields.append(FormField(
                        name=fname,
                        field_type="textarea",
                        default_value=ta_content,
                        required=required,
                    ))

            # 3. <select> tags with <option> items
            for sel_match in re.finditer(r"<select\s([^>]*?)>(.*?)</select>", form_body, re.I | re.S):
                sel_attrs = sel_match.group(1)
                sel_body = sel_match.group(2)
                name_match = re.search(r'name=["\']([^"\']*)', sel_attrs, re.I)
                required = bool(re.search(r'\brequired\b', sel_attrs, re.I))

                if name_match:
                    fname = html.unescape(name_match.group(1).strip())
                    options: list[str] = []
                    default_opt = ""
                    for opt_match in re.finditer(r"<option\s*([^>]*)>(.*?)</option>", sel_body, re.I | re.S):
                        opt_attrs = opt_match.group(1)
                        val_m = re.search(r'value=["\']([^"\']*)', opt_attrs, re.I)
                        opt_val = html.unescape(val_m.group(1).strip()) if val_m else html.unescape(opt_match.group(2).strip())
                        options.append(opt_val)
                        if "selected" in opt_attrs.lower() and not default_opt:
                            default_opt = opt_val

                    if options and not default_opt:
                        default_opt = options[0]

                    fields.append(FormField(
                        name=fname,
                        field_type="select",
                        default_value=default_opt,
                        options=options,
                        required=required,
                    ))

            if fields:
                forms.append(DiscoveredForm(
                    action=action,
                    method=method,
                    fields=fields,
                ))

                # Check for alternative button formaction overrides
                for btn_match in re.finditer(r'<button\s[^>]*formaction=["\']([^"\']+)["\']', form_body, re.I):
                    btn_action = urljoin(page_url, html.unescape(btn_match.group(1).strip()))
                    forms.append(DiscoveredForm(
                        action=btn_action,
                        method=method,
                        fields=list(fields),
                    ))

        return forms

    async def _discover_api_endpoints(self, base: str) -> list[dict[str, Any]]:
        """Probe common API paths and return those that respond with data."""
        found: list[dict[str, Any]] = []
        import aiohttp as _aiohttp

        sem = asyncio.Semaphore(15)

        async def probe(path: str) -> dict[str, Any] | None:
            url = base + path
            async with sem:
                try:
                    r = await self.http.get(
                        url,
                        retries=1,
                        timeout=_aiohttp.ClientTimeout(total=4),
                    )
                    ct = r.headers.get("content-type", "")
                    # Accept JSON, JavaScript, XML, and HTML responses with data
                    if r.status == 200 and (
                        "json" in ct or "javascript" in ct or "xml" in ct
                        or (r.status == 200 and len(r.body) > 50)
                    ):
                        return {
                            "url": url,
                            "status": r.status,
                            "content_type": ct,
                            "body_length": len(r.body),
                        }
                except Exception:
                    pass
            return None

        results = await asyncio.gather(
            *(probe(p) for p in _DISCOVERY_PATHS),
            return_exceptions=True,
        )
        for r in results:
            if isinstance(r, dict):
                found.append(r)

        return found

    def to_observations(self, result: CrawlResult, base_url: str) -> list[Observation]:
        """Convert crawl results into observations for the scan pipeline."""
        observations: list[Observation] = []

        # All discovered URLs (including parameterized)
        if result.urls:
            observations.append(
                Observation("discovered_urls", result.urls, "crawler")
            )

        # Parameterized URLs specifically (easier for injection modules)
        if result.parameterized_urls:
            observations.append(
                Observation("parameterized_urls", result.parameterized_urls, "crawler")
            )

        # Forms as serializable dicts
        if result.forms:
            form_dicts = []
            for form in result.forms:
                form_dicts.append({
                    "action": form.action,
                    "method": form.method,
                    "fields": [
                        {"name": f.name, "type": f.field_type, "value": f.default_value}
                        for f in form.fields
                    ],
                })
            observations.append(
                Observation("discovered_forms", form_dicts, "crawler")
            )

        # API endpoints
        if result.api_endpoints:
            observations.append(
                Observation("discovered_api_endpoints", result.api_endpoints, "crawler")
            )

        # Crawl summary
        observations.append(
            Observation("crawl_summary", {
                "total_urls": len(result.urls),
                "total_forms": len(result.forms),
                "total_api_endpoints": len(result.api_endpoints),
                "parameterized_urls": len(result.parameterized_urls),
            }, "crawler")
        )

        return observations


class SPACrawler:
    """Multi-layer SPA crawler combining HTTP, JS route analysis, browser crawling, and API probing."""

    def __init__(
        self,
        http: RobustHTTPClient,
        max_pages: int = 50,
        max_depth: int = 2,
        browser_engine: Any = None,
    ) -> None:
        self.http = http
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.browser_engine = browser_engine
        self._crawler = WebCrawler(http=http, max_pages=max_pages, max_depth=max_depth)

    async def crawl(
        self,
        base_url: str,
        seed_urls: list[str] | None = None,
        html_bodies: list[str] | None = None,
        **kwargs: Any,
    ) -> CrawlResult:
        """Run 4-layer crawl:
        Layer 1: Recursive HTTP link and form discovery
        Layer 2: JS route extraction from inline and linked scripts
        Layer 3: Browser crawl (Playwright / Node engine if available)
        Layer 4: Common API path probing
        """
        # Layer 1 & Layer 4: HTTP crawl + API probing
        result = await self._crawler.crawl(base_url, seed_urls)
        base = base_url.rstrip("/")

        # Layer 2: JavaScript Route Extraction
        try:
            from phantomscan.js_analyzer import JSRouteExtractor
            js_extractor = JSRouteExtractor(http=self.http)

            bodies = list(html_bodies or [])
            if not bodies:
                try:
                    resp = await self.http.get(base_url, retries=1)
                    if resp.status == 200:
                        bodies.append(resp.text())
                except Exception:
                    pass

            for body in bodies:
                discovered_urls, _, _ = await js_extractor.analyze(base, html_body=body)
                for u in discovered_urls:
                    if u not in result.urls:
                        result.urls.append(u)
                        parsed = urlparse(u)
                        if parsed.query and u not in result.parameterized_urls:
                            result.parameterized_urls.append(u)
        except Exception as exc:
            logger.debug("SPACrawler Layer 2 (JS extraction) error: %s", exc)

        # Layer 3: Headless Browser Crawl (if engine available)
        if self.browser_engine is not None:
            try:
                if hasattr(self.browser_engine, "crawl"):
                    browser_res = await self.browser_engine.crawl(base_url)
                    if isinstance(browser_res, dict):
                        b_urls = browser_res.get("urls", [])
                        for bu in b_urls:
                            if bu not in result.urls:
                                result.urls.append(bu)
                                if "?" in bu and bu not in result.parameterized_urls:
                                    result.parameterized_urls.append(bu)
            except Exception as exc:
                logger.debug("SPACrawler Layer 3 (Browser crawl) error: %s", exc)

        return result

    def to_observations(self, result: CrawlResult, base_url: str) -> list[Observation]:
        """Convert crawl results into observations for the scan pipeline."""
        return self._crawler.to_observations(result, base_url)

