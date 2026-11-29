"""Production-grade async HTTP client with retry, timeout, and protocol fallback."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Optional

import aiohttp

import dns.asyncresolver
import dns.exception

logger = logging.getLogger(__name__)


# ── Data types ────────────────────────────────────────────────────────────────


@dataclass
class HTTPResult:
    """All relevant data from a single HTTP response."""

    url: str
    status: int
    headers: dict[str, str]
    cookies: dict[str, str]
    body: bytes
    raw_set_cookies: list[str]          # all Set-Cookie header values
    redirect_chain: list[str]
    response_time_ms: int
    content_type: str
    duration_ms: float = 0.0
    request_count: int = 0

    def __post_init__(self) -> None:
        if self.duration_ms == 0.0 and self.response_time_ms:
            self.duration_ms = float(self.response_time_ms)

    def text(self, encoding: str = "utf-8") -> str:
        """Decode body to text."""
        return self.body.decode(encoding, errors="ignore")

    def get(self, key: str, default: Any = None) -> Any:
        """Dictionary-compatible getter to prevent crashes in callers expecting dict."""
        return getattr(self, key, default)

    def __getitem__(self, key: str) -> Any:
        """Dictionary-compatible subscription."""
        try:
            return getattr(self, key)
        except AttributeError:
            raise KeyError(key)


class ScanError(Exception):
    """Raised when a scan operation fails irrecoverably."""


class ScanHTTPError(ScanError):
    """Raised when an HTTP operation fails irrecoverably after retries."""


class ScanTimeout(ScanError):
    """Raised when a scan operation times out."""


class ScopeViolationError(ScanError):
    """Raised when an HTTP request or redirect violates declared scan scope or SSRF protection (SEC-S01, SEC-S02)."""


# ── Timeout configuration ─────────────────────────────────────────────────────


class TimeoutConfig:
    """Per-operation timeout constants (seconds)."""

    HTTP_REQUEST: int = 15
    HTTP_CONNECT: int = 8
    PORT_SCAN: int = 5
    SSL_HANDSHAKE: int = 12
    DNS_RESOLUTION: int = 5
    WHOIS: int = 15
    CRTSH: int = 30
    NVD_API: int = 15
    IP_API: int = 8
    BROWSER_NAV: int = 30
    SUBPROCESS_GO: int = 120
    SUBPROCESS_RUST: int = 30
    OOB_WAIT: int = 15
    FULL_SCAN: int = 600


# ── DNS Cache ─────────────────────────────────────────────────────────────────


@dataclass
class CacheEntry:
    value: list[str]
    expires_at: float

    def is_expired(self) -> bool:
        return time.time() > self.expires_at


class DNSCache:
    """Shared in-memory DNS cache across scan modules to eliminate duplicate lookups."""

    def __init__(self, ttl: int = 300, nameservers: list[str] | None = None) -> None:
        self._cache: dict[str, CacheEntry] = {}
        self._ttl = ttl
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.nameservers = nameservers or ["8.8.8.8", "1.1.1.1", "9.9.9.9"]

    async def resolve(
        self,
        hostname: str,
        record_type: str = "A",
        timeout: float = 5.0,
    ) -> list[str]:
        clean_name = hostname.lower().strip().rstrip(".")
        rtype = record_type.upper().strip()
        key = f"{clean_name}:{rtype}"
        entry = self._cache.get(key)
        if entry and not entry.is_expired():
            return list(entry.value)

        try:
            answers = await asyncio.wait_for(
                self._resolver.resolve(clean_name, rtype),
                timeout=timeout,
            )
            if rtype == "MX":
                result = [f"{r.preference} {str(r.exchange).rstrip('.')}" for r in answers]
            elif rtype == "TXT":
                result = []
                for rdata in answers:
                    joined = "".join(
                        s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                        for s in rdata.strings
                    )
                    result.append(joined)
            else:
                result = [str(r).rstrip(".") for r in answers]
        except Exception:
            result = []

        self._cache[key] = CacheEntry(
            value=result,
            expires_at=time.time() + self._ttl,
        )
        return list(result)

    _instance: Optional[DNSCache] = None

    @classmethod
    def get_instance(cls) -> DNSCache:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def put(self, hostname: str, ips: list[str], ttl_seconds: int = 300, record_type: str = "A") -> None:
        clean_name = hostname.lower().strip().rstrip(".")
        rtype = record_type.upper().strip()
        key = f"{clean_name}:{rtype}"
        self._cache[key] = CacheEntry(value=list(ips), expires_at=time.time() + ttl_seconds)

    def get(self, hostname: str, record_type: str = "A") -> list[str] | None:
        clean_name = hostname.lower().strip().rstrip(".")
        rtype = record_type.upper().strip()
        key = f"{clean_name}:{rtype}"
        entry = self._cache.get(key)
        if entry and not entry.is_expired():
            return list(entry.value)
        return None

    def clear(self) -> None:
        self._cache.clear()


# Determine whether brotli decompression is available in this Python runtime
try:
    import brotli  # type: ignore # noqa: F401
    _HAS_BROTLI = True
except ImportError:
    try:
        import brotlicffi  # type: ignore # noqa: F401
        _HAS_BROTLI = True
    except ImportError:
        _HAS_BROTLI = False

_DEFAULT_ACCEPT_ENCODING = "gzip, deflate, br" if _HAS_BROTLI else "gzip, deflate"


# ── Robust HTTP client ────────────────────────────────────────────────────────


class RobustHTTPClient:
    """Async HTTP client with retry, exponential backoff, connection pooling, and centralized scope enforcement.

    Must be used as an async context manager or via :func:`http_client`.
    """

    _DEFAULT_HEADERS: dict[str, str] = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": _DEFAULT_ACCEPT_ENCODING,
        "Connection": "keep-alive",
    }

    def __init__(
        self,
        scope_policy: Any | None = None,
        proxy: str | None = None,
        timeout_seconds: float = 10.0,
        config: Any | None = None,
        max_requests_per_second: int = 50,
        max_response_size_mb: int = 10,
        default_headers: dict[str, str] | None = None,
        default_cookies: dict[str, str] | None = None,
    ) -> None:
        if config is not None:
            max_requests_per_second = getattr(config, "max_requests_per_second", max_requests_per_second)
            max_response_size_mb = getattr(config, "max_response_size_mb", max_response_size_mb)
            proxy = getattr(config, "proxy", proxy)
            scope_policy = getattr(config, "scope_policy", scope_policy)
            timeout_seconds = getattr(config, "timeout_seconds", timeout_seconds)

        self.session: aiohttp.ClientSession | None = None
        self.proxy: str | None = proxy
        self._timeout = aiohttp.ClientTimeout(
            total=timeout_seconds,
            connect=min(5.0, timeout_seconds),
            sock_read=timeout_seconds,
        )
        self._connector: aiohttp.TCPConnector | None = None
        self.scope_policy = scope_policy
        self._rate_limiter = asyncio.Semaphore(max(1, int(max_requests_per_second)))
        self._request_count = 0
        self._response_size_limit = max(1, int(max_response_size_mb)) * 1024 * 1024
        self._auth_headers: dict[str, str] = dict(default_headers or {})
        self._auth_cookies: dict[str, str] = dict(default_cookies or {})

    def set_auth_context(
        self,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> None:
        """Configure default authentication headers and cookies injected into requests."""
        if headers is not None:
            self._auth_headers = {str(k): str(v) for k, v in headers.items() if v}
        if cookies is not None:
            self._auth_cookies = {str(k): str(v) for k, v in cookies.items() if v}

    async def start(self) -> None:
        """Create the underlying aiohttp session and connector."""
        connector_kwargs: dict[str, Any] = {
            "limit": 100,
            "limit_per_host": 30,
            "ttl_dns_cache": 300,
            "ssl": False,
            "force_close": False,
            "resolver": aiohttp.ThreadedResolver(),
        }
        try:
            self._connector = aiohttp.TCPConnector(happy_eyeballs_delay=0.25, **connector_kwargs)
        except TypeError:
            self._connector = aiohttp.TCPConnector(**connector_kwargs)
        self.session = aiohttp.ClientSession(
            connector=self._connector,
            headers=self._DEFAULT_HEADERS,
            trust_env=True,
        )

    async def close(self) -> None:
        """Close the session and connector."""
        if self.session and not self.session.closed:
            await self.session.close()
            self.session = None
        if self._connector and not self._connector.closed:
            await self._connector.close()
            self._connector = None

    def _check_scope(self, url: str) -> None:
        """Validate target against scope policy before sending network traffic."""
        if self.scope_policy is not None:
            allowed, reason = self.scope_policy.validate_target(url)
            if not allowed:
                logger.warning("Central scope rejected request to %s: %s", url, reason)
                raise ScopeViolationError(f"Scope violation: {reason} ({url})")

    def _check_redirect_scope(self, response: aiohttp.ClientResponse) -> None:
        """Enforce scope and private IP protection across HTTP redirect chains (SEC-S03)."""
        if self.scope_policy is not None and response.history:
            for hop in response.history:
                hop_url = str(hop.url)
                allowed, reason = self.scope_policy.validate_target(hop_url)
                if not allowed:
                    logger.warning("Redirect scope violation at hop %s: %s", hop_url, reason)
                    raise ScopeViolationError(f"Redirect hop scope violation: {reason} ({hop_url})")
            final_url = str(response.url)
            allowed, reason = self.scope_policy.validate_target(final_url)
            if not allowed:
                logger.warning("Redirect final destination scope violation at %s: %s", final_url, reason)
                raise ScopeViolationError(f"Redirect final destination scope violation: {reason} ({final_url})")

    async def _read_limited(self, response: aiohttp.ClientResponse) -> bytes:
        """Read HTTP response body enforcing maximum response size limit."""
        if hasattr(response, "content") and hasattr(response.content, "iter_chunked"):
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.content.iter_chunked(8192):
                total += len(chunk)
                if total > self._response_size_limit:
                    logger.warning(
                        "response.truncated url=%s limit_mb=%d",
                        str(response.url),
                        self._response_size_limit // 1024 // 1024,
                    )
                    break
                chunks.append(chunk)
            return b"".join(chunks)

        body = await response.read()
        if len(body) > self._response_size_limit:
            logger.warning(
                "response.truncated url=%s limit_mb=%d",
                str(response.url),
                self._response_size_limit // 1024 // 1024,
            )
            return body[: self._response_size_limit]
        return body

    async def request(
        self,
        method: str,
        url: str,
        retries: int = 1,
        allow_redirects: bool = True,
        timeout: aiohttp.ClientTimeout | None = None,
        **kwargs: Any,
    ) -> HTTPResult:
        """Send an HTTP request with method, retry, backoff, and scope enforcement."""
        if self.session is None or self.session.closed:
            await self.start()

        # Central scope verification before sending traffic (SEC-S01, SEC-S02)
        self._check_scope(url)

        if isinstance(timeout, (int, float)):
            effective_timeout = aiohttp.ClientTimeout(total=float(timeout))
        else:
            effective_timeout = timeout or self._timeout

        # Normalize extra_headers if passed by callers and merge default auth context
        caller_extra = kwargs.pop("extra_headers", None)
        merged_headers: dict[str, str] = dict(self._auth_headers)
        if isinstance(kwargs.get("headers"), dict):
            merged_headers.update(kwargs["headers"])
        if isinstance(caller_extra, dict):
            merged_headers.update(caller_extra)
        if merged_headers:
            kwargs["headers"] = merged_headers

        if self._auth_cookies:
            merged_cookies: dict[str, str] = dict(self._auth_cookies)
            if isinstance(kwargs.get("cookies"), dict):
                merged_cookies.update(kwargs["cookies"])
            kwargs["cookies"] = merged_cookies

        req_proxy = kwargs.pop("proxy", self.proxy)
        max_attempts = max(1, int(retries))
        last_exc: Exception = RuntimeError("no attempts were made")

        for attempt in range(max_attempts):
            try:
                async with self._rate_limiter:
                    self._request_count += 1
                    t0 = time.perf_counter()
                    async with self.session.request(
                        method,
                        url,
                        timeout=effective_timeout,
                        allow_redirects=allow_redirects,
                        max_redirects=10,
                        ssl=False,
                        proxy=req_proxy,
                        **kwargs,
                    ) as response:
                        # Validate redirect hops against scope policy (SEC-S03)
                        self._check_redirect_scope(response)

                        body = await self._read_limited(response)
                        elapsed_ms = int((time.perf_counter() - t0) * 1000)
                        raw_set_cookies = response.headers.getall("Set-Cookie", [])
                        return HTTPResult(
                            url=str(response.url),
                            status=response.status,
                            headers={k.lower(): v for k, v in response.headers.items()},
                            cookies={k: v.value for k, v in response.cookies.items()},
                            body=body[: self._response_size_limit],
                            raw_set_cookies=raw_set_cookies,
                            redirect_chain=[str(r.url) for r in response.history],
                            response_time_ms=elapsed_ms,
                            content_type=response.content_type or "",
                            duration_ms=float(elapsed_ms),
                            request_count=self._request_count,
                        )
            except ScopeViolationError:
                raise
            except asyncio.TimeoutError as exc:
                last_exc = exc
                logger.warning("Timeout on %s %s (attempt %d/%d)", method, url, attempt + 1, max_attempts)
            except aiohttp.ClientError as exc:
                last_exc = exc
                logger.warning("HTTP error on %s %s: %s", method, url, exc)

            if attempt < max_attempts - 1:
                await asyncio.sleep(min(8.0, (2 ** attempt) * 0.5))

        raise last_exc

    async def get(
        self,
        url: str,
        retries: int = 1,
        allow_redirects: bool = True,
        timeout: aiohttp.ClientTimeout | None = None,
        **kwargs: Any,
    ) -> HTTPResult:
        """GET *url* with retry, exponential backoff, and scope enforcement."""
        return await self.request(
            "GET",
            url,
            retries=retries,
            allow_redirects=allow_redirects,
            timeout=timeout,
            **kwargs,
        )

    async def try_both_protocols(
        self, host: str, timeout: aiohttp.ClientTimeout | None = None
    ) -> HTTPResult:
        """Try HTTPS first, then HTTP; raise :class:`ScanError` if both fail."""
        clean_host = host.strip()
        if "://" in clean_host:
            from urllib.parse import urlparse
            parsed = urlparse(clean_host)
            clean_host = parsed.netloc or parsed.path
        clean_host = clean_host.rstrip("/")

        last_exc: Exception = ScanError(f"Cannot reach {clean_host}")
        # Allow enough connect/handshake headroom for TLS CDNs before falling back to cleartext HTTP
        for scheme in ("https", "http"):
            conn_timeout = 5.0 if scheme == "https" else 10.0
            total_timeout = 12.0 if scheme == "https" else 20.0
            cur_timeout = timeout or aiohttp.ClientTimeout(total=total_timeout, connect=conn_timeout, sock_read=15.0)
            try:
                return await self.get(
                    f"{scheme}://{clean_host}",
                    timeout=cur_timeout,
                    retries=2,
                )
            except Exception as exc:
                logger.info("Protocol %s://%s failed: %s (trying next protocol)", scheme, clean_host, exc)
                last_exc = exc
        raise ScanError(f"Cannot reach {clean_host} over HTTPS or HTTP: {last_exc}") from last_exc

    async def post(self, url: str, **kwargs: Any) -> HTTPResult:
        """POST *url* with retry."""
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> HTTPResult:
        """PUT *url* with retry."""
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> HTTPResult:
        """DELETE *url* with retry."""
        return await self.request("DELETE", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> HTTPResult:
        """PATCH *url* with retry."""
        return await self.request("PATCH", url, **kwargs)

    async def send_raw(
        self,
        host: str,
        payload: bytes | str,
        port: int = 80,
        timeout: float = 10.0,
    ) -> HTTPResult:
        """Send a raw TCP payload and return the response.

        Used for HTTP request smuggling detection where precise byte-level
        control over the wire format is required.
        """
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload

        def _blocking() -> tuple[bytes, float]:
            import re as _re
            import socket as _socket
            t0 = time.perf_counter()
            chunks: list[bytes] = []
            buf = b""
            with _socket.create_connection((host, port), timeout=timeout) as sock:
                sock.sendall(raw)
                sock.settimeout(timeout)
                try:
                    while len(buf) < 256_000:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        buf += chunk
                        hdr_end = buf.find(b"\r\n\r\n")
                        if hdr_end != -1:
                            hdr_raw = buf[:hdr_end].decode("latin-1", errors="ignore")
                            body_part = buf[hdr_end + 4:]
                            status_line = hdr_raw.split("\r\n", 1)[0]
                            m_st = _re.match(r"HTTP/\S+\s+(\d{3})", status_line)
                            st_code = int(m_st.group(1)) if m_st else 0
                            if st_code in (204, 304):
                                break
                            m_cl = _re.search(r"(?im)^content-length:\s*(\d+)", hdr_raw)
                            if m_cl and len(body_part) >= int(m_cl.group(1)):
                                break
                            if _re.search(r"(?im)^transfer-encoding:\s*chunked", hdr_raw) and (
                                body_part.endswith(b"\r\n0\r\n\r\n") or body_part == b"0\r\n\r\n"
                            ):
                                break
                except (_socket.timeout, TimeoutError):
                    pass
            elapsed = time.perf_counter() - t0
            return b"".join(chunks), elapsed

        response_bytes, elapsed = await asyncio.to_thread(_blocking)
        elapsed_ms = int(elapsed * 1000)
        text = response_bytes.decode("utf-8", errors="ignore")

        # Parse status and headers from the raw HTTP response
        status = 0
        resp_headers: dict[str, str] = {}
        resp_body = response_bytes
        if "\r\n\r\n" in text:
            head_txt, _ = text.split("\r\n\r\n", 1)
            head_lines = head_txt.split("\r\n")
            if head_lines and head_lines[0].startswith("HTTP/"):
                parts = head_lines[0].split(" ", 2)
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            for hline in head_lines[1:]:
                if ":" in hline:
                    hk, hv = hline.split(":", 1)
                    resp_headers[hk.strip().lower()] = hv.strip()
            _, resp_body = response_bytes.split(b"\r\n\r\n", 1)
        elif text.startswith("HTTP/"):
            parts = text.split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])

        return HTTPResult(
            url=f"raw://{host}:{port}",
            status=status,
            headers=resp_headers,
            cookies={},
            body=resp_body[:100_000],
            raw_set_cookies=[],
            redirect_chain=[],
            response_time_ms=elapsed_ms,
            content_type=resp_headers.get("content-type", ""),
        )


# ── Context manager ───────────────────────────────────────────────────────────


@asynccontextmanager
async def http_client(
    scope_policy: Any | None = None,
    proxy: str | None = None,
    timeout_seconds: float = 10.0,
) -> AsyncIterator[RobustHTTPClient]:
    """Yield a ready :class:`RobustHTTPClient` and close it on exit."""
    client = RobustHTTPClient(
        scope_policy=scope_policy,
        proxy=proxy,
        timeout_seconds=timeout_seconds,
    )
    await client.start()
    try:
        yield client
    finally:
        await client.close()


# ── Retry helper ──────────────────────────────────────────────────────────────


async def with_retry(
    func: Any,
    *args: Any,
    max_retries: int = 3,
    base_delay: float = 1.0,
    exceptions: tuple[type[Exception], ...] = (Exception,),
    **kwargs: Any,
) -> Any:
    """Call *func* with exponential backoff on failure.

    Args:
        func: Async callable to invoke.
        *args: Positional arguments forwarded to *func*.
        max_retries: Total number of attempts.
        base_delay: Starting delay in seconds; doubles each attempt.
        exceptions: Exception types that trigger a retry.
        **kwargs: Keyword arguments forwarded to *func*.

    Returns:
        Whatever *func* returns on success.

    Raises:
        The last exception after all attempts are exhausted.
    """
    name = getattr(func, "__name__", repr(func))
    last_exc: Exception = RuntimeError("no attempts were made")
    for attempt in range(max_retries):
        try:
            return await func(*args, **kwargs)
        except exceptions as exc:
            last_exc = exc
            if attempt == max_retries - 1:
                logger.error("All %d retries failed for %s: %s", max_retries, name, exc)
                raise
            delay = base_delay * (2**attempt)
            logger.warning(
                "Attempt %d/%d failed for %s: %s — retrying in %.1fs",
                attempt + 1, max_retries, name, exc, delay,
            )
            await asyncio.sleep(delay)
    raise last_exc


# ── Timeout manager ───────────────────────────────────────────────────────────


class ScanTimeoutManager:
    """Per-operation async timeout enforcer using :func:`asyncio.timeout`."""

    TIMEOUTS: dict[str, int] = {
        "http_request":    10,
        "port_scan_total": 120,
        "ssl_inspect":     15,
        "dns_resolve":     5,
        "whois_lookup":    15,
        "crtsh_query":     30,
        "ip_intel":        10,
        "browser_engine":  45,
        "full_scan":       600,
    }

    @asynccontextmanager
    async def timeout(self, operation: str) -> AsyncIterator[None]:
        """Yield inside a hard timeout for *operation*.

        Raises:
            :class:`ScanTimeout` when the deadline expires.
        """
        seconds = self.TIMEOUTS.get(operation, 30)
        try:
            async with asyncio.timeout(seconds):
                yield
        except TimeoutError as exc:
            logger.warning("Operation '%s' timed out after %ds", operation, seconds)
            raise ScanTimeout(f"{operation} timed out after {seconds}s") from exc


#: Module-level singleton timeout manager.
timeout_manager = ScanTimeoutManager()

#: Canonical alias for the hardened scanner HTTP client
PhantomHTTPClient = RobustHTTPClient

__all__ = [
    "HTTPResult",
    "ScanError",
    "ScanHTTPError",
    "ScanTimeout",
    "ScopeViolationError",
    "TimeoutConfig",
    "CacheEntry",
    "DNSCache",
    "RobustHTTPClient",
    "PhantomHTTPClient",
    "http_client",
    "with_retry",
    "ScanTimeoutManager",
    "timeout_manager",
]
