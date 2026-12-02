"""Safe reconnaissance modules.

Provides:
  - DNS resolution and record collection (via dnspython async resolver)
  - WHOIS/RDAP lookups
  - Subdomain enumeration (crt.sh CT logs + DNS brute-force + common names)
  - HTTP header fetching with robust aiohttp client
  - Deep web analysis (sensitive paths, CORS, disclosures, cookie flags)
  - Technology fingerprinting
"""

from __future__ import annotations

import aiohttp as _aiohttp
import asyncio
import json
import logging
import re
import socket
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import dns.asyncresolver
import dns.exception
import dns.resolver

from .http_client import HTTPResult, RobustHTTPClient, ScanError, http_client
from .models import Finding, Observation
from .scope import Target, root_domain

logger = logging.getLogger(__name__)

# ── DNS helpers ───────────────────────────────────────────────────────────────

_PUBLIC_DNS = ["8.8.8.8", "1.1.1.1"]


def _make_resolver() -> dns.asyncresolver.Resolver:
    """Return an async resolver using public nameservers."""
    r = dns.asyncresolver.Resolver()
    r.nameservers = _PUBLIC_DNS
    return r


# ── Subdomain brute-force wordlist ─────────────────────────────────────────────

_BRUTE_WORDLIST = [
    "www", "mail", "api", "app", "admin", "portal", "dev", "staging",
    "test", "blog", "shop", "cdn", "static", "assets", "login", "vpn",
    "support", "docs", "status", "m", "mobile", "beta", "alpha", "v1",
    "v2", "old", "new", "demo", "preview", "uat", "qa", "prod", "web",
    "smtp", "pop", "imap", "ftp", "sftp", "ssh", "ns1", "ns2", "mx",
    "mx1", "mx2", "email", "webmail", "cpanel", "whm", "git", "gitlab",
    "github", "jenkins", "ci", "cd", "jira", "confluence", "bitbucket",
    "media", "images", "files", "downloads", "uploads", "dashboard",
    "manage", "panel", "internal", "intranet", "corp", "secure",
    "auth", "sso", "oauth", "id", "account", "accounts", "my", "search",
    "api2", "backend", "frontend", "services", "gateway", "proxy",
    "monitor", "metrics", "grafana", "kibana", "elastic", "redis",
    "db", "database", "mysql", "postgres", "mongo", "data", "backup",
    "remote", "rdp", "cloud", "s3", "storage", "assets2", "img",
]

_INTERESTING_KEYWORDS = frozenset({
    "admin", "login", "portal", "dev", "staging", "test", "api", "internal",
    "vpn", "remote", "dashboard", "manage", "panel", "jenkins", "gitlab",
    "jira", "backup", "db", "database", "redis", "elastic", "kibana",
    "grafana", "uat", "prod", "secure", "auth", "sso",
})

_SENSITIVE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/.env.local",
    "/.env.production",
    "/config.php",
    "/wp-config.php",
    "/phpinfo.php",
    "/.htaccess",
    "/robots.txt",
    "/sitemap.xml",
    "/.DS_Store",
    "/backup.zip",
    "/admin/",
    "/phpmyadmin/",
    "/server-status",
    "/web.config",
    "/crossdomain.xml",
    "/elmah.axd",
    "/trace.axd",
    "/.well-known/security.txt",
]

# Paths whose HTTP 200 is expected / not a risk finding (e.g., robots.txt is public)
_EXPECTED_PUBLIC = {"robots.txt", "sitemap.xml", ".well-known/security.txt", "crossdomain.xml"}


# ── DNS resolution ─────────────────────────────────────────────────────────────


async def resolve_target(
    target: Target,
    logger: logging.Logger | None = None,
) -> list[Observation]:
    """Resolve a domain target using the dnspython async resolver."""
    log = logger or logging.getLogger(__name__)
    if target.target_type not in {"domain", "ip"}:
        return [Observation("target_type", target.target_type, "scope")]
    if target.is_local or target.target_type == "ip":
        resolved_ip = "127.0.0.1" if target.host == "localhost" else target.host
        return [Observation("ip", resolved_ip, "input"), Observation("resolved_ips", [resolved_ip], "resolver")]

    resolver = _make_resolver()
    try:
        answers = await resolver.resolve(target.host, "A", lifetime=5.0)
        ips = sorted(str(r) for r in answers)
    except dns.resolver.NXDOMAIN:
        log.warning("DNS: NXDOMAIN for %s", target.host)
        return [Observation("dns_error", f"NXDOMAIN: {target.host}", "resolver")]
    except dns.exception.DNSException as exc:
        log.warning("DNS resolution failed for %s: %s", target.host, exc)
        return [Observation("dns_error", str(exc), "resolver")]
    except OSError as exc:
        log.warning("DNS OS error for %s: %s", target.host, exc)
        return [Observation("dns_error", str(exc), "resolver")]

    log.info("Resolved %s -> %s", target.host, ips)
    return [Observation("resolved_ips", ips, "resolver")]


async def collect_dns_records(
    target: Target,
    logger: logging.Logger | None = None,
) -> list[Observation]:
    """Collect A, AAAA, MX, NS, TXT, and CNAME records via dnspython."""
    log = logger or logging.getLogger(__name__)
    if target.is_local:
        ip = "127.0.0.1" if target.host == "localhost" else target.host
        return [Observation("dns_records", {"A": [ip], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "resolver")]
    if target.target_type == "ip":
        # PTR reverse lookup
        try:
            ptr = await asyncio.to_thread(socket.gethostbyaddr, target.host)
            return [Observation("dns_records", {"PTR": [ptr[0]]}, "resolver")]
        except (socket.herror, socket.gaierror):
            return [Observation("dns_records", {"PTR": []}, "resolver")]
    if target.target_type != "domain":
        return [Observation("dns_records", {}, "resolver")]

    resolver = _make_resolver()
    records: dict[str, list[str]] = {
        "A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": [], "SOA": [], "CAA": [], "PTR": [],
    }

    async def _query(rtype: str) -> list[str]:
        try:
            answers = await resolver.resolve(target.host, rtype, lifetime=5.0)
            if rtype == "MX":
                return [f"{r.preference} {str(r.exchange).rstrip('.')}" for r in answers]
            if rtype == "TXT":
                out = []
                for rdata in answers:
                    joined = "".join(
                        s.decode("utf-8", errors="replace") if isinstance(s, bytes) else s
                        for s in rdata.strings
                    )
                    out.append(joined)
                return out
            if rtype == "SOA":
                return [f"{str(r.mname).rstrip('.')} {str(r.rname).rstrip('.')} {r.serial}" for r in answers]
            if rtype == "CAA":
                out = []
                for r in answers:
                    tag = r.tag.decode("utf-8", errors="replace") if isinstance(r.tag, bytes) else str(r.tag)
                    val = r.value.decode("utf-8", errors="replace") if isinstance(r.value, bytes) else str(r.value)
                    out.append(f"{r.flags} {tag} \"{val}\"")
                return out
            return [str(r).rstrip(".") for r in answers]
        except dns.exception.DNSException:
            return []
        except Exception:
            return []

    results = await asyncio.gather(
        _query("A"), _query("AAAA"), _query("MX"),
        _query("NS"), _query("TXT"), _query("CNAME"),
        _query("SOA"), _query("CAA"), _query("PTR"),
        return_exceptions=True,
    )
    for rtype, result in zip(("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "PTR"), results):
        if isinstance(result, list):
            records[rtype] = result

    # Cache resolved A records in DNSCache
    if records["A"]:
        try:
            from .http_client import DNSCache
            DNSCache.get_instance().put(target.host, records["A"])
        except Exception:
            pass

    log.info("DNS records for %s: %s", target.host, {k: len(v) for k, v in records.items()})
    return [Observation("dns_records", records, "resolver")]


# ── WHOIS / RDAP ──────────────────────────────────────────────────────────────


async def lookup_whois(
    target: Target,
    timeout: float = 15.0,
    logger: logging.Logger | None = None,
    returns_tuple: bool = False,
) -> list[Observation] | tuple[list[Observation], list[Finding]]:
    """Fetch lightweight RDAP/WHOIS-style ownership information.

    If returns_tuple is True, returns (observations, findings).
    Otherwise returns observations list for backwards compatibility.
    """
    log = logger or logging.getLogger(__name__)
    findings: list[Finding] = []
    if target.is_local:
        obs = [Observation("whois_info", {"status": "skipped", "reason": "Local / private address", "queried": target.host}, "rdap")]
        return (obs, findings) if returns_tuple else obs
    if target.target_type == "cidr":
        obs = [Observation("whois_info", {"status": "skipped", "reason": "CIDR summary not queried"}, "rdap")]
        return (obs, findings) if returns_tuple else obs
    endpoint = "ip" if target.target_type == "ip" else "domain"
    lookup_name = target.host if target.target_type == "ip" else root_domain(target.host)
    url = f"https://rdap.org/{endpoint}/{lookup_name}"

    def fetch() -> dict[str, Any]:
        request = Request(url, headers={"User-Agent": "PhantomScan/2.0 authorized-security-assessment"})
        with urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read(200_000).decode("utf-8", errors="replace"))
        nameservers = [item.get("ldhName") for item in payload.get("nameservers", []) if item.get("ldhName")]
        events = {item.get("eventAction", "event"): item.get("eventDate") for item in payload.get("events", [])}
        entities = [item.get("handle") or item.get("fn") for item in payload.get("entities", [])]
        return {
            "status": "ok",
            "handle": payload.get("handle"),
            "name": payload.get("name") or payload.get("ldhName") or lookup_name,
            "queried": lookup_name,
            "original_target": target.host,
            "registrar": _registrar_name(payload),
            "events": events,
            "nameservers": nameservers,
            "entities": [e for e in entities if e],
            "source": url,
        }

    try:
        info = await asyncio.to_thread(fetch)
    except HTTPError as exc:
        log.warning("WHOIS/RDAP HTTP %s for %s", exc.code, lookup_name)
        info = {
            "status": "unavailable",
            "reason": f"RDAP HTTP {exc.code}: {exc.reason}",
            "queried": lookup_name,
            "original_target": target.host,
            "source": url,
        }
    except (OSError, TimeoutError, ValueError, json.JSONDecodeError, URLError) as exc:
        log.warning("WHOIS/RDAP unavailable for %s: %s", lookup_name, exc)
        info = {
            "status": "unavailable",
            "reason": str(exc),
            "queried": lookup_name,
            "original_target": target.host,
            "source": url,
        }

    # Domain expiry calculation and findings
    events = info.get("events", {})
    if isinstance(events, dict):
        exp_date_str = (
            events.get("expiration")
            or events.get("registration expiration")
            or events.get("expire")
        )
        if exp_date_str:
            try:
                exp_date = None
                try:
                    clean_str = str(exp_date_str).replace("Z", "+00:00")
                    exp_date = datetime.fromisoformat(clean_str)
                except Exception:
                    exp_date = parsedate_to_datetime(str(exp_date_str))
                if exp_date.tzinfo is None:
                    exp_date = exp_date.replace(tzinfo=timezone.utc)
                days_left = (exp_date - datetime.now(timezone.utc)).days
                info["days_until_expiration"] = days_left
                if days_left < 30:
                    findings.append(
                        Finding(
                            id="DOMAIN-EXPIRING-SOON-30",
                            title="Domain Registration Expiring in < 30 Days",
                            severity="high",
                            confidence="high",
                            category="recon",
                            target=target.host,
                            evidence=f"Domain {lookup_name} expires on {exp_date_str} ({days_left} days remaining).",
                            recommendation="Renew domain registration immediately to prevent domain hijacking or service interruption.",
                            verification_method="external_verification",
                        )
                    )
                elif days_left < 90:
                    findings.append(
                        Finding(
                            id="DOMAIN-EXPIRING-SOON-90",
                            title="Domain Registration Expiring in < 90 Days",
                            severity="medium",
                            confidence="high",
                            category="recon",
                            target=target.host,
                            evidence=f"Domain {lookup_name} expires on {exp_date_str} ({days_left} days remaining).",
                            recommendation="Plan domain registration renewal in the next quarter.",
                            verification_method="external_verification",
                        )
                    )
            except Exception as exc:
                log.debug("Failed to calculate domain expiry for %s: %s", lookup_name, exc)

    observations = [Observation("whois_info", info, "rdap")]
    return (observations, findings) if returns_tuple else observations


def whois_lookup_name(target: Target) -> str:
    """Return the name that would be queried in RDAP/WHOIS for *target*.

    For domain targets this is the eTLD+1 root domain.
    For IP targets this is the IP address itself.

    This function exists for backward compatibility with existing tests and
    callers that need to predict the lookup key without running the full query.
    """
    if target.target_type == "ip":
        return target.host
    return root_domain(target.host)


def _registrar_name(payload: dict[str, Any]) -> str:
    for entity in payload.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", [])
            if len(vcard) > 1:
                for row in vcard[1]:
                    if row and row[0] == "fn":
                        return str(row[3])
            return str(entity.get("handle", ""))
    return ""


# ── Subdomain enumeration ──────────────────────────────────────────────────────


async def enumerate_subdomains(
    target: Target,
    logger: logging.Logger | None = None,
) -> list[Observation]:
    """Three-layer subdomain enumeration.

    Layers:
        1. Certificate Transparency logs via crt.sh
        2. DNS brute-force from built-in wordlist (dnspython async)
        3. Common names quick-check

    Each discovered host is resolved and HTTP-probed to confirm liveness.
    """
    log = logger or logging.getLogger(__name__)
    if target.is_local or target.target_type != "domain":
        return [Observation("subdomains", [], "subdomain-enum")]

    base_domain = root_domain(target.host)
    all_names: set[str] = set()

    # Layer 1: crt.sh Certificate Transparency ────────────────────────────────
    try:
        ct_names = await _query_crtsh(base_domain, log)
        all_names.update(ct_names)
        log.info("crt.sh found %d subdomains for %s", len(ct_names), base_domain)
    except Exception as exc:
        log.warning("crt.sh query failed: %s", exc)

    # Layer 2: DNS brute-force ─────────────────────────────────────────────────
    brute_candidates = [f"{w}.{base_domain}" for w in _BRUTE_WORDLIST]
    brute_found = await _dns_brute(brute_candidates, log)
    new_from_brute = brute_found - all_names
    all_names.update(brute_found)
    log.info("Brute-force found %d new subdomains (%d total)", len(new_from_brute), len(all_names))

    # Validate + HTTP probe all found names ────────────────────────────────────
    if not all_names:
        return [Observation("subdomains", [], "subdomain-enum")]

    async with http_client() as client:
        sem = asyncio.Semaphore(25)

        async def _bound_validate(name: str) -> dict[str, Any]:
            async with sem:
                return await _validate_subdomain_with_client(name, client, log)

        tasks = [_bound_validate(name) for name in all_names]
        raw_results = await asyncio.gather(*tasks, return_exceptions=True)

    found = [r for r in raw_results if isinstance(r, dict) and r.get("resolved")]
    found.sort(key=lambda x: (not x.get("interesting"), x["subdomain"]))
    log.info("Subdomain enumeration complete: %d resolved", len(found))
    return [Observation("subdomains", found, "subdomain-enum")]


async def _query_crtsh(domain: str, log: logging.Logger) -> set[str]:
    """Query crt.sh for certificate transparency entries."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    subdomains: set[str] = set()
    async with http_client() as client:
        try:
            result = await client.get(
                url,
                timeout=__import__("aiohttp").ClientTimeout(total=10),
            )
            if result.status == 200:
                try:
                    data = json.loads(result.text())
                except (json.JSONDecodeError, UnicodeDecodeError):
                    return subdomains
                for entry in data:
                    for name in entry.get("name_value", "").split("\n"):
                        name = name.strip().lower().lstrip("*.")
                        if name and name.endswith(f".{domain}") and "%" not in name and "*" not in name:
                            subdomains.add(name)
                        elif name == domain:
                            pass  # skip apex
        except Exception as exc:
            log.debug("crt.sh request failed: %s", exc)
    return subdomains


async def _dns_brute(candidates: list[str], log: logging.Logger) -> set[str]:
    """Resolve all candidates concurrently; return those that have A records."""
    resolver = _make_resolver()
    sem = asyncio.Semaphore(50)
    found: set[str] = set()

    async def check(name: str) -> str | None:
        async with sem:
            try:
                await resolver.resolve(name, "A", lifetime=2.0)
                return name
            except dns.exception.DNSException:
                return None

    results = await asyncio.gather(*[check(c) for c in candidates], return_exceptions=True)
    for r in results:
        if isinstance(r, str) and r:
            found.add(r)
    return found


async def _validate_subdomain_with_client(
    name: str, client: RobustHTTPClient, log: logging.Logger
) -> dict[str, Any]:
    """Resolve + HTTP-probe a single subdomain with a shared client."""
    resolver = _make_resolver()
    try:
        answers = await resolver.resolve(name, "A", lifetime=2.0)
        ips = [str(r) for r in answers]
    except Exception:
        return {"subdomain": name, "resolved": False}

    status, title = 0, ""
    try:
        res = await client.get(
            f"https://{name}",
            retries=1,
            timeout=__import__("aiohttp").ClientTimeout(total=3.5, connect=1.5),
        )
        status = res.status
        title = _extract_title(res.text())
    except Exception:
        try:
            res = await client.get(
                f"http://{name}",
                retries=1,
                timeout=__import__("aiohttp").ClientTimeout(total=3.5, connect=1.5),
            )
            status = res.status
            title = _extract_title(res.text())
        except Exception:
            pass

    parts = name.split(".")
    label = parts[0] if parts else name
    interesting = (
        label in _INTERESTING_KEYWORDS
        or any(k in (title or "").lower() for k in _INTERESTING_KEYWORDS)
    )
    return {
        "subdomain": name,
        "ips": ips,
        "resolved": True,
        "http_status": status,
        "title": title,
        "interesting": interesting,
        "source": "enumeration",
    }


async def _validate_subdomain(name: str, log: logging.Logger) -> dict[str, Any]:
    """Resolve + HTTP-probe a single subdomain (standalone fallback)."""
    async with http_client() as client:
        return await _validate_subdomain_with_client(name, client, log)


def _extract_title(body: str) -> str:
    m = re.search(r"<title[^>]*>([^<]{1,200})</title>", body, re.I)
    return m.group(1).strip() if m else ""


# ── HTTP header fetching ──────────────────────────────────────────────────────


async def fetch_headers(
    target: Target,
    timeout: float,
    logger: logging.Logger | None = None,
    proxy: str | None = None,
) -> tuple[list[Observation], list[Finding]]:
    """Fetch HTTP response headers with the robust aiohttp client.

    Tries HTTPS first, falls back to plain HTTP when HTTPS is unreachable.
    Returns a 2-tuple of ``(observations, findings)``.
    """
    log = logger or logging.getLogger(__name__)
    if target.target_type == "cidr":
        return [Observation("http_skipped", "CIDR target", "http")], []

    import aiohttp as _aiohttp

    t0 = time.perf_counter()
    result: HTTPResult | None = None
    error: str | None = None

    try:
        async with http_client(proxy=proxy) as client:
            if getattr(target, "has_explicit_scheme", False) and target.scheme:
                try:
                    result = await client.get(
                        target.base_url,
                        timeout=_aiohttp.ClientTimeout(total=max(timeout, 15.0), connect=5.0, sock_read=10.0),
                    )
                except Exception as exc:
                    log.info("Explicit scheme %s failed for %s: %s; trying alternative protocol", target.scheme, target.netloc, exc)
                    if target.scheme == "https":
                        alt_url = f"http://{target.netloc}"
                        try:
                            result = await client.get(
                                alt_url,
                                timeout=_aiohttp.ClientTimeout(total=max(timeout, 15.0), connect=5.0, sock_read=10.0),
                            )
                        except Exception:
                            raise exc
                    else:
                        raise
            else:
                result = await client.try_both_protocols(
                    target.netloc,
                )
    except (ScanError, _aiohttp.ClientError, OSError, asyncio.TimeoutError) as exc:
        error = str(exc)
        log.warning("HTTP request failed for %s: %s", target.netloc, exc)

    elapsed_ms = int((time.perf_counter() - t0) * 1000)

    if error or result is None:
        return [Observation("http_error", error or "unknown", "http")], [
            Finding(
                id="HTTP-REQUEST-FAILED",
                title="HTTP service could not be verified",
                severity="info",
                confidence="high",
                category="web",
                target=target.base_url,
                evidence=f"GET {target.base_url} failed: {error}",
                recommendation="Confirm the service is reachable from the assessment network and rerun the scan.",
            )
        ]

    log.info(
        "HTTP GET %s returned %d in %dms with %d headers",
        result.url, result.status, elapsed_ms, len(result.headers),
    )

    scheme = "https" if result.url.startswith("https") else "http"
    observations = [
        Observation("http_status", result.status, "http"),
        Observation("http_url", result.url, "http"),
        Observation("effective_url", result.url, "http"),
        Observation("effective_scheme", scheme, "http"),
        Observation("headers", result.headers, "http"),
        Observation("body_sample", result.text()[:2000], "http"),
        Observation("http_response_time_ms", elapsed_ms, "http"),
        Observation("redirect_chain", result.redirect_chain, "http"),
    ]
    body_text = result.text()

    # Detect if response is a WAF block / bot challenge page
    from phantomscan.modules.waf_detector import is_waf_block_page, classify_waf_response
    is_waf = is_waf_block_page(body_text, result.status, result.headers)
    if is_waf:
        waf_prod = classify_waf_response(body_text, result.status, result.headers) or "WAF"
        observations.append(Observation("waf", waf_prod, "http"))
        observations.append(Observation("waf_challenge_detected", True, "http"))
        log.info("WAF challenge/block response detected on %s: %s (status %d)", result.url, waf_prod, result.status)
        # WAF challenge/block responses are edge interception pages, not application server responses.
        # Do not flag missing application defensive headers (HSTS, CSP, etc.) on edge challenge pages.
        findings = []
    elif result.status >= 400 or result.status in (204, 304):
        # Gateway/error/empty responses (404, 502, 503, 204) reflect proxy/error handlers,
        # not application-level defensive header or session cookie policy.
        findings = []
    else:
        findings = analyze_security_headers(result.url, result.headers, body_text)
        findings.extend(analyze_cookies(result.url, result.raw_set_cookies))
    return observations, findings


# ── Deep web analysis ─────────────────────────────────────────────────────────


async def deep_analyze_web(
    target: Target,
    base_url: str,
    logger: logging.Logger | None = None,
    proxy: str | None = None,
    timeout_seconds: float = 10.0,
) -> list[Finding]:
    """Perform deep web application analysis.

    Checks:
        - Sensitive path exposure (concurrent probes)
        - PHP error disclosure
        - Directory listing detection
        - HTTP → HTTPS redirect enforcement
        - CORS wildcard policy
        - Server version disclosure

    Args:
        target: Normalised scan target.
        base_url: The effective URL obtained from :func:`fetch_headers`.
        logger: Optional per-scan logger.
        proxy: Optional upstream proxy URL.
        timeout_seconds: Per-request timeout in seconds.

    Returns:
        List of confirmed :class:`Finding` objects.
    """
    log = logger or logging.getLogger(__name__)
    if target.target_type == "cidr":
        return []

    base = base_url.rstrip("/")
    findings: list[Finding] = []
    parsed = urlparse(base_url)
    if parsed.scheme and parsed.netloc:
        web_root = f"{parsed.scheme}://{parsed.netloc}"
    else:
        web_root = base_url.rstrip("/")

    from modules.sensitive_path_scanner import SensitivePathScanner
    from modules.catch_all_detector import CatchAllDetector
    from modules.template_scanner import TemplateScanner
    from pathlib import Path

    async with http_client(proxy=proxy, timeout_seconds=timeout_seconds) as client:
        # ── Sensitive path probing (concurrent with body verification) ────────
        detector = CatchAllDetector(http_client=client)
        catch_all = await detector.detect(web_root)

        scanner = SensitivePathScanner(http_client=client)
        path_findings = await scanner.scan(web_root, catch_all=catch_all)
        for r in path_findings:
            findings.append(r)
            log.info("Sensitive path found: %s", r.target)

        # ── YAML Template engine scanning ─────────────────────────────────────
        try:
            rules_dir = Path(__file__).parent.parent / "rules"
            if rules_dir.exists():
                tmpl_scanner = TemplateScanner(http_client=client)
                tmpl_findings = await tmpl_scanner.scan(
                    target=web_root,
                    template_dir=rules_dir,
                    tags=None,
                    severity=["critical", "high", "medium"],
                    catch_all=catch_all,
                )
                for tf in tmpl_findings:
                    findings.append(tf)
                    log.info("Template vulnerability found: %s (%s)", tf.title, tf.target)
        except Exception as e:
            log.debug("Template scanning error: %s", e)

        # ── Directory Enumeration with catch-all safety ───────────────────────
        try:
            from modules.dir_enum import DirectoryEnumerator
            dir_enum = DirectoryEnumerator(http_client=client)
            common_dirs = [
                "admin", "api", "backup", "config", "dashboard",
                "dev", "portal", "private", "static", "test", "uploads",
            ]
            dir_tasks = [dir_enum.probe_directory(web_root, d, catch_all=catch_all) for d in common_dirs]
            dir_results = await asyncio.gather(*dir_tasks, return_exceptions=True)
            for res in dir_results:
                if isinstance(res, Finding):
                    findings.append(res)
                    log.info("Directory found: %s (%s)", res.title, res.target)
        except Exception as e:
            log.debug("Directory enumeration error: %s", e)

        # ── Fetch the main page for body analysis ─────────────────────────────
        try:
            from phantomscan.modules.waf_detector import is_waf_block_page as _is_waf
            main_url = base_url if (parsed.path and parsed.path != "/") else (web_root + "/")
            main = await client.get(main_url, retries=1)
            body = main.text()
            headers = main.headers
            main_is_waf_or_err = main.status >= 500 or _is_waf(body, main.status, headers)

            if not main_is_waf_or_err:
                # CORS analysis
                cors_origin = headers.get("access-control-allow-origin", "")
                is_waf_cors = (
                    "x-amzn-waf-action" in {k.lower() for k in headers}
                    or "x-amzn-waf-action" in str(headers.get("access-control-expose-headers", "")).lower()
                    or headers.get("cf-mitigated") == "challenge"
                )
                if cors_origin == "*" and not is_waf_cors and main.status < 400:
                    cors_creds = headers.get("access-control-allow-credentials", "false").lower()
                    if cors_creds == "true":
                        findings.append(
                            Finding(
                                id="CORS-WILDCARD-WITH-CREDENTIALS",
                                title="CORS wildcard with credentials enabled",
                                severity="high",
                                confidence="high",
                                category="web",
                                target=base,
                                evidence=(
                                    f"Access-Control-Allow-Origin: {cors_origin}\n"
                                    f"Access-Control-Allow-Credentials: {cors_creds}"
                                ),
                                recommendation="Restrict CORS to specific trusted origins rather than using wildcard.",
                            )
                        )
                    else:
                        # Suppress CORS wildcard on public root/marketing pages
                        # (e.g. /, /en-in/, /about/) — standard CDN behavior, not a vuln
                        _path = parsed.path.strip("/").lower()
                        _is_public_root = (
                            not _path
                            or re.fullmatch(r"[a-z]{2}(-[a-z]{2})?", _path)  # /en, /en-us, /en-in
                            or _path in ("about", "contact", "products", "blog", "home", "pricing", "docs", "features")
                        )
                        if not _is_public_root and ("json" in str(headers.get("content-type", "")).lower() or "/api" in _path):
                            findings.append(
                                Finding(
                                    id="CORS-WILDCARD-ORIGIN",
                                    title="CORS Wildcard Origin Advertised",
                                    severity="low",
                                    confidence="high",
                                    category="web",
                                    target=base,
                                    evidence=f"Access-Control-Allow-Origin: {cors_origin}",
                                    recommendation="Restrict CORS to specific trusted domains.",
                                )
                            )

                # Server version disclosure (ignore generic OS/protocol tokens like Microsoft-HTTPAPI/2.0 or HTTP/1.1)
                server = headers.get("server", "")
                if server and re.search(r"\d+\.\d+", server) and not re.fullmatch(r"(?:Microsoft-HTTPAPI|HTTP)/[\d.]+", server.strip(), re.I):
                    findings.append(
                        Finding(
                            id="SERVER-VERSION-DISCLOSED",
                            title="Web server version disclosed in response header",
                            severity="low",
                            confidence="high",
                            category="web",
                            target=base,
                            evidence=f"Server: {server}",
                            recommendation="Remove the version number from the Server header in your web server configuration.",
                        )
                    )

                # X-Powered-By disclosure
                powered = headers.get("x-powered-by", "")
                if powered:
                    findings.append(
                        Finding(
                            id="XPOWEREDBY-DISCLOSED",
                            title="X-Powered-By header reveals technology stack",
                            severity="info",
                            confidence="high",
                            category="web",
                            target=base,
                            evidence=f"X-Powered-By: {powered}",
                            recommendation="Remove the X-Powered-By header to reduce fingerprinting surface.",
                        )
                    )

                # Verbose framework error disclosure on main page
                if re.search(r"Server Error in '.*?' Application", body, re.I) or (
                    "Version Information: Microsoft .NET Framework" in body and "ASP.NET Version" in body
                ):
                    findings.append(
                        Finding(
                            id="ASP.NET-CUSTOM-ERRORS-DISABLED",
                            title="ASP.NET Custom Errors Disabled (Verbose Error Disclosure)",
                            severity="medium",
                            confidence="high",
                            category="misconfiguration",
                            target=base,
                            cwe="CWE-209",
                            owasp_category="A05:2021-Security_Misconfiguration",
                            evidence="ASP.NET detailed yellow screen error message with framework versions disclosed in HTTP response.",
                            recommendation="Set <customErrors mode=\"On\" /> or mode=\"RemoteOnly\" in web.config.",
                        )
                    )

                # PHP error disclosure (require structured PHP error framing with line number)
                if re.search(
                    r"(?:Fatal error|Parse error|Warning|Notice|Uncaught [A-Za-z0-9_\\]+):\s+[^\n]+?\s+(?:in|on)\s+[/\\][\w/\\.-]+\.php(?::|\s+on\s+line\s+)\d+",
                    body, re.I,
                ):
                    findings.append(
                        Finding(
                            id="PHP-ERROR-DISCLOSURE",
                            title="PHP error message discloses file paths",
                            severity="medium",
                            confidence="high",
                            category="web",
                            target=base,
                            cwe="CWE-209",
                            owasp_category="A05:2021-Security_Misconfiguration",
                            evidence="PHP error or exception message found in HTTP response body.",
                            recommendation="Set display_errors=Off in php.ini and log errors to a file.",
                        )
                    )

                # Generic Stack Trace / Debug Mode Disclosure (strip script/style blocks first)
                _visible_body = re.sub(r"<(?:script|style)[^>]*>.*?</(?:script|style)>", " ", body, flags=re.I | re.S)
                if re.search(
                    r"(Traceback \(most recent call last\):\s*\n\s*File \"|System\.Web\.HttpException|at [A-Za-z0-9_.$]+\([A-Za-z0-9_.]+\.java:\d+\))",
                    _visible_body,
                ):
                    findings.append(
                        Finding(
                            id="STACK-TRACE-DISCLOSURE",
                            title="Application Stack Trace Disclosed in Response",
                            severity="medium",
                            confidence="high",
                            category="misconfiguration",
                            target=base,
                            cwe="CWE-209",
                            owasp_category="A05:2021-Security_Misconfiguration",
                            evidence="Application stack trace or debug traceback detected in HTTP response body.",
                            recommendation="Disable debug mode in production and configure generic error pages.",
                        )
                    )

                # Directory listing detection (require structural title/heading match)
                if re.search(
                    r"(<title>\s*Index of|<h1>\s*Index of|<title>\s*Directory listing for|<h1>\s*Directory listing for|\[To Parent Directory\])",
                    body, re.I,
                ):
                    findings.append(
                        Finding(
                            id="DIRECTORY-LISTING-ENABLED",
                            title="Directory listing is enabled",
                            severity="medium",
                            confidence="high",
                            category="web",
                            target=base,
                            cwe="CWE-548",
                            owasp_category="A05:2021-Security_Misconfiguration",
                            evidence="Directory listing page detected in HTTP response body.",
                            recommendation="Disable directory listing in your web server configuration (Options -Indexes in Apache; autoindex off in nginx).",
                        )
                    )

            # Probe 404/invalid route to check if CustomErrors is disabled on non-existent endpoints
            try:
                import uuid
                probe_404_url = f"{web_root}/ps_probe_404_{uuid.uuid4().hex[:6]}.aspx"
                res_404 = await client.get(probe_404_url, retries=1)
                body_404 = res_404.text() if hasattr(res_404, "text") and callable(res_404.text) else ""
                if (
                    not _is_waf(body_404, getattr(res_404, "status", 200), getattr(res_404, "headers", None))
                    and re.search(r"Server Error in '[^']*' Application", body_404, re.I)
                    and ("Microsoft .NET Framework Version" in body_404 or "ASP.NET Version" in body_404 or "Stack Trace:" in body_404)
                ) and not any(f.id == "ASP.NET-CUSTOM-ERRORS-DISABLED" for f in findings):
                    findings.append(
                        Finding(
                            id="ASP.NET-CUSTOM-ERRORS-DISABLED",
                            title="ASP.NET Custom Errors Disabled (Verbose 404 Discloses Framework Version)",
                            severity="medium",
                            confidence="high",
                            category="misconfiguration",
                            target=probe_404_url,
                            cwe="CWE-209",
                            owasp_category="A05:2021-Security_Misconfiguration",
                            evidence=(
                                f"Probe at {probe_404_url} returned verbose ASP.NET error page revealing:\n"
                                f"Framework version information and internal server error details."
                            ),
                            recommendation="Configure customErrors mode=\"On\" or mode=\"RemoteOnly\" with custom error pages in web.config.",
                        )
                    )
            except Exception:
                pass

        except Exception as exc:
            log.debug("Deep body analysis failed: %s", exc)

        # ── HTTP / HTTPS Cleartext Transport check ────────────────────────────
        def _response_upgrades_to_https(res: HTTPResult) -> bool:
            loc = res.headers.get("location", "").lower()
            if res.status in {301, 302, 307, 308} and loc.startswith("https://"):
                return True
            if loc.startswith("https://"):
                return True
            txt = res.text().lower() if hasattr(res, "text") else ""
            if "https://" in txt and ('http-equiv="refresh"' in txt or "window.location" in txt):
                return True
            return any(str(hop).lower().startswith("https://") for hop in getattr(res, "redirect_chain", []))

        if base.startswith("http://") and not target.is_local:
            try:
                from phantomscan.modules.waf_detector import is_waf_block_page
                probe_http = await client.get(
                    base,
                    retries=1,
                    allow_redirects=False,
                    timeout=_aiohttp.ClientTimeout(total=8),
                )
                # Follow up to 3 intermediate HTTP redirects to check for multi-hop upgrade (e.g. http -> www -> https)
                hops = 0
                cur_res = probe_http
                while cur_res.status in {301, 302, 307, 308} and hops < 3:
                    loc = cur_res.headers.get("location", "")
                    if not loc or loc.lower().startswith("https://"):
                        break
                    from urllib.parse import urljoin as _urljoin
                    next_u = _urljoin(base + "/", loc)
                    if next_u.lower().startswith("https://"):
                        break
                    cur_res = await client.get(next_u, retries=1, allow_redirects=False, timeout=_aiohttp.ClientTimeout(total=6))
                    hops += 1
                upgrades_to_https = _response_upgrades_to_https(probe_http) or _response_upgrades_to_https(cur_res)
                # Confirm whether plain HTTP actually serves application content (<400) without redirecting to HTTPS
                if not upgrades_to_https and cur_res.status < 400:
                    probe_body = cur_res.text() if hasattr(cur_res, "text") else ""
                    if not is_waf_block_page(probe_body, cur_res.status, cur_res.headers):
                        findings.append(
                            Finding(
                                id="CLEARTEXT-HTTP-TRANSMISSION",
                                title="Unencrypted HTTP Transmission in Use",
                                severity="medium",
                                confidence="high",
                                category="transport",
                                target=base,
                                cwe="CWE-319",
                                owasp_category="A02:2021-Cryptographic_Failures",
                                evidence=f"Application is accessible over plain, unencrypted HTTP ({base}, HTTP {cur_res.status}) without redirecting to HTTPS.",
                                recommendation="Migrate to HTTPS with valid TLS certificates and configure HTTP-to-HTTPS 301 redirection with HSTS.",
                            )
                        )
            except Exception as exc:
                log.debug("Cleartext HTTP verification skipped for %s: %s", base, exc)

        if base.startswith("https://") and not parsed.port and not target.is_local:
            from phantomscan.modules.waf_detector import is_waf_block_page
            http_url = base.replace("https://", "http://", 1)
            try:
                redirect_result = await client.get(
                    http_url,
                    retries=1,
                    allow_redirects=False,
                    timeout=_aiohttp.ClientTimeout(total=8),
                )
                hops = 0
                cur_res = redirect_result
                while cur_res.status in {301, 302, 307, 308} and hops < 3:
                    loc = cur_res.headers.get("location", "")
                    if not loc or loc.lower().startswith("https://"):
                        break
                    from urllib.parse import urljoin as _urljoin
                    next_u = _urljoin(http_url + "/", loc)
                    if next_u.lower().startswith("https://"):
                        break
                    cur_res = await client.get(next_u, retries=1, allow_redirects=False, timeout=_aiohttp.ClientTimeout(total=6))
                    hops += 1
                if (
                    not _response_upgrades_to_https(redirect_result)
                    and not _response_upgrades_to_https(cur_res)
                    and cur_res.status < 400
                    and not is_waf_block_page(cur_res.text() if hasattr(cur_res, "text") else "", cur_res.status, cur_res.headers)
                ):
                    findings.append(
                        Finding(
                            id="HTTP-NOT-REDIRECTED-TO-HTTPS",
                            title="HTTP requests are not redirected to HTTPS",
                            severity="medium",
                            confidence="high",
                            category="web",
                            target=http_url,
                            cwe="CWE-319",
                            owasp_category="A02:2021-Cryptographic_Failures",
                            evidence=(
                                f"GET {http_url} returned HTTP {cur_res.status} "
                                f"instead of a redirect to HTTPS."
                            ),
                            recommendation="Add a server-side redirect (301) from HTTP to HTTPS for all requests.",
                        )
                    )
            except Exception:
                pass  # Can't reach HTTP — treat as non-issue

    return findings


def _path_severity(path: str) -> str:  # type: ignore[return]
    critical = {".env", ".env.local", ".env.production", "wp-config.php", "config.php", ".git/HEAD"}
    high = {"phpinfo.php", ".htaccess", "backup.zip", "web.config", "elmah.axd", "trace.axd"}
    medium = {"admin/", "phpmyadmin/", "server-status"}
    p = path.lstrip("/")
    if any(c in p for c in critical):
        return "critical"
    if any(h in p for h in high):
        return "high"
    if any(m in p for m in medium):
        return "medium"
    return "low"


def _path_is_sensitive_content(body: str, path: str) -> bool:
    """Return True when a nominally public path has genuinely sensitive content.

    Standard public files (robots.txt, sitemap.xml, security.txt) are only
    flagged when they reveal sensitive internal information.  A mere HTTP 200
    for these well-known files is NOT a vulnerability.
    """
    lower = body.lower()
    if "robots.txt" in path:
        # Only flag robots.txt if it reveals sensitive internal paths
        # (admin panels, backup dirs, etc.) — normal Disallow rules are fine.
        sensitive_indicators = (
            "admin", "backup", "database", "phpmyadmin", "config",
            "internal", ".env", "secret", "private", "wp-admin",
        )
        return any(ind in lower for ind in sensitive_indicators)
    if "security.txt" in path:
        # security.txt is an IETF standard (RFC 9116) — having one is a
        # *best practice*, NOT a vulnerability.  Never flag it.
        return False
    if "sitemap.xml" in path:
        # Sitemaps are standard public SEO files — never flag.
        return False
    if "crossdomain.xml" in path:
        # Only flag crossdomain.xml if it has an overly permissive policy
        # that allows any domain to make cross-origin requests.
        return 'domain="*"' in lower or "domain='*'" in lower
    return True


# ── Security header analysis ──────────────────────────────────────────────────


def analyze_security_headers(
    url: str,
    headers: dict[str, str],
    html_body: str = "",
) -> list[Finding]:
    """Create a grouped security header finding for all missing defensive headers.

    Uses :class:`HeaderAnalyzer` for case-insensitive lookups (RFC 7230),
    checks CSP via both HTTP header and ``<meta>`` tag, and resolves the
    ``X-Frame-Options`` / ``frame-ancestors`` overlap correctly.

    Args:
        url: The URL being analysed (used for finding target).
        headers: Raw HTTP response headers (any casing).
        html_body: The HTML response body (used for ``<meta>`` CSP detection).
    """
    from phantomscan.modules.header_analyzer import (
        HeaderAnalyzer,
        check_frame_protection,
        detect_csp,
    )

    ha = HeaderAnalyzer(headers)
    csp_result = detect_csp(headers, html_body)
    frame_result = check_frame_protection(headers, csp_result)

    # Severity map — ceiling is Medium, per calibration rules
    HEADER_SEVERITY: dict[str, str] = {
        "strict-transport-security": "medium",
        "content-security-policy":   "medium",
        "x-content-type-options":    "low",
        "referrer-policy":           "low",
        "permissions-policy":        "low",
    }
    SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2}

    missing: list[tuple[str, str, str]] = []  # (label, impact, severity)
    url_lower = (url or "").lower()
    content_type = (ha.get_header("content-type") or "").lower()
    body_prefix = (html_body or "")[:500].lower()
    is_non_html_api = (
        bool(content_type)
        and not any(t in content_type for t in ("html", "xhtml", "svg"))
        and any(t in content_type for t in ("json", "xml", "text/plain", "javascript", "octet-stream", "pdf", "csv"))
        and "<html" not in body_prefix
    )

    # HSTS (RFC 6797: only applicable to HTTPS origins, browsers ignore over HTTP)
    if not url_lower.startswith("http://") and not ha.has_header("strict-transport-security"):
        missing.append((
            "HSTS",
            "Browsers may downgrade to HTTP connections.",
            HEADER_SEVERITY["strict-transport-security"],
        ))

    # CSP — check both header AND meta tag (document/HTML/SVG responses only)
    if not is_non_html_api and not csp_result.present:
        csp_impact = (
            "Enforcing Content-Security-Policy header missing (only Content-Security-Policy-Report-Only is set)."
            if ha.has_header("content-security-policy-report-only")
            else "XSS is harder to mitigate without a CSP."
        )
        missing.append((
            "Content-Security-Policy",
            csp_impact,
            HEADER_SEVERITY["content-security-policy"],
        ))

    # X-Content-Type-Options
    if not ha.has_header("x-content-type-options"):
        missing.append((
            "X-Content-Type-Options",
            "MIME-type sniffing attacks are possible.",
            HEADER_SEVERITY["x-content-type-options"],
        ))

    # Frame protection — only flag on HTML/document responses if NEITHER XFO nor frame-ancestors present
    if not is_non_html_api and not frame_result.protected:
        missing.append((
            "X-Frame-Options / frame-ancestors",
            frame_result.note,
            "low",
        ))

    # Referrer-Policy (document responses)
    if not is_non_html_api and not ha.has_header("referrer-policy"):
        missing.append((
            "Referrer-Policy",
            "Full referrer URLs may be leaked to third-party sites.",
            HEADER_SEVERITY["referrer-policy"],
        ))

    # Permissions-Policy (document responses)
    if not is_non_html_api and not ha.has_header("permissions-policy"):
        missing.append((
            "Permissions-Policy",
            "Browser features (camera, microphone) are unrestricted.",
            HEADER_SEVERITY["permissions-policy"],
        ))

    if not missing:
        return []

    # Overall severity = highest individual component, capped at Medium
    overall_severity = max(
        missing, key=lambda m: SEVERITY_RANK.get(m[2], 0)
    )[2]

    evidence_lines = "\n".join(
        f"Missing: {label} — {impact}" for label, impact, _ in missing
    )

    # Add CSP meta-tag note if relevant
    if csp_result.present and csp_result.source == "meta_tag" and csp_result.note:
        evidence_lines += f"\nNote: {csp_result.note}"

    # Exactly ONE finding object — this is the only code path that creates
    # the grouped header finding
    return [
        Finding(
            id="SECURITY-HEADERS-GROUPED",
            title="Security headers policy incomplete",
            severity=overall_severity,  # type: ignore[arg-type]
            confidence="high",
            verification_method="passive_observation",
            category="web",
            target=url,
            evidence=evidence_lines,
            recommendation=(
                "Add missing defensive HTTP response headers in your "
                "web server or application configuration."
            ),
        )
    ]


# ── Cookie analysis ───────────────────────────────────────────────────────────

_TRACKING_PREFIXES = ("_ga", "_gid", "_fbp", "_hjid", "__utma", "__utmb", "__utmc", "__utmz", "_gcl")
_TRACKING_NAMES = {"NID", "IDE", "DSID", "1P_JAR", "CONSENT", "AEC", "SOCS", "ANID", "OTZ", "DV"}
# Consent/preference/functional cookies that intentionally need JavaScript access or browser testing
# (e.g., __Secure-STRP is Google's consent management cookie; SEARCH_SAMESITE is Google's SameSite test cookie).
_CONSENT_COOKIE_NAMES = {"__Secure-STRP", "__Secure-3PSIDTS", "__Secure-ENID", "SEARCH_SAMESITE"}
_CONSENT_COOKIE_PREFIXES = ("__Secure-3P",)


def analyze_cookies(url: str, raw_set_cookies: list[str]) -> list[Finding]:
    """Analyse ``Set-Cookie`` header values for missing security flags.

    Args:
        url: URL being analysed (used for finding target).
        raw_set_cookies: Raw ``Set-Cookie`` header strings (one per cookie).

    Returns:
        List of :class:`Finding` objects.
    """
    from .modules.cookie_analyzer import CookieAnalyzer
    return CookieAnalyzer().analyze(raw_set_cookies, url=url)


def _parse_set_cookie(raw: str) -> dict[str, Any]:
    """Parse a raw Set-Cookie string into a dict of attributes."""
    parts = [p.strip() for p in raw.split(";")]
    result: dict[str, Any] = {"secure": False, "httponly": False, "expired": False}
    if not parts:
        return result

    # First part is name=value
    first = parts[0]
    if "=" in first:
        name, _, _ = first.partition("=")
        result["name"] = name.strip()
    else:
        result["name"] = first.strip()

    for attr in parts[1:]:
        lower = attr.lower()
        if lower == "secure":
            result["secure"] = True
        elif lower == "httponly":
            result["httponly"] = True
        elif lower.startswith("expires="):
            try:
                dt = parsedate_to_datetime(attr[8:])
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                result["expired"] = dt < datetime.now(timezone.utc)
            except Exception:
                pass
    return result


# ── Technology detection ──────────────────────────────────────────────────────


def detect_technologies(observations: list[Any]) -> list[Observation]:
    """Infer technologies from headers, cookies, HTML body sample, and app profile observations."""
    headers: dict[str, Any] = {}
    body = ""
    tech: list[dict[str, Any]] = []

    # Collect script/URL paths and port-scan banners across all reconnaissance & browser engines
    scripts: list[str] = []
    discovered_urls: list[str] = []
    port_banners: list[str] = []
    for item in observations:
        name = getattr(item, "name", None) or (item.get("name") if isinstance(item, dict) else "")
        val = getattr(item, "value", None) if hasattr(item, "value") else (item.get("value") if isinstance(item, dict) else None)
        if name in ("scripts", "script_urls", "js_files", "browser_js_bundles") and isinstance(val, list):
            scripts.extend(str(s) for s in val[:50])
        if name in ("discovered_urls", "browser_discovered_urls") and isinstance(val, list):
            discovered_urls.extend(str(u) for u in val[:50])
        if name == "port_scan_results" and isinstance(val, list):
            for p in val:
                if isinstance(p, dict) and p.get("banner"):
                    port_banners.append(str(p["banner"]))
        if name == "headers" and isinstance(val, dict):
            headers.update(val)
        if name == "body_sample" and isinstance(val, str):
            body = val.lower()
        if name == "server_banner" and val:
            headers.setdefault("server", str(val))
        if name == "x_powered_by" and val:
            headers.setdefault("x-powered-by", str(val))
        if name == "technologies" and isinstance(val, list):
            for t in val:
                if isinstance(t, dict) and t.get("name") and not any(x.get("name") == t.get("name") for x in tech):
                    tech.append(dict(t))
                elif isinstance(t, str):
                    parts = t.split("/")
                    t_name = parts[0]
                    t_ver = parts[1] if len(parts) > 1 else ""
                    if not any(x.get("name") == t_name for x in tech):
                        tech.append({"name": t_name, "version": t_ver, "source": "profile", "confidence": 90})

    # Server header
    server = str(headers.get("server", ""))
    if server:
        if server.lower().strip() == "cloudflare":
            name = "Cloudflare CDN/WAF"
        elif server.lower().strip() == "gws":
            name = "Google Web Server"
        else:
            name = server.split("/")[0].strip()
        version = ""
        m = re.search(r"^[^/\s]+/(\d[\d.]+)", server)
        if m:
            version = m.group(1)
        entry: dict[str, Any] = {"name": name, "source": "server-header", "confidence": 85, "evidence_methods": 2}
        if version:
            entry["version"] = version
        if not any(t.get("name", "").lower() == name.lower() for t in tech):
            tech.append(entry)

        # Compound components in Server banner (e.g., Apache/2.4.41 (Ubuntu) PHP/8.1.2 OpenSSL/1.1.1f)
        for sub_match in re.finditer(r"\b(PHP|OpenSSL|nginx|Apache|LiteSpeed|Traefik|HFS)/(\d[\d.]+[a-z]?)", server, re.I):
            sub_raw = sub_match.group(1)
            sub_ver = sub_match.group(2)
            sub_low = sub_raw.lower()
            if sub_low == "php":
                sub_name = "PHP"
            elif sub_low == "openssl":
                sub_name = "OpenSSL"
            elif sub_low == "hfs":
                sub_name = "Rejetto HFS"
            elif sub_low == "traefik":
                sub_name = "Traefik"
            else:
                sub_name = sub_raw
            existing = next((t for t in tech if t.get("name", "").lower() == sub_name.lower()), None)
            if existing:
                if not existing.get("version"):
                    existing["version"] = sub_ver
            else:
                tech.append({"name": sub_name, "version": sub_ver, "source": "server-header", "confidence": 85, "evidence_methods": 2})

        # Apache Tomcat / Coyote banner
        tomcat_srv_m = re.search(r"Apache Tomcat/(\d[\d.]+)", server, re.I)
        if tomcat_srv_m:
            existing_tc = next((t for t in tech if t.get("name", "").lower() == "apache tomcat"), None)
            if existing_tc:
                if not existing_tc.get("version"):
                    existing_tc["version"] = tomcat_srv_m.group(1)
                    existing_tc["evidence_methods"] = 2
            else:
                tech.append({"name": "Apache Tomcat", "version": tomcat_srv_m.group(1), "source": "server-header", "confidence": 90, "evidence_methods": 2})
        elif "apache-coyote" in server.lower() and not any(t.get("name", "").lower() == "apache tomcat" for t in tech):
            tech.append({"name": "Apache Tomcat", "source": "server-header", "confidence": 80})

    # X-Powered-By
    powered = str(headers.get("x-powered-by", ""))
    if powered:
        raw_name = re.split(r"[/\s]+", powered.strip())[0]
        low_p = raw_name.lower()
        if low_p == "php":
            name = "PHP"
        elif low_p in ("next.js", "nextjs"):
            name = "Next.js"
        elif low_p in ("express",):
            name = "Express"
        else:
            name = raw_name
        entry = {"name": name, "source": "x-powered-by", "confidence": 85, "evidence_methods": 2}
        m = re.search(r"[/\s](\d[\d.]+)", powered)
        if m:
            entry["version"] = m.group(1)
        existing = next((t for t in tech if t.get("name", "").lower() == name.lower()), None)
        if existing:
            if not existing.get("version") and entry.get("version"):
                existing["version"] = entry["version"]
        else:
            tech.append(entry)

    # Specific PHP headers
    php_ver_header = headers.get("x-php-version")
    if php_ver_header:
        clean_php_ver = str(php_ver_header).strip()
        existing = next((t for t in tech if t.get("name") == "PHP"), None)
        if existing:
            existing["version"] = clean_php_ver
        else:
            tech.append({"name": "PHP", "version": clean_php_ver, "source": "x-php-version", "confidence": 90, "evidence_methods": 2})

    # Via header → proxy/CDN
    via = str(headers.get("via", ""))
    if via:
        tech.append({"name": "Proxy/CDN layer", "source": "via-header", "confidence": 65})

    # HTTP/3 QUIC via Alt-Svc
    alt_svc = str(headers.get("alt-svc", ""))
    if "h3" in alt_svc.lower():
        tech.append({"name": "HTTP/3 QUIC", "source": "alt-svc", "confidence": 90})

    # Cookie-based fingerprinting
    cookies_raw = str(headers.get("set-cookie", "")).lower()
    if "phpsessid" in cookies_raw and not any(t.get("name") == "PHP" for t in tech):
        tech.append({"name": "PHP", "source": "cookie-name", "confidence": 85, "evidence_methods": 2})
    if "jsessionid" in cookies_raw and not any(t.get("name") == "Java (JVM)" for t in tech):
        tech.append({"name": "Java (JVM)", "source": "cookie-name", "confidence": 80, "evidence_methods": 2})
    if ("asp.net_sessionid" in cookies_raw or "aspxauth" in cookies_raw) and not any(t.get("name") == "ASP.NET" for t in tech):
        tech.append({"name": "ASP.NET", "source": "cookie-name", "confidence": 85, "evidence_methods": 2})
    if "nid=" in cookies_raw:
        tech.append({"name": "Google cookie stack", "source": "cookie-name", "confidence": 70})

    # CDN / WAF detection from response headers and port banners
    banner_blob = " ".join(port_banners).lower()
    if (headers.get("cf-ray") or "cloudflare" in banner_blob) and not any(
        t.get("name", "").lower() == "cloudflare cdn/waf" for t in tech
    ):
        tech.append({
            "name": "Cloudflare CDN/WAF",
            "category": "WAF / CDN",
            "source": "cf-ray-header" if headers.get("cf-ray") else "port-banner",
            "confidence": 95,
        })
    if headers.get("x-amz-cf-id") or headers.get("x-amzn-requestid"):
        tech.append({"name": "AWS CloudFront", "source": "aws-header", "confidence": 90})
    if headers.get("x-cache", "").startswith("HIT") and headers.get("x-served-by"):
        tech.append({"name": "Fastly CDN", "source": "fastly-header", "confidence": 80})
    if headers.get("x-varnish"):
        tech.append({"name": "Varnish Cache", "source": "x-varnish-header", "confidence": 90})
    if "akamai" in str(headers.get("x-check-cacheable", "")).lower():
        tech.append({"name": "Akamai CDN", "source": "akamai-header", "confidence": 80})
    for banner_kw, banner_name in (
        ("nginx", "nginx"),
        ("apache", "Apache"),
        ("litespeed", "LiteSpeed"),
        ("microsoft-iis", "Microsoft IIS"),
        ("redis", "Redis"),
        ("traefik", "Traefik"),
    ):
        if banner_kw in banner_blob and not any(t.get("name", "").lower() == banner_name.lower() for t in tech):
            ver_match = re.search(rf"{re.escape(banner_kw)}[/:\s_-]+(\d[\d.]+)", banner_blob, re.I)
            entry_b: dict[str, Any] = {"name": banner_name, "source": "port-banner", "confidence": 80}
            if ver_match:
                entry_b["version"] = ver_match.group(1)
                entry_b["evidence_methods"] = 2
            tech.append(entry_b)

    # Script bundle & discovered-URL signatures (crucial when headless browser runs or initial fetch times out)
    scripts_blob = "\n".join(scripts + discovered_urls).lower()
    script_signatures: list[tuple[str, str, str, int]] = [
        ("/_next/", "Next.js", "Web Framework", 95),
        ("next.js", "Next.js", "Web Framework", 85),
        ("/_nuxt/", "Nuxt.js", "Web Framework", 95),
        ("/@vite/client", "Vite", "Build Tool / Dev Server", 95),
        ("wp-content", "WordPress", "CMS", 90),
        ("wp-includes", "WordPress", "CMS", 90),
        ("googletagmanager.com", "Google Tag Manager", "Analytics", 95),
        ("gtag/js", "Google Analytics", "Analytics", 90),
        ("google-analytics.com", "Google Analytics", "Analytics", 90),
        ("clarity.ms", "Microsoft Clarity", "Analytics", 90),
        ("cloudflareinsights.com", "Cloudflare Web Analytics", "Analytics", 90),
        ("cdn-cgi/", "Cloudflare CDN/WAF", "WAF / CDN", 90),
        ("jquery", "jQuery", "JavaScript Library", 85),
        ("bootstrap", "Bootstrap", "UI Framework", 80),
    ]
    for marker, sig_name, sig_cat, sig_conf in script_signatures:
        if marker in scripts_blob and not any(t.get("name", "").lower() == sig_name.lower() for t in tech):
            tech.append({"name": sig_name, "category": sig_cat, "source": "script-bundle", "confidence": sig_conf})
    if any(t.get("name") == "Next.js" for t in tech) and not any(t.get("name") == "React" for t in tech):
        tech.append({"name": "React", "category": "JavaScript Framework", "source": "nextjs-runtime", "confidence": 90})

    # HTML body signatures
    html_signatures = {
        "wp-content":       "WordPress",
        "wp-includes":      "WordPress",
        "drupal.js":        "Drupal",
        "sites/default":    "Drupal",
        "joomla":           "Joomla",
        "react":            "React",
        "next.js":          "Next.js",
        "nuxt":             "Nuxt.js",
        "angular":          "Angular",
        "vue":              "Vue.js",
        "jquery":           "jQuery",
        "bootstrap":        "Bootstrap",
        "tailwindcss":      "Tailwind CSS",
        "shopify":          "Shopify",
        "wix.com":          "Wix",
        "squarespace":      "Squarespace",
        "laravel":          "Laravel",
        "django":           "Django",
        "rails":            "Ruby on Rails",
        "spring":           "Spring Framework",
    }
    for marker, sig_name in html_signatures.items():
        if marker in body:
            if not any(t["name"] == sig_name for t in tech):
                tech.append({"name": sig_name, "source": "html", "confidence": 65})

    # Version extraction from HTML meta tags or phpinfo leaks
    wp_meta_match = re.search(r'content=["\']wordpress\s+([0-9.]+)', body, re.I)
    if wp_meta_match:
        wp_ver = wp_meta_match.group(1)
        wp_entry = next((t for t in tech if t.get("name") == "WordPress"), None)
        if wp_entry:
            wp_entry["version"] = wp_ver
            wp_entry["evidence_methods"] = 2
        else:
            tech.append({"name": "WordPress", "version": wp_ver, "source": "html-meta", "confidence": 85, "evidence_methods": 2})

    phpinfo_match = re.search(r"php version\s+([0-9.]+)", body, re.I)
    if phpinfo_match:
        php_ver = phpinfo_match.group(1)
        php_entry = next((t for t in tech if t.get("name") == "PHP"), None)
        if php_entry:
            php_entry["version"] = php_ver
            php_entry["evidence_methods"] = 2
        else:
            tech.append({"name": "PHP", "version": php_ver, "source": "html-phpinfo", "confidence": 95, "evidence_methods": 2})

    tomcat_body_match = re.search(r"apache tomcat/([0-9]+\.[0-9]+\.[0-9]+)", body, re.I)
    if tomcat_body_match:
        tc_ver = tomcat_body_match.group(1)
        tc_entry = next((t for t in tech if t.get("name") == "Apache Tomcat"), None)
        if tc_entry:
            tc_entry["version"] = tc_ver
            tc_entry["evidence_methods"] = 2
        else:
            tech.append({"name": "Apache Tomcat", "version": tc_ver, "source": "html-banner", "confidence": 90, "evidence_methods": 2})

    grafana_ver_match = re.search(r'"buildInfo"\s*:\s*\{[^}]*"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"', body, re.I)
    if grafana_ver_match:
        gf_ver = grafana_ver_match.group(1)
        gf_entry = next((t for t in tech if t.get("name") == "Grafana"), None)
        if gf_entry:
            gf_entry["version"] = gf_ver
            gf_entry["evidence_methods"] = 2
        else:
            tech.append({"name": "Grafana", "version": gf_ver, "source": "html-bootdata", "confidence": 95, "evidence_methods": 2})

    return [Observation("technologies", tech, "fingerprint")]


# ── Internal helpers ─────────────────────────────────────────────────────────


def _is_expired_cookie(raw_cookie: str) -> bool:
    lower = raw_cookie.lower()
    if "expires=" not in lower:
        return False
    try:
        expires = raw_cookie[lower.index("expires=") + 8 :].split(";", 1)[0]
        parsed = parsedate_to_datetime(expires)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed < datetime.now(timezone.utc)
    except (IndexError, TypeError, ValueError):
        return False
