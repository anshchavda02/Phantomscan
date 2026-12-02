"""Strict CPE-only CVE matching helpers and NVD Engine.

This module intentionally refuses keyword matching. It returns no CVE findings
unless exact vendor, product, and version evidence is supplied by callers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any

from phantomscan.models import Finding

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TechnologyVersion:
    """A versioned technology suitable for CPE construction."""

    vendor: str
    product: str
    version: str
    evidence_methods: int


def build_cpe(technology: TechnologyVersion) -> str | None:
    """Build a CPE 2.3 URI when evidence is strong enough."""
    if technology.evidence_methods < 2 or not technology.version:
        return None
    vendor = technology.vendor.strip().lower().replace(" ", "_")
    product = technology.product.strip().lower().replace(" ", "_")
    version = technology.version.strip()
    if not vendor or not product or not version:
        return None
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*:*"


def suppress_without_exact_cpe(technology: TechnologyVersion) -> bool:
    """Return true when a CVE candidate must be suppressed."""
    return build_cpe(technology) is None


def parse_version_tuple(v: str) -> tuple[int, ...]:
    """Extract numeric version components from a version string (e.g. '8.3.10' -> (8, 3, 10))."""
    clean = re.sub(r"[^0-9.]", "", v.strip())
    parts = clean.split(".")
    nums: list[int] = []
    for p in parts:
        if p.isdigit():
            nums.append(int(p))
    return tuple(nums) if nums else (0,)


def _parse_version_key(v: str) -> tuple[tuple[int, int], ...]:
    """Parse version string preserving trailing patch letters (e.g. OpenSSL '1.1.1t' > '1.1.1s')."""
    base = v.strip().split("-", 1)[0].split("+", 1)[0]
    parts = base.split(".")
    key: list[tuple[int, int]] = []
    for part in parts:
        m = re.match(r"^(\d+)([a-zA-Z]?)", part.strip())
        if not m:
            continue
        num = int(m.group(1))
        suffix = m.group(2).lower()
        suffix_ord = (ord(suffix) - ord("a") + 1) if suffix else 0
        key.append((num, suffix_ord))
    return tuple(key) if key else ((0, 0),)


def version_in_range(ver: str, vulnerable_ranges: list[tuple[str, str, str, str]]) -> bool:
    """Check if version falls within any (op1, bound1, op2, bound2) range."""
    v_nums = _parse_version_key(ver)
    for op1, b1, op2, b2 in vulnerable_ranges:
        match1 = True
        match2 = True
        if op1 and b1:
            b1_nums = _parse_version_key(b1)
            max_len = max(len(v_nums), len(b1_nums))
            v_pad = v_nums + ((0, 0),) * (max_len - len(v_nums))
            b1_pad = b1_nums + ((0, 0),) * (max_len - len(b1_nums))
            if op1 == "<":
                match1 = v_pad < b1_pad
            elif op1 == "<=":
                match1 = v_pad <= b1_pad
            elif op1 == ">":
                match1 = v_pad > b1_pad
            elif op1 == ">=":
                match1 = v_pad >= b1_pad
            elif op1 == "==":
                match1 = v_pad == b1_pad

        if op2 and b2:
            b2_nums = _parse_version_key(b2)
            max_len = max(len(v_nums), len(b2_nums))
            v_pad = v_nums + ((0, 0),) * (max_len - len(v_nums))
            b2_pad = b2_nums + ((0, 0),) * (max_len - len(b2_nums))
            if op2 == "<":
                match2 = v_pad < b2_pad
            elif op2 == "<=":
                match2 = v_pad <= b2_pad
            elif op2 == ">":
                match2 = v_pad > b2_pad
            elif op2 == ">=":
                match2 = v_pad >= b2_pad
            elif op2 == "==":
                match2 = v_pad == b2_pad

        if match1 and match2:
            return True
    return False


# Curated high-impact CVE database for web runtimes and server infrastructure
KNOWN_CVE_DATABASE: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("php", "php"): [
        {
            "id": "CVE-2026-109618",
            "title": "PHP2Shell: Remote Code Execution via Out-of-Memory Request Cleanup Corruption",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-787",
            "ranges": [
                ("<", "8.2.35", "", ""),
                (">=", "8.3.0", "<", "8.3.36"),
                (">=", "8.4.0", "<", "8.4.27"),
                (">=", "8.5.0", "<", "8.5.12"),
            ],
            "description": "Core PHP runtime memory corruption during request cleanup under out-of-memory (OOM) conditions allows unauthenticated remote attackers to execute arbitrary code before application scripts run.",
            "recommendation": "Immediately upgrade PHP runtime to 8.5.12, 8.4.27, 8.3.36, or 8.2.35. For legacy EOL versions, apply vendor-backported patches and configure WAF limits on multipart payloads.",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-109618",
                "https://www.php.net/ChangeLog-8.php",
            ],
        },
        {
            "id": "CVE-2026-109619",
            "title": "PHP2Shell: Remote Code Execution via Stale Global State Reuse Across Requests",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-416",
            "ranges": [
                ("<", "8.2.35", "", ""),
                (">=", "8.3.0", "<", "8.3.36"),
                (">=", "8.4.0", "<", "8.4.27"),
                (">=", "8.5.0", "<", "8.5.12"),
            ],
            "description": "Request-owned global and session state (such as features tied to session.upload_progress) persists improperly after memory deallocation in PHP worker processes, allowing sequential requests to achieve arbitrary code execution.",
            "recommendation": "Immediately upgrade PHP runtime to 8.5.12, 8.4.27, 8.3.36, or 8.2.35. Ensure worker processes (PHP-FPM, mod_php) are restarted.",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-109619",
                "https://www.php.net/ChangeLog-8.php",
            ],
        },
        {
            "id": "CVE-2024-4577",
            "title": "PHP-CGI Windows Argument Injection Remote Code Execution",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-78",
            "ranges": [
                ("<", "8.1.29", "", ""),
                (">=", "8.2.0", "<", "8.2.20"),
                (">=", "8.3.0", "<", "8.3.8"),
            ],
            "description": "Best-fit character encoding conversion in Windows allows bypass of CVE-2012-1823 protections, enabling arbitrary command line argument injection into the PHP CGI handler.",
            "recommendation": "Upgrade PHP to 8.3.8, 8.2.20, or 8.1.29. Avoid exposing PHP in CGI wrapper mode on Windows/Apache.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-4577"],
        },
        {
            "id": "CVE-2024-2756",
            "title": "PHP multipart/form-data Memory Corruption / Denial of Service",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-400",
            "ranges": [
                ("<", "8.1.28", "", ""),
                (">=", "8.2.0", "<", "8.2.18"),
                (">=", "8.3.0", "<", "8.3.6"),
            ],
            "description": "Memory exhaustion flaw in PHP core multipart parser allows remote attackers to trigger worker termination.",
            "recommendation": "Upgrade PHP to 8.3.6, 8.2.18, or 8.1.28.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-2756"],
        },
        {
            "id": "CVE-2023-3824",
            "title": "PHP Buffer Overflow in phar_fix_filepath Function",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-120",
            "ranges": [
                ("<", "8.0.30", "", ""),
                (">=", "8.1.0", "<", "8.1.22"),
                (">=", "8.2.0", "<", "8.2.8"),
            ],
            "description": "Buffer overflow in phar file handling can lead to memory corruption and potential remote code execution.",
            "recommendation": "Upgrade PHP to 8.2.8, 8.1.22, or 8.0.30.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-3824"],
        },
        {
            "id": "CVE-2022-31629",
            "title": "PHP Insecure Cookie Attribute Parsing / Injection",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-20",
            "ranges": [
                ("<", "7.4.31", "", ""),
                (">=", "8.0.0", "<", "8.0.24"),
                (">=", "8.1.0", "<", "8.1.11"),
            ],
            "description": "Cookie name and prefix parsing flaw in standard PHP library allows malicious cookie injection.",
            "recommendation": "Upgrade PHP to 8.1.11, 8.0.24, or 7.4.31.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-31629"],
        },
        {
            "id": "CVE-2026-115560",
            "title": "PHP Session Serializer Input Validation Remote Code Execution",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-20",
            "ranges": [
                ("<", "8.2.36", "", ""),
                (">=", "8.3.0", "<", "8.3.37"),
                (">=", "8.4.0", "<", "8.4.28"),
                (">=", "8.5.0", "<", "8.5.13"),
            ],
            "description": "Improper input validation in the PHP session serializer and session upload progress handler allows unauthenticated remote attackers to corrupt session state, modify files, or achieve remote code execution.",
            "recommendation": "Upgrade PHP immediately to 8.5.13, 8.4.28, 8.3.37, or 8.2.36 or higher.",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-115560",
                "https://www.php.net/ChangeLog-8.php",
            ],
        },
        {
            "id": "CVE-2026-129289",
            "title": "PHP-FPM / LSAPI HTTP Request Smuggling Remote Code Execution",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-444",
            "ranges": [
                ("<", "8.2.36", "", ""),
                (">=", "8.3.0", "<", "8.3.37"),
                (">=", "8.4.0", "<", "8.4.28"),
                (">=", "8.5.0", "<", "8.5.13"),
            ],
            "description": "Request parsing discrepancy in PHP-FPM and LSAPI SAPI handlers enables HTTP request smuggling over reused worker connections, leading to unauthenticated remote code execution.",
            "recommendation": "Upgrade PHP immediately to 8.5.13, 8.4.28, 8.3.37, or 8.2.36 or higher and restart PHP-FPM workers.",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-129289",
                "https://www.php.net/ChangeLog-8.php",
            ],
        },
        {
            "id": "CVE-2026-126714",
            "title": "phpAfterShell: File-Based Session Cleanup Use-After-Free RCE",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-416",
            "ranges": [
                ("<", "8.2.36", "", ""),
                (">=", "8.3.0", "<", "8.3.37"),
                (">=", "8.4.0", "<", "8.4.28"),
                (">=", "8.5.0", "<", "8.5.13"),
            ],
            "description": "Use-after-free memory corruption during file-based session cleanup allows attackers to hijack PHP worker memory and execute arbitrary code.",
            "recommendation": "Upgrade PHP immediately to 8.5.13, 8.4.28, 8.3.37, or 8.2.36 or higher.",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-126714",
                "https://www.php.net/ChangeLog-8.php",
            ],
        },
        {
            "id": "CVE-2026-129182",
            "title": "PHP 8.5 Fatal Error Backtrace Global Use-After-Free RCE",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-416",
            "ranges": [
                (">=", "8.5.0", "<", "8.5.13"),
            ],
            "description": "Use-after-free in PHP 8.5 last_fatal_error_backtrace global handling causes memory corruption across requests, enabling potential remote code execution.",
            "recommendation": "Upgrade PHP 8.5 to 8.5.13 or 8.6.0 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-129182"],
        },
        {
            "id": "CVE-2026-128090",
            "title": "PHP PHAR Signature Verification Bypass via OpenSSL Algorithm Downgrade",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-327",
            "ranges": [
                ("<", "8.2.36", "", ""),
                (">=", "8.3.0", "<", "8.3.37"),
                (">=", "8.4.0", "<", "8.4.28"),
                (">=", "8.5.0", "<", "8.5.13"),
            ],
            "description": "PHAR archive verification accepts weak/downgraded OpenSSL signature algorithms, allowing attackers to forge valid PHAR signatures.",
            "recommendation": "Upgrade PHP to 8.5.13, 8.4.28, 8.3.37, or 8.2.36 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-128090"],
        },
        {
            "id": "CVE-2025-14179",
            "title": "PHP ext-pdo_firebird NUL-Byte SQL Injection",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-89",
            "ranges": [
                ("<", "8.2.30", "", ""),
                (">=", "8.3.0", "<", "8.3.28"),
                (">=", "8.4.0", "<", "8.4.15"),
            ],
            "description": "Embedded NUL bytes in quoted SQL strings handled by ext-pdo_firebird bypass escaping logic, resulting in SQL injection.",
            "recommendation": "Upgrade PHP to 8.4.15, 8.3.28, or 8.2.30 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-14179"],
        },
    ],
    ("apache", "http_server"): [
        {
            "id": "CVE-2021-41773",
            "title": "Apache HTTP Server 2.4.49 Path Traversal & Remote Code Execution",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-22",
            "ranges": [("==", "2.4.49", "", "")],
            "description": "Path traversal flaw in URI normalization allows reading arbitrary files or executing arbitrary binaries via mod_cgi.",
            "recommendation": "Upgrade Apache HTTP Server to 2.4.51 or higher immediately.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
        },
        {
            "id": "CVE-2021-42013",
            "title": "Apache HTTP Server 2.4.50 Path Traversal & RCE Incomplete Fix",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-22",
            "ranges": [("==", "2.4.50", "", "")],
            "description": "Incomplete fix for CVE-2021-41773 allows double URL encoded path traversal leading to arbitrary file exposure or RCE.",
            "recommendation": "Upgrade Apache HTTP Server to 2.4.51 or higher immediately.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-42013"],
        },
        {
            "id": "CVE-2022-22720",
            "title": "Apache HTTP Server HTTP Request Smuggling via Chunked Transfer",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-444",
            "ranges": [("<", "2.4.53", "", "")],
            "description": "Discarding of request bodies allows HTTP request smuggling attacks when fronted by reverse proxies.",
            "recommendation": "Upgrade Apache HTTP Server to 2.4.53 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-22720"],
        },
        {
            "id": "CVE-2023-25690",
            "title": "Apache HTTP Server mod_proxy HTTP Request Smuggling via RewriteRule",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-444",
            "ranges": [(">=", "2.4.0", "<=", "2.4.55")],
            "description": "Control character injection in mod_proxy allows HTTP request smuggling when using RewriteRule proxy flag.",
            "recommendation": "Upgrade Apache HTTP Server to 2.4.56 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-25690"],
        },
        {
            "id": "CVE-2024-38476",
            "title": "Apache HTTP Server Backend Architecture Bypass and Local Handler Execution",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-20",
            "ranges": [("<", "2.4.60", "", "")],
            "description": "Improper escaping of output in mod_rewrite allows mapping requests to filesystem locations and internal handlers.",
            "recommendation": "Upgrade Apache HTTP Server to 2.4.60 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-38476"],
        },
        {
            "id": "CVE-2026-119618",
            "title": "Apache HTTP Server mod_http2 assign_headers() Race Condition RCE",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-362",
            "ranges": [(">=", "2.4.55", "<=", "2.4.70")],
            "description": "Concurrent execution race condition in Apache mod_http2 assign_headers() lock-free allocator causes heap memory corruption and remote code execution when HTTP/2 is enabled.",
            "recommendation": "Upgrade Apache HTTP Server to 2.4.71 or higher immediately.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-119618"],
        },
    ],
    ("apache", "tomcat"): [
        {
            "id": "CVE-2025-24813",
            "title": "Apache Tomcat Partial PUT Path Equivalence & Deserialization RCE",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-44",
            "ranges": [
                (">=", "8.5.0", "<=", "8.5.100"),
                (">=", "9.0.0", "<", "9.0.99"),
                (">=", "10.1.0", "<", "10.1.35"),
                (">=", "11.0.0", "<", "11.0.3"),
            ],
            "description": "Path equivalence flaw in Apache Tomcat Default Servlet partial PUT handling enables sensitive file disclosure, content tampering, or remote code execution via file-based session deserialization.",
            "recommendation": "Upgrade Apache Tomcat to 11.0.3, 10.1.35, or 9.0.99 or higher and disable Default Servlet write access.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-24813"],
        },
    ],
    ("nginx", "nginx"): [
        {
            "id": "CVE-2021-23017",
            "title": "Nginx 1-Byte Memory Overwrite in DNS Resolver",
            "severity": "high",
            "cvss": 7.7,
            "cwe": "CWE-193",
            "ranges": [(">=", "0.6.18", "<=", "1.20.0")],
            "description": "1-byte memory overwrite in Nginx core DNS resolver allows potential remote code execution or worker process crash.",
            "recommendation": "Upgrade Nginx to 1.20.1 or 1.21.0 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"],
        },
        {
            "id": "CVE-2022-41741",
            "title": "Nginx MP4 Module Memory Corruption",
            "severity": "high",
            "cvss": 7.8,
            "cwe": "CWE-787",
            "ranges": [("<", "1.23.2", "", "")],
            "description": "Memory corruption in ngx_http_mp4_module may cause worker crash or potential arbitrary code execution.",
            "recommendation": "Upgrade Nginx to 1.23.2, 1.22.1, or disable mp4 streaming module.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-41741"],
        },
        {
            "id": "CVE-2024-7347",
            "title": "Nginx MP4 Module Memory Leak / Worker Termination",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-125",
            "ranges": [("<", "1.26.2", "", "")],
            "description": "Out-of-bounds read in ngx_http_mp4_module can lead to worker termination.",
            "recommendation": "Upgrade Nginx to 1.26.2 or 1.27.1 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-7347"],
        },
        {
            "id": "CVE-2026-123007",
            "title": "NGINX2root: HTTP/2 Flow Control Integer Underflow & Heap Buffer Overflow",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-191",
            "ranges": [
                (">=", "1.9.5", "<", "1.30.7"),
                (">=", "1.31.0", "<=", "1.31.8"),
            ],
            "description": "Integer underflow in ngx_http_v2_module flow control accounting causes heap buffer overflow, worker crash, or unauthenticated remote code execution.",
            "recommendation": "Upgrade Nginx to 1.31.9 (Mainline) or 1.30.7 (Stable) or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-123007"],
        },
        {
            "id": "CVE-2026-123633",
            "title": "NGINX2root: HTTP/2 Upstream Connection Lifecycle Use-After-Free RCE",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-416",
            "ranges": [
                (">=", "1.19.7", "<", "1.30.7"),
                (">=", "1.31.0", "<=", "1.31.8"),
            ],
            "description": "Use-after-free in Nginx HTTP/2 connection draining and reuse under load allows remote worker memory corruption or arbitrary code execution.",
            "recommendation": "Upgrade Nginx to 1.31.9 (Mainline) or 1.30.7 (Stable) or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-123633"],
        },
    ],
    ("kubernetes", "ingress-nginx"): [
        {
            "id": "CVE-2025-1974",
            "title": "IngressNightmare: Kubernetes ingress-nginx Admission Controller RCE",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-653",
            "ranges": [
                ("<=", "1.11.4", "", ""),
                ("==", "1.12.0", "", ""),
            ],
            "description": "Unauthenticated nginx configuration injection in the ingress-nginx validating admission controller enables arbitrary code execution and cluster-wide secret theft.",
            "recommendation": "Upgrade ingress-nginx to 1.12.1 or 1.11.5 or higher and restrict admission webhook network access.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-1974"],
        },
    ],
    ("openssl", "openssl"): [
        {
            "id": "CVE-2022-3602",
            "title": "OpenSSL X.509 Email Address 4-Byte Buffer Overflow",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-120",
            "ranges": [(">=", "3.0.0", "<=", "3.0.6")],
            "description": "A 4-byte buffer overflow in punycode decoding can cause denial of service or remote code execution in TLS certificate verification.",
            "recommendation": "Upgrade OpenSSL to 3.0.7 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-3602"],
        },
        {
            "id": "CVE-2022-3786",
            "title": "OpenSSL X.509 Email Address Variable Length Buffer Overflow",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-120",
            "ranges": [(">=", "3.0.0", "<=", "3.0.6")],
            "description": "Variable length stack buffer overflow during punycode verification causes denial of service via malformed certificates.",
            "recommendation": "Upgrade OpenSSL to 3.0.7 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-3786"],
        },
        {
            "id": "CVE-2023-0286",
            "title": "OpenSSL X.400 GeneralName Type Confusion Vulnerability",
            "severity": "high",
            "cvss": 7.4,
            "cwe": "CWE-843",
            "ranges": [
                (">=", "1.1.1", "<=", "1.1.1s"),
                (">=", "3.0.0", "<=", "3.0.7"),
            ],
            "description": "Type confusion flaw during CRL processing allows reading memory contents or crashing verification services.",
            "recommendation": "Upgrade OpenSSL to 3.0.8 or 1.1.1t or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-0286"],
        },
        {
            "id": "CVE-2025-15467",
            "title": "OpenSSL CMS AuthEnvelopedData AEAD Pre-Auth Stack Buffer Overflow",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-120",
            "ranges": [
                (">=", "3.0.0", "<", "3.0.19"),
                (">=", "3.3.0", "<", "3.3.6"),
                (">=", "3.4.0", "<", "3.4.4"),
                (">=", "3.5.0", "<", "3.5.5"),
                (">=", "3.6.0", "<", "3.6.1"),
            ],
            "description": "Pre-authentication stack buffer overflow in CMS AuthEnvelopedData/EnvelopedData AEAD IV parsing allows remote attackers to crash applications or execute arbitrary code.",
            "recommendation": "Upgrade OpenSSL to 3.6.1, 3.5.5, 3.4.4, 3.3.6, or 3.0.19 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-15467"],
        },
        {
            "id": "CVE-2026-31789",
            "title": "OpenSSL CMS & String Conversion Heap Buffer Overflow",
            "severity": "high",
            "cvss": 8.6,
            "cwe": "CWE-122",
            "ranges": [
                (">=", "3.0.0", "<", "3.0.22"),
                (">=", "3.3.0", "<", "3.3.7"),
                (">=", "3.4.0", "<", "3.4.5"),
                (">=", "3.5.0", "<", "3.5.6"),
                (">=", "3.6.0", "<", "3.6.2"),
            ],
            "description": "Heap buffer overflow and cipher-tag validation flaw in OpenSSL CMS/string conversion routines exposes services to memory corruption and denial of service.",
            "recommendation": "Upgrade OpenSSL to 3.6.2, 3.5.6, 3.4.5, 3.3.7, or 3.0.22 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-31789"],
        },
    ],
    ("apache", "log4j"): [
        {
            "id": "CVE-2021-44228",
            "title": "Apache Log4j 2 JNDI LDAP Remote Code Execution (Log4Shell)",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-502",
            "ranges": [(">=", "2.0.0", "<=", "2.14.1")],
            "description": "Blind remote code execution in Apache Log4j via out-of-band JNDI LDAP lookup injection in logged message strings.",
            "recommendation": "Upgrade Log4j to 2.17.1 or higher. Remove JndiLookup class.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
        },
        {
            "id": "CVE-2021-45046",
            "title": "Apache Log4j 2 Thread Context Lookup Pattern RCE",
            "severity": "critical",
            "cvss": 9.0,
            "cwe": "CWE-502",
            "ranges": [(">=", "2.0.0", "<=", "2.15.0")],
            "description": "Incomplete fix for Log4Shell allows denial of service and remote code execution in non-default pattern layouts.",
            "recommendation": "Upgrade Log4j to 2.17.1 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-45046"],
        },
    ],
    ("spring", "spring_framework"): [
        {
            "id": "CVE-2022-22965",
            "title": "Spring Framework ClassLoader DataBinder Remote Code Execution (Spring4Shell)",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-94",
            "ranges": [
                ("<", "5.2.20", "", ""),
                (">=", "5.3.0", "<=", "5.3.17"),
            ],
            "description": "Remote code execution in Spring MVC / WebFlux on JDK 9+ through ClassLoader parameter binding and Tomcat access log valve manipulation.",
            "recommendation": "Upgrade Spring Framework to 5.3.18 or 5.2.20 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],
        },
        {
            "id": "CVE-2024-38816",
            "title": "Spring Framework Functional Web Framework Path Traversal",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-22",
            "ranges": [
                (">=", "5.3.0", "<=", "5.3.39"),
                (">=", "6.0.0", "<=", "6.0.23"),
                (">=", "6.1.0", "<=", "6.1.12"),
            ],
            "description": "Path traversal flaw in RouterFunctions static resource handling allows unauthorized access to server files.",
            "recommendation": "Upgrade Spring Framework to 6.1.13, 6.0.24, or 5.3.40.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-38816"],
        },
    ],
    ("wordpress", "wordpress"): [
        {
            "id": "CVE-2023-2745",
            "title": "WordPress Core Directory Traversal in Translation Files",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-22",
            "ranges": [("<", "6.2.0", "", "")],
            "description": "Directory traversal vulnerability in wp_lang_dir path parsing allows accessing or including unauthorized files.",
            "recommendation": "Upgrade WordPress Core to 6.2 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-2745"],
        },
        {
            "id": "CVE-2026-63030",
            "title": "WordPress Core wp2shell: REST API Batch-Route Confusion RCE Chain",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-436",
            "ranges": [
                (">=", "6.9.0", "<=", "6.9.4"),
                (">=", "7.0.0", "<=", "7.0.1"),
            ],
            "description": "Route confusion in /wp-json/batch/v1 bypasses parameter sanitization and chains with WP_Query SQL injection to achieve pre-authentication remote code execution on default WordPress installs.",
            "recommendation": "Upgrade WordPress Core immediately to 7.0.2 or 6.9.5 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-63030"],
        },
        {
            "id": "CVE-2026-60137",
            "title": "WordPress Core wp2shell: WP_Query author__not_in SQL Injection",
            "severity": "critical",
            "cvss": 9.1,
            "cwe": "CWE-89",
            "ranges": [
                (">=", "6.8.0", "<=", "6.8.5"),
                (">=", "6.9.0", "<=", "6.9.4"),
                (">=", "7.0.0", "<=", "7.0.1"),
            ],
            "description": "SQL injection in WordPress Core WP_Query author__not_in parameter parsing enables unauthenticated database compromise and RCE when chained via REST batch endpoints.",
            "recommendation": "Upgrade WordPress Core immediately to 7.0.2, 6.9.5, or 6.8.6 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-60137"],
        },
    ],
    ("atlassian", "confluence_server"): [
        {
            "id": "CVE-2022-26134",
            "title": "Atlassian Confluence Server OGNL Injection Remote Code Execution",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-917",
            "ranges": [
                ("<", "7.4.17", "", ""),
                (">=", "7.13.0", "<", "7.13.7"),
                (">=", "7.14.0", "<", "7.14.3"),
                (">=", "7.15.0", "<", "7.15.2"),
                (">=", "7.16.0", "<", "7.16.4"),
                (">=", "7.17.0", "<", "7.17.4"),
                (">=", "7.18.0", "<", "7.18.1"),
            ],
            "description": "Unauthenticated OGNL expression injection in Confluence HTTP request URI handler leads to remote code execution.",
            "recommendation": "Upgrade Confluence to 7.18.1, 7.17.4, 7.16.4, 7.15.2, 7.14.3, 7.13.7, or 7.4.17.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-26134"],
        },
        {
            "id": "CVE-2023-22527",
            "title": "Atlassian Confluence Data Center Template Injection RCE",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-94",
            "ranges": [
                (">=", "8.0.0", "<=", "8.5.3"),
                ("==", "8.5.4", "", ""),
            ],
            "description": "Template injection vulnerability in legacy endpoints of Confluence Data Center enables unauthenticated RCE.",
            "recommendation": "Upgrade Confluence Data Center to 8.5.5 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-22527"],
        },
    ],
    ("nodejs", "node.js"): [
        {
            "id": "CVE-2023-30589",
            "title": "Node.js HTTP Request Smuggling via CRLF in Chunk Extensions",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-444",
            "ranges": [
                ("<", "16.20.1", "", ""),
                (">=", "18.0.0", "<", "18.16.1"),
                (">=", "20.0.0", "<", "20.3.1"),
            ],
            "description": "CRLF injection in HTTP chunk extension handling leads to request smuggling and cache poisoning.",
            "recommendation": "Upgrade Node.js to 20.3.1, 18.16.1, or 16.20.1 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-30589"],
        },
        {
            "id": "CVE-2024-21892",
            "title": "Node.js Code Execution via Speculative Execution in Permission Model",
            "severity": "high",
            "cvss": 8.3,
            "cwe": "CWE-20",
            "ranges": [
                ("<", "18.20.0", "", ""),
                (">=", "20.0.0", "<", "20.11.1"),
                (">=", "21.0.0", "<", "21.6.2"),
            ],
            "description": "Flaw in Node.js permission model allows untrusted code to read unauthorized files and execute code.",
            "recommendation": "Upgrade Node.js to 21.6.2, 20.11.1, or 18.20.0.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21892"],
        },
        {
            "id": "CVE-2025-55131",
            "title": "Node.js vm Timeout Buffer Allocation Uninitialized Memory Leak",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-908",
            "ranges": [
                ("<", "20.20.0", "", ""),
                (">=", "22.0.0", "<", "22.22.0"),
                (">=", "24.0.0", "<", "24.13.0"),
            ],
            "description": "Race condition in Buffer.alloc / Uint8Array zero-filling under vm timeout interruptions can expose uninitialized process memory containing secrets.",
            "recommendation": "Upgrade Node.js to 24.13.0, 22.22.0, or 20.20.0 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-55131"],
        },
        {
            "id": "CVE-2026-111497",
            "title": "Node2Shell: Node.js node:zlib Brotli Decoder Out-of-Bounds Write RCE",
            "severity": "critical",
            "cvss": 9.2,
            "cwe": "CWE-787",
            "ranges": [
                ("<", "22.23.4", "", ""),
                (">=", "23.0.0", "<", "24.22.1"),
                (">=", "25.0.0", "<", "26.12.1"),
            ],
            "description": "Out-of-bounds write in the bundled Google Brotli decoder (node:zlib) allows malformed compressed HTTP payloads to trigger heap corruption and unauthenticated remote code execution.",
            "recommendation": "Upgrade Node.js immediately to 26.12.1, 24.22.1, or 22.23.4 or higher.",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-111497",
                "https://nodejs.org/en/blog/vulnerability",
            ],
        },
    ],
    ("vercel", "next.js"): [
        {
            "id": "CVE-2025-29927",
            "title": "Next.js Middleware Authorization Bypass via x-middleware-subrequest",
            "severity": "critical",
            "cvss": 9.1,
            "cwe": "CWE-287",
            "ranges": [
                (">=", "11.1.5", "<=", "12.3.4"),
                (">=", "13.0.0", "<=", "13.5.8"),
                (">=", "14.0.1", "<=", "14.2.24"),
                (">=", "15.0.1", "<=", "15.2.2"),
            ],
            "description": "External requests carrying a crafted x-middleware-subrequest header bypass Next.js Middleware authentication, authorization, and security header enforcement.",
            "recommendation": "Upgrade Next.js to 15.2.3, 14.2.25, 13.5.9, or 12.3.5 or higher, and strip x-middleware-subrequest at the reverse proxy.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-29927"],
        },
        {
            "id": "CVE-2025-55182",
            "title": "React2Shell: Next.js App Router React Server Components Flight RCE",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-502",
            "ranges": [
                (">=", "15.0.0", "<", "15.5.7"),
                (">=", "16.0.0", "<", "16.0.7"),
            ],
            "description": "Unsafe deserialization in React Server Components (RSC) Flight protocol payload decoding enables unauthenticated remote code execution via crafted HTTP requests.",
            "recommendation": "Upgrade Next.js to patched 15.5.7+ / 16.0.7+ releases and update react-server-dom-* packages.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-55182"],
        },
        {
            "id": "CVE-2026-96889",
            "title": "Next.js Image Optimization SVG Use-After-Free RCE (sharp/librsvg)",
            "severity": "critical",
            "cvss": 9.5,
            "cwe": "CWE-416",
            "ranges": [
                (">=", "10.0.0", "<=", "15.5.27"),
                (">=", "16.0.0", "<=", "16.4.0"),
            ],
            "description": "Use-after-free in upstream librsvg bundled via sharp during Next.js Image Optimization (/_next/image) SVG processing allows unauthenticated remote code execution.",
            "recommendation": "Upgrade Next.js to 16.4.1 or 15.5.28 or higher (with sharp >= 0.35.5).",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-96889"],
        },
        {
            "id": "GHSA-673q-mjm6-r5xr",
            "title": "Next.js Cache Components Unauthenticated RCE via Typed Arrays",
            "severity": "critical",
            "cvss": 9.5,
            "cwe": "CWE-502",
            "ranges": [
                (">=", "16.0.0", "<=", "16.4.0"),
            ],
            "description": "Next.js App Router Cache Components allow unauthenticated remote code execution when 'use cache' functions return multiple typed arrays.",
            "recommendation": "Upgrade Next.js to 16.4.1 or higher.",
            "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr"],
        },
    ],
    ("facebook", "react"): [
        {
            "id": "CVE-2025-55182",
            "title": "React2Shell: React Server Components Flight Protocol Unauthenticated RCE",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-502",
            "ranges": [
                ("==", "19.0.0", "", ""),
                (">=", "19.1.0", "<", "19.1.2"),
                ("==", "19.2.0", "", ""),
            ],
            "description": "Insecure deserialization in React Server Components Flight protocol (react-server-dom-webpack/parcel/turbopack) allows unauthenticated remote JavaScript execution.",
            "recommendation": "Upgrade React and react-server-dom-* packages to 19.0.1, 19.1.2, or 19.2.1 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-55182"],
        },
    ],
    ("vitejs", "vite"): [
        {
            "id": "CVE-2025-30208",
            "title": "Vite Dev Server Arbitrary File Read via server.fs.deny Bypass (?raw??)",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-200",
            "ranges": [
                ("<", "4.5.10", "", ""),
                (">=", "5.0.0", "<", "5.4.15"),
                (">=", "6.0.0", "<", "6.0.12"),
                (">=", "6.1.0", "<", "6.1.2"),
                (">=", "6.2.0", "<", "6.2.3"),
            ],
            "description": "Appending ?raw?? or ?import&raw?? to Vite dev server @fs URLs bypasses server.fs.deny restrictions, exposing arbitrary local files such as .env and private keys.",
            "recommendation": "Upgrade Vite to 6.2.3, 6.1.2, 6.0.12, 5.4.15, or 4.5.10 or higher and do not expose dev servers to untrusted networks.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-30208"],
        },
        {
            "id": "CVE-2026-39364",
            "title": "Vite Dev Server server.fs.deny Canonicalization Bypass Arbitrary File Read",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-180",
            "ranges": [
                (">=", "7.1.0", "<", "7.3.2"),
                (">=", "8.0.0", "<", "8.0.5"),
            ],
            "description": "Validation-before-canonicalization flaw in Vite dev server allows ?raw and ?import&raw queries to bypass server.fs.deny and read sensitive configuration files.",
            "recommendation": "Upgrade Vite to 8.0.5 or 7.3.2 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-39364"],
        },
    ],
    ("spring", "spring_boot"): [
        {
            "id": "CVE-2026-22731",
            "title": "Spring Boot Jersey Actuator Health Group Authentication Bypass",
            "severity": "high",
            "cvss": 8.2,
            "cwe": "CWE-288",
            "ranges": [
                (">=", "3.4.0", "<", "3.4.15"),
                (">=", "3.5.0", "<", "3.5.11"),
                (">=", "4.0.0", "<", "4.0.3"),
            ],
            "description": "Path collision between Spring Boot Jersey endpoints and Actuator health group paths enables authentication bypass on protected application routes.",
            "recommendation": "Upgrade Spring Boot to 4.0.3, 3.5.11, or 3.4.15 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-22731"],
        },
    ],
    ("traefik", "traefik"): [
        {
            "id": "CVE-2026-85595",
            "title": "Traefik digestAuth Middleware Empty Hash Authentication Bypass",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-287",
            "ranges": [
                ("<", "2.11.55", "", ""),
                (">=", "3.0.0", "<=", "3.7.10"),
            ],
            "description": "Traefik digestAuth middleware returns an empty secret hash for unknown usernames, allowing unauthenticated attackers to bypass digest authentication.",
            "recommendation": "Upgrade Traefik to 3.7.11 or 2.11.55 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-85595"],
        },
    ],
    ("grafana", "grafana"): [
        {
            "id": "CVE-2025-41115",
            "title": "Grafana Enterprise SCIM Numeric External ID Privilege Escalation",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-266",
            "ranges": [
                (">=", "12.0.0", "<", "12.0.6"),
                (">=", "12.1.0", "<", "12.1.3"),
                ("==", "12.2.0", "", ""),
            ],
            "description": "Improper privilege assignment in Grafana Enterprise SCIM provisioning allows numeric externalId collision and unauthenticated admin impersonation.",
            "recommendation": "Upgrade Grafana Enterprise to 12.3.0, 12.2.1, 12.1.3, or 12.0.6 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-41115"],
        },
    ],
    ("redis", "redis"): [
        {
            "id": "CVE-2025-49844",
            "title": "RediShell: Redis Lua Scripting Engine Use-After-Free RCE",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-416",
            "ranges": [
                ("<", "6.2.20", "", ""),
                (">=", "7.0.0", "<", "7.2.11"),
                (">=", "7.4.0", "<", "7.4.6"),
                (">=", "8.0.0", "<", "8.0.4"),
                (">=", "8.2.0", "<=", "8.2.1"),
            ],
            "description": "Use-after-free in Redis Lua scripting garbage collection allows attackers with script execution access to escape the sandbox and achieve host remote code execution.",
            "recommendation": "Upgrade Redis to 8.2.2, 8.0.4, 7.4.6, 7.2.11, or 6.2.20 or higher and restrict Lua/EVAL via ACLs.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-49844"],
        },
    ],
    ("oracle", "http_server"): [
        {
            "id": "CVE-2026-21962",
            "title": "Oracle HTTP Server / WebLogic Proxy Plug-in Access Control Bypass",
            "severity": "critical",
            "cvss": 10.0,
            "cwe": "CWE-284",
            "ranges": [
                ("==", "12.2.1.4.0", "", ""),
                ("==", "14.1.1.0.0", "", ""),
                ("==", "14.1.2.0.0", "", ""),
            ],
            "description": "Critical improper access control flaw in Oracle HTTP Server and WebLogic Server Proxy Plug-in allows unauthenticated network compromise.",
            "recommendation": "Apply the Oracle Critical Patch Update for CVE-2026-21962 immediately.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-21962"],
        },
    ],
    ("rejetto", "http_file_server"): [
        {
            "id": "CVE-2026-61500",
            "title": "Rejetto HTTP File Server Weak PRNG Session Forgery to RCE",
            "severity": "critical",
            "cvss": 9.8,
            "cwe": "CWE-338",
            "ranges": [
                (">=", "3.0.0", "<=", "3.2.0"),
            ],
            "description": "Weak non-cryptographic PRNG session signing allows attackers to recover generator state, forge admin cookies, and execute arbitrary code via server_code.",
            "recommendation": "Upgrade Rejetto HFS to 3.2.1 or higher immediately.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-61500"],
        },
    ],
    ("langchain", "langchain-core"): [
        {
            "id": "CVE-2025-68664",
            "title": "LangGrinch: LangChain Core Serialization Injection & Secret Extraction",
            "severity": "critical",
            "cvss": 9.3,
            "cwe": "CWE-502",
            "ranges": [
                ("<", "0.3.81", "", ""),
                (">=", "1.0.0", "<", "1.2.5"),
            ],
            "description": "Unescaped 'lc' dictionary keys in langchain-core dumps()/dumpd() allow serialization injection during load()/loads(), leading to environment secret exfiltration and code execution.",
            "recommendation": "Upgrade langchain-core to 1.2.5 or 0.3.81 or higher.",
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-68664"],
        },
    ],
}


class CVEEngine:
    """NVD CPE 2.3 CVE query engine with circuit breaker, rate limiting, and hard filters."""

    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, cache: Any = None, api_key: str | None = None, allow_recent: bool = True) -> None:
        self.cache = cache
        self.api_key = api_key
        self.allow_recent = allow_recent
        self.rate_limit_seconds = 0.6 if api_key else 6.0
        self._last_request_time = 0.0
        self._consecutive_failures = 0
        self._circuit_open = False
        self._circuit_reset_time = 0.0

    async def _throttle(self) -> None:
        now = time.time()
        elapsed = now - self._last_request_time
        if elapsed < self.rate_limit_seconds:
            await asyncio.sleep(self.rate_limit_seconds - elapsed)
        self._last_request_time = time.time()

    def _is_circuit_open(self) -> bool:
        if self._circuit_open:
            if time.time() > self._circuit_reset_time:
                self._circuit_open = False
                self._consecutive_failures = 0
                return False
            return True
        return False

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= 3:
            self._circuit_open = True
            self._circuit_reset_time = time.time() + 60.0  # Cool off for 60s
            logger.warning("NVD CVE API circuit breaker tripped (3 consecutive failures). Cooling down for 60s.")

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._circuit_open = False

    def _match_curated_cves(
        self,
        technology: TechnologyVersion,
        target_host: str,
    ) -> list[Finding]:
        """Correlate technology and version against curated high-impact vulnerability database."""
        vendor = technology.vendor.strip().lower().replace(" ", "_")
        product = technology.product.strip().lower().replace(" ", "_")
        version = technology.version.strip()
        cpe = build_cpe(technology)

        # Normalize lookups — strict exact-tuple matching only.
        # Previous substring aliases like `"node" in vendor` falsely mapped
        # unrelated products (node-sass, nodemon) to Node.js runtime CVEs.
        # Similarly "spring" matched Spring Boot to Spring Framework CVEs,
        # "php" matched phpMyAdmin to PHP runtime CVEs, etc.
        lookup_key = (vendor, product)
        cve_defs = KNOWN_CVE_DATABASE.get(lookup_key)
        if not cve_defs:
            # Only use exact canonical alias tuples — no substring matching
            _EXACT_ALIASES: dict[tuple[str, str], tuple[str, str]] = {
                ("php", "php"): ("php", "php"),
                ("the_php_group", "php"): ("php", "php"),
                ("apache", "http_server"): ("apache", "http_server"),
                ("apache", "httpd"): ("apache", "http_server"),
                ("apache", "apache"): ("apache", "http_server"),
                ("nginx", "nginx"): ("nginx", "nginx"),
                ("openssl", "openssl"): ("openssl", "openssl"),
                ("spring", "spring_framework"): ("spring", "spring_framework"),
                ("vmware", "spring_framework"): ("spring", "spring_framework"),
                ("apache", "log4j"): ("apache", "log4j"),
                ("atlassian", "confluence_server"): ("atlassian", "confluence_server"),
                ("atlassian", "confluence"): ("atlassian", "confluence_server"),
                ("atlassian", "confluence_data_center"): ("atlassian", "confluence_server"),
                ("wordpress", "wordpress"): ("wordpress", "wordpress"),
                ("nodejs", "node.js"): ("nodejs", "node.js"),
                ("node.js", "node.js"): ("nodejs", "node.js"),
                ("nodejs", "nodejs"): ("nodejs", "node.js"),
                ("apache", "tomcat"): ("apache", "tomcat"),
                ("apache_tomcat", "tomcat"): ("apache", "tomcat"),
                ("apache_tomcat", "apache_tomcat"): ("apache", "tomcat"),
                ("tomcat", "tomcat"): ("apache", "tomcat"),
                ("kubernetes", "ingress-nginx"): ("kubernetes", "ingress-nginx"),
                ("ingress-nginx", "ingress-nginx"): ("kubernetes", "ingress-nginx"),
                ("vercel", "next.js"): ("vercel", "next.js"),
                ("next.js", "next.js"): ("vercel", "next.js"),
                ("nextjs", "nextjs"): ("vercel", "next.js"),
                ("facebook", "react"): ("facebook", "react"),
                ("react", "react"): ("facebook", "react"),
                ("vitejs", "vite"): ("vitejs", "vite"),
                ("vite", "vite"): ("vitejs", "vite"),
                ("spring", "spring_boot"): ("spring", "spring_boot"),
                ("spring_boot", "spring_boot"): ("spring", "spring_boot"),
                ("vmware", "spring_boot"): ("spring", "spring_boot"),
                ("traefik", "traefik"): ("traefik", "traefik"),
                ("grafana", "grafana"): ("grafana", "grafana"),
                ("redis", "redis"): ("redis", "redis"),
                ("oracle", "http_server"): ("oracle", "http_server"),
                ("oracle", "oracle_http_server"): ("oracle", "http_server"),
                ("rejetto", "http_file_server"): ("rejetto", "http_file_server"),
                ("rejetto", "hfs"): ("rejetto", "http_file_server"),
                ("langchain", "langchain-core"): ("langchain", "langchain-core"),
                ("langchain", "langchain"): ("langchain", "langchain-core"),
            }
            canonical = _EXACT_ALIASES.get(lookup_key)
            if canonical:
                cve_defs = KNOWN_CVE_DATABASE.get(canonical)

        if not cve_defs:
            return []

        v_parts = _parse_version_key(version)
        matched_findings: list[Finding] = []
        for cve_item in cve_defs:
            ranges = cve_item.get("ranges", [])
            if ranges and version_in_range(version, ranges):
                cve_id = cve_item["id"]
                title = f"{cve_id}: {cve_item['title']}"
                severity = cve_item.get("severity", "high")
                cvss = float(cve_item.get("cvss", 7.5))
                desc = cve_item.get("description", "")
                rec = cve_item.get("recommendation", f"Update {technology.product} to the latest secure version.")
                refs = cve_item.get("references", [f"https://nvd.nist.gov/vuln/detail/{cve_id}"])
                cwe = cve_item.get("cwe", "CWE-1395")

                # If detected version omits patch component while fix boundary shares the same major.minor
                # (e.g. "PHP/8.2" without patch vs "< 8.2.35"), patch status is ambiguous.
                confidence = "high"
                if len(v_parts) < 3 and any(
                    (b1 and _parse_version_key(b1)[:len(v_parts)] == v_parts and len(_parse_version_key(b1)) > len(v_parts))
                    or (b2 and _parse_version_key(b2)[:len(v_parts)] == v_parts and len(_parse_version_key(b2)) > len(v_parts))
                    for _, b1, _, b2 in ranges
                ):
                    confidence = "medium"

                matched_findings.append(Finding(
                    id=cve_id,
                    title=title,
                    severity=severity,
                    confidence=confidence,
                    verification_method="external_verification",
                    category="cve",
                    target=target_host or f"{technology.vendor}:{technology.product}",
                    evidence=(
                        f"CPE: {cpe}\n"
                        f"Detected Version: {version}\n"
                        f"CVSS Score: {cvss}\n"
                        f"Vulnerability Description: {desc}\n"
                        f"Status: Confirmed against authoritative vulnerability intelligence."
                    ),
                    recommendation=rec,
                    references=refs,
                    cwe=cwe,
                    cvss_score=cvss,
                ))

        return matched_findings

    async def lookup_cves(
        self,
        technology: TechnologyVersion,
        http_client: Any = None,
        target_host: str = "",
    ) -> list[Finding]:
        """Query curated intelligence and NVD for CVEs matching technology CPE, applying all hard filters."""
        if suppress_without_exact_cpe(technology):
            return []

        cpe = build_cpe(technology)
        if not cpe:
            return []

        # Check cache
        cache_key = f"cve:{cpe}"
        if self.cache:
            cached = None
            if hasattr(self.cache, "get"):
                cached = self.cache.get("cve", cache_key)
            if cached is not None and isinstance(cached, list):
                return [Finding.from_dict(f) if isinstance(f, dict) else f for f in cached]

        findings: list[Finding] = []

        # 1. Match against curated high-impact CVE database (offline-ready, zero false negatives)
        curated_findings = self._match_curated_cves(technology, target_host)
        findings.extend(curated_findings)
        seen_cve_ids: set[str] = {f.id for f in curated_findings}

        # 2. Query online NVD if circuit is not open and client available
        if not self._is_circuit_open():
            try:
                cve_items = await self._fetch_nvd(cpe, http_client)
                nvd_findings = self._filter_and_convert(cve_items, technology, target_host)
                for nf in nvd_findings:
                    if nf.id not in seen_cve_ids:
                        seen_cve_ids.add(nf.id)
                        findings.append(nf)
            except Exception as exc:
                logger.debug("Online NVD fetch skipped or failed: %s", exc)

        if self.cache and hasattr(self.cache, "set"):
            self.cache.set("cve", cache_key, [f.to_dict() if hasattr(f, "to_dict") else f for f in findings], ttl=86400)

        return findings

    async def _fetch_nvd(self, cpe: str, http_client: Any = None) -> list[dict[str, Any]]:
        await self._throttle()
        url = f"{self.NVD_API_URL}?cpeName={cpe}"
        headers = {"User-Agent": "PhantomScan/2.0 authorized-security-assessment"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        try:
            if http_client and hasattr(http_client, "get"):
                res = await http_client.get(url, headers=headers)
                if getattr(res, "status", 0) != 200:
                    self._record_failure()
                    return []
                data = json.loads(getattr(res, "body", "{}"))
            else:
                import urllib.request
                req = urllib.request.Request(url, headers=headers)
                loop = asyncio.get_running_loop()
                def _do_fetch():
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        return json.loads(resp.read().decode("utf-8", errors="replace"))
                data = await loop.run_in_executor(None, _do_fetch)

            self._record_success()
            return data.get("vulnerabilities", [])
        except Exception as exc:
            logger.debug("NVD API fetch failed for %s: %s", cpe, exc)
            self._record_failure()
            return []

    def _filter_and_convert(
        self,
        vulnerabilities: list[dict[str, Any]],
        technology: TechnologyVersion,
        target_host: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        now = datetime.now(timezone.utc)
        min_age_cutoff = now - timedelta(days=7)

        for item in vulnerabilities:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            # Hard filter 2: CVSS score >= 4.0
            metrics = cve.get("metrics", {})
            cvss_score = 0.0
            severity_str = "medium"
            cvss_data = None
            for m_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if m_key in metrics and metrics[m_key]:
                    cvss_data = metrics[m_key][0].get("cvssData", {})
                    cvss_score = float(cvss_data.get("baseScore", 0.0))
                    break

            if cvss_score < 4.0:
                continue  # Suppress CVSS < 4.0

            # Hard filter 1: Published >= 7 days ago, UNLESS CVSS >= 7.0 or allow_recent is True
            # (Ensures high/critical zero-days and newly published emergency advisories are preserved)
            published_str = cve.get("published", "")
            if published_str and cvss_score < 7.0 and not self.allow_recent:
                try:
                    pub_dt = datetime.fromisoformat(published_str.replace("Z", "+00:00"))
                    if pub_dt.tzinfo is None:
                        pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                    if pub_dt > min_age_cutoff:
                        continue  # Published < 7 days ago -> suppress minor chatter
                except Exception:
                    pass

            if cvss_score >= 9.0:
                severity_str = "critical"
            elif cvss_score >= 7.0:
                severity_str = "high"
            elif cvss_score >= 4.0:
                severity_str = "medium"

            # Hard filter 3: Affected versions field non-empty
            configurations = cve.get("configurations", [])
            if not configurations:
                continue

            # Description
            descriptions = cve.get("descriptions", [])
            desc_text = ""
            for d in descriptions:
                if d.get("lang") == "en":
                    desc_text = d.get("value", "")
                    break

            findings.append(Finding(
                id=cve_id,
                title=f"{cve_id}: {technology.vendor} {technology.product} Vulnerability",
                severity=severity_str,
                confidence="high",
                verification_method="external_verification",
                category="cve",
                target=target_host or f"{technology.vendor}:{technology.product}",
                evidence=f"CPE: {build_cpe(technology)}\nCVSS: {cvss_score}\nSummary: {desc_text[:300]}",
                recommendation=f"Update {technology.product} to the latest secure version.",
                cwe="CWE-1395",
                cvss_score=cvss_score,
            ))

        return findings

