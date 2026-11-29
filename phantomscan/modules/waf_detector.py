"""WAF block-page detection.

Identifies HTTP responses that are WAF/CDN rejection pages rather than
genuine application errors.  A response matching a WAF block signature
must be excluded from SQL injection (and other injection) confirmation
entirely — a blocked request means the payload did NOT reach the
database.
"""

from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger(__name__)


# Signatures that strongly indicate the response is a WAF/CDN block page
# rather than an application-generated error.
# Unambiguous block/challenge signatures valid regardless of HTTP status code
_ALWAYS_WAF_SIGNATURES: list[str] = [
    "attention required! | cloudflare",
    "just a moment...",
    "modsecurity action",
    "incapsula incident id",
    "sucuri website firewall",
    "has been blocked in accordance",
    "your request has been blocked",
    "token.awswaf.com",
    "awswafcookiedomainlist",
    "awswafintegration",
    "verify that you're not a robot",
    "we need to verify that you're not a robot",
    "blocked by security policy",
    "this request was blocked by the security rules",
    "sorry, you have been blocked",
    "please verify you are a human",
    "ddos protection by",
    "forbidden - fortinet",
    "barracuda waf",
]

# Status-gated signatures (only checked when HTTP status != 200 so normal 200 docs/blogs never trigger)
_ERROR_STATUS_WAF_SIGNATURES: list[str] = [
    "request blocked",
    "access denied",
    "the requested url was rejected",
    "aws waf",
    "web application firewall",
    "url filtered",
    "sonicwall",
    "f5 big-ip",
    "imperva",
    "akamai ghost",
]

BLOCK_PAGE_SIGNATURES: list[str] = _ALWAYS_WAF_SIGNATURES + _ERROR_STATUS_WAF_SIGNATURES
_LOWER_SIGNATURES: list[str] = list(BLOCK_PAGE_SIGNATURES)


def is_waf_block_page(
    body: str,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> bool:
    """Return ``True`` if *body* or *headers* look like a WAF/CDN block or challenge page.

    Considers HTTP status codes (403, 405, 406, 429, and 202 for bot challenges)
    as well as vendor-specific response headers.
    """
    if headers:
        lowered_headers = {str(k).lower(): str(v).lower() for k, v in headers.items()}
        if "x-amzn-waf-action" in lowered_headers:
            return True
        if lowered_headers.get("cf-mitigated") == "challenge":
            return True
        if "x-sucuri-id" in lowered_headers or "x-sucuri-block" in lowered_headers:
            return True

    lower_body = body.lower()
    for sig in _ALWAYS_WAF_SIGNATURES:
        if sig in lower_body:
            return True

    if status_code != 200 and len(body) < 100000:
        for sig in _ERROR_STATUS_WAF_SIGNATURES:
            if sig in lower_body:
                return True

    # 403/405/406/429 with explicit WAF block/challenge indicators (exclude generic origin 403 "forbidden"/"denied")
    if status_code in (403, 405, 406, 429) and len(body) < 10000:
        if any(kw in lower_body for kw in ("blocked", "rejected", "challenge", "robot", "captcha", "firewall", "ray id", "incident id")):
            return True

    return False


def classify_waf_response(
    body: str,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> Optional[str]:
    """Return the WAF product name if detected on a WAF response, else ``None``."""
    lowered_headers = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    if "x-amzn-waf-action" in lowered_headers:
        return "AWS WAF"
    if lowered_headers.get("cf-mitigated") == "challenge":
        return "Cloudflare"
    if "x-sucuri-id" in lowered_headers or "x-sucuri-block" in lowered_headers:
        return "Sucuri"

    if not is_waf_block_page(body, status_code, headers):
        return None

    lower = body.lower()
    mapping = {
        "cloudflare": "Cloudflare",
        "incapsula": "Imperva/Incapsula",
        "sucuri": "Sucuri",
        "modsecurity": "ModSecurity",
        "aws waf": "AWS WAF",
        "awswaf": "AWS WAF",
        "barracuda": "Barracuda",
        "f5 big-ip": "F5 BIG-IP",
        "fortinet": "Fortinet",
        "sonicwall": "SonicWall",
        "akamai": "Akamai",
        "imperva": "Imperva",
    }
    for keyword, name in mapping.items():
        if keyword in lower:
            return name
    return None


is_waf_blocked = is_waf_block_page

