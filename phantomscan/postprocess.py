"""False-positive controls, known-platform matching, and scoring."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
DEDUCTIONS = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}
DEDUCTION_CAPS = {"critical": 30, "high": 24, "medium": 18, "low": 10, "info": 0}


def load_known_platform(data_dir: Path, host: str) -> dict[str, Any] | None:
    """Load known platform context for a host or root domain."""
    path = data_dir / "known_platforms.json"
    if not path.exists():
        return None
    try:
        from phantomscan.scope import root_domain
        clean_host = host.lower().strip()
        if "://" in clean_host:
            from urllib.parse import urlparse
            clean_host = urlparse(clean_host).netloc
        if ":" in clean_host:
            clean_host = clean_host.split(":")[0]
        r_domain = root_domain(clean_host) if clean_host else ""
    except Exception:
        clean_host = host.lower().strip()
        r_domain = clean_host

    payload = json.loads(path.read_text(encoding="utf-8"))
    platforms = payload.get("platforms", {})
    import fnmatch
    if isinstance(platforms, dict):
        direct = platforms.get(clean_host) or (platforms.get(r_domain) if r_domain else None)
        if direct:
            direct.setdefault("domain", clean_host)
            return direct
        for domain, entry in platforms.items():
            aliases = set(entry.get("aliases", []))
            if (
                clean_host == domain
                or clean_host in aliases
                or clean_host.endswith(f".{domain}")
                or (r_domain and (r_domain == domain or r_domain in aliases))
                or fnmatch.fnmatchcase(clean_host, domain.lower())
                or any(fnmatch.fnmatchcase(clean_host, a.lower()) for a in aliases)
            ):
                entry.setdefault("domain", domain)
                return entry
    if isinstance(platforms, list):
        for entry in platforms:
            domain = entry.get("domain", "")
            aliases = set(entry.get("aliases", []))
            if (
                clean_host == domain
                or clean_host in aliases
                or clean_host.endswith(f".{domain}")
                or (r_domain and (r_domain == domain or r_domain in aliases))
                or fnmatch.fnmatchcase(clean_host, domain.lower())
                or any(fnmatch.fnmatchcase(clean_host, a.lower()) for a in aliases)
            ):
                return entry
    return None


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate findings by id, target, and evidence.

    Target URLs are normalised case-insensitively for the path portion
    so /Signup.aspx and /signup.aspx collapse into a single finding.
    """
    from urllib.parse import urlparse, urlunparse

    def _normalize_target(target_str: str) -> str:
        t = target_str.strip().rstrip("/")
        try:
            p = urlparse(t)
            # Lower-case the path for case-insensitive match
            return urlunparse((
                p.scheme.lower(), p.netloc.lower(), p.path.lower(),
                p.params, p.query.lower(), p.fragment,
            ))
        except Exception:
            return t.lower()

    seen: set[tuple[str, str, str]] = set()
    seen_public_google_hosts: set[str] = set()
    output: list[dict[str, Any]] = []
    for finding in findings:
        fid = str(finding.get("id", ""))
        norm_target = _normalize_target(str(finding.get("target", "")))
        norm_evidence = str(finding.get("evidence", "")).strip()
        # Collapse duplicate cross-module public Google client API key findings on the same host
        if fid in ("JS-PUBLIC-IDENTIFIER", "SC-SECRET-GOOGLE-PUBLIC-API-KEY") and "google" in str(finding.get("title", "")).lower():
            try:
                host_key = urlparse(norm_target).netloc or norm_target
            except Exception:
                host_key = norm_target
            if host_key in seen_public_google_hosts:
                continue
            seen_public_google_hosts.add(host_key)
        key = (fid, norm_target, norm_evidence)
        if key not in seen:
            seen.add(key)
            output.append(finding)
    return output



def post_process(
    findings: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    data_dir: Path,
    target_host: str,
    include_medium: bool,
    include_low: bool,
    fp_log_path: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Apply FindingGate, confidence filters, and false-positive suppression."""
    from phantomscan.modules.finding_gate import gate_finding

    platform = load_known_platform(data_dir, target_host)
    suppressed: list[dict[str, Any]] = []
    filtered: list[dict[str, Any]] = []
    confidence_floor = "low" if include_low else "medium" if include_medium else "high"
    floors = {"high": 3, "medium": 2, "low": 1}
    waf_detected = _observation_text(observations, "waf").lower()
    cdn_detected = _observation_text(observations, "cdn").lower()
    login_confirmed = "true" in _observation_text(observations, "login_page_detected").lower()

    for item in deduplicate_findings(findings):
        enriched = dict(item)

        # ── FindingGate: universal validation checkpoint ──────────────────
        gated = gate_finding(enriched, fp_log=suppressed)
        if gated is None:
            continue  # rejected by gate, already logged to suppressed
        enriched = gated

        confidence = str(enriched.get("confidence", "medium")).lower()
        if confidence == "low":
            enriched["manual_verification"] = True
            if SEVERITY_ORDER.get(str(enriched.get("severity")), 1) > SEVERITY_ORDER["medium"]:
                enriched["severity"] = "medium"
        title = str(enriched.get("title", ""))
        reason = _suppression_reason(
            title, platform, waf_detected, cdn_detected, login_confirmed,
            finding=enriched, target_host=target_host,
        )
        if reason:
            suppressed.append({**enriched, "suppression_reason": reason})
            continue

        # Rule 8: Analytics Cookie Downgrade
        # Only match whole cookie names. Previous substrings "nid" and "ide"
        # falsely matched words like "invalid", "provider", "identifier",
        # "credentials", "override", silently downgrading real critical findings.
        # Restrict to cookie-category findings to avoid cross-category collisions.
        _analytics_cookies = {"_ga", "_gid", "_fbp", "_hjid", "NID", "IDE", "_gat", "__utma", "__utmz"}
        _is_cookie_finding = (
            enriched.get("category") == "cookie"
            or "cookie" in title.lower()
        )
        if _is_cookie_finding and any(
            c in str(enriched.get("evidence", "")).split()
            or c.lower() in title.lower().split()
            for c in _analytics_cookies
        ):
            enriched["severity"] = "info"

        if floors.get(confidence, 2) < floors[confidence_floor]:
            suppressed.append({**enriched, "suppression_reason": f"Below confidence filter: {confidence}"})
            continue
        filtered.append(enriched)

    if fp_log_path:
        fp_log_path.parent.mkdir(parents=True, exist_ok=True)
        fp_log_path.write_text(json.dumps(suppressed, indent=2, sort_keys=True), encoding="utf-8")
    clean_obs = [getattr(item, "to_dict")() if hasattr(item, "to_dict") else item for item in observations]
    return filtered, suppressed, clean_obs



def _has_http_success(observations: list[Any]) -> bool:
    """Return True if HTTP reachability succeeded via direct fetch, crawler, or headless browser."""
    return any(
        (str(_get_obs_field(item, "name")) in ("http_status", "http_response_time_ms", "browser_status") and _get_obs_field(item, "value"))
        or (str(_get_obs_field(item, "name")) == "crawler_pages_crawled" and int(_get_obs_field(item, "value") or 0) > 0)
        for item in observations
    )


def score(
    findings: list[dict[str, Any]],
    observations: list[dict[str, Any]] | None = None,
    platform: dict[str, Any] | None = None,
) -> int:
    """Calculate a score from real confirmed findings, scan completeness, and known platform baseline."""
    _META_PREFIXES = ("COMPLIANCE-", "AI-NARRATIVE-", "ATTACK-PATH-", "CHAIN-")
    eval_findings = [
        item for item in findings
        if str(item.get("category", "")).lower() not in ("reporting", "compliance", "vuln-chain")
        and not str(item.get("id", "")).upper().startswith(_META_PREFIXES)
    ]
    totals = {key: 0 for key in DEDUCTIONS}
    for item in eval_findings:
        severity = str(item.get("severity", "info")).lower()
        if severity in totals:
            totals[severity] = min(DEDUCTION_CAPS[severity], totals[severity] + DEDUCTIONS[severity])
    obs = observations or []
    obs_names = {str(_get_obs_field(item, "name", "")) for item in obs}

    # Check if target is local (strictly via scope/IP verification)
    is_local = False
    for item in obs:
        if _get_obs_field(item, "name") == "is_local_target":
            is_local = bool(_get_obs_field(item, "value"))
            break
        ip_val = str(_get_obs_field(item, "value", ""))
        if _get_obs_field(item, "name") == "ip" and ip_val in ("127.0.0.1", "::1"):
            is_local = True
            break

    # If the target HTTP service was completely unreachable or failed (with neither direct HTTP nor browser/crawler success), fail scan score
    has_http_success = _has_http_success(obs)
    has_unreachable_finding = any(
        item.get("id") in ("HTTP-REQUEST-FAILED", "TARGET-UNREACHABLE") for item in findings
    )
    if has_unreachable_finding and not has_http_success:
        if not platform or not platform.get("minimum_score"):
            return 20
    elif "http_error" in obs_names and not has_http_success and not is_local:
        if not platform or not platform.get("minimum_score"):
            return 20

    completeness_penalty = _scan_completeness_penalty(obs)

    # Extract SSL grade from structured observation
    ssl_grade = _extract_ssl_grade(obs)

    # Extract verified HTTPS status (direct HTTP, recovered browser/crawler URLs, or verified TLS)
    is_https = False
    has_tls_port = False
    for item in obs:
        name = str(_get_obs_field(item, "name", "")).lower()
        val_raw = _get_obs_field(item, "value", "")
        val = str(val_raw).lower()
        if name in ("effective_scheme", "scheme") and val == "https":
            is_https = True
        elif name in ("http_url", "effective_url") and val.startswith("https://") and ("http_error" not in obs_names or has_http_success):
            is_https = True
        elif name == "tls_port_reachable" and val_raw:
            has_tls_port = True
        elif name in ("browser_discovered_urls", "discovered_urls") and isinstance(val_raw, list):
            if any(isinstance(u, str) and u.lower().startswith("https://") for u in val_raw[:10]):
                is_https = True
    if has_tls_port and ssl_grade and ssl_grade not in ("f", "unknown"):
        is_https = True

    # PR-S02: Positive Security Bonuses
    bonus_total = 0
    # HTTPS active: +10 (ONLY if HTTPS is verified active)
    if is_https:
        bonus_total += 10
        # Valid SSL cert: +10, Grade A/A+: +5
        if ssl_grade and ssl_grade not in ("f", "unknown"):
            bonus_total += 10
            if ssl_grade in ("a+", "a"):
                bonus_total += 5
    def _has_edge_signal(obs_key: str, obs_words: tuple[str, ...], banner_words: tuple[str, ...], tech_words: tuple[str, ...]) -> bool:
        if any(
            any(w in str(_get_obs_field(item, "value")).lower() for w in obs_words)
            for item in obs
            if obs_key in str(_get_obs_field(item, "name")).lower()
        ):
            return True
        for item in obs:
            oname = str(_get_obs_field(item, "name")).lower()
            oval = _get_obs_field(item, "value")
            if oname == "port_scan_results" and isinstance(oval, list):
                if any(isinstance(p, dict) and any(w in str(p.get("banner", "")).lower() for w in banner_words) for p in oval):
                    return True
            elif oname == "technologies" and isinstance(oval, list):
                if any(
                    isinstance(t, dict) and any(
                        w in str(t.get("name", "")).lower() or w in str(t.get("category", "")).lower()
                        for w in tech_words
                    )
                    for t in oval
                ):
                    return True
        return False

    # WAF detected: +5 (direct observation, port banners, or detected technology)
    if _has_edge_signal(
        "waf",
        ("cloudflare", "waf", "shield", "armor", "aws", "imperva", "modsecurity"),
        ("cloudflare", "sucuri", "akamai", "imperva"),
        ("waf",),
    ):
        bonus_total += 5
    # CDN detected: +3
    if _has_edge_signal(
        "cdn",
        ("cloudflare", "fastly", "akamai", "cloudfront", "google", "cdn"),
        ("cloudflare", "fastly", "akamai", "cloudfront"),
        ("cloudflare", "fastly", "akamai", "cloudfront", "cdn"),
    ):
        bonus_total += 3

    # Base score starts at 100 + bonus (capped at 100 before deductions)
    base_score = min(100, 100 + bonus_total)
    total_deductions = sum(totals.values()) + completeness_penalty
    value = base_score - total_deductions

    # Apply strict caps based on existing real finding severities
    severities = {str(item.get("severity", "info")).lower() for item in eval_findings}
    if "critical" in severities:
        value = min(value, 35)  # Critical findings strictly cap at Grade F (<= 35)
    elif "high" in severities:
        value = min(value, 55)  # High findings strictly cap at Grade D (<= 55)
    elif "medium" in severities:
        med_count = sum(1 for item in eval_findings if str(item.get("severity", "")).lower() == "medium")
        if med_count >= 3:
            value = min(value, 65)  # 3+ medium findings cap at Grade D (<= 65)
        elif med_count >= 2:
            value = min(value, 75)  # 2 medium findings cap at Grade C (<= 75)
        else:
            value = min(value, 92)  # 1 medium finding allows up to 92
    elif "low" in severities:
        value = min(value, 90)
    elif eval_findings:
        value = min(value, 99)

    # Enforce platform minimum score
    if platform and platform.get("minimum_score"):
        min_score = platform["minimum_score"]
        if value < min_score:
            import logging
            logging.getLogger(__name__).info(
                "Score %d below platform minimum %d for %s — applying platform minimum. "
                "Check for false positive findings still inflating deductions.",
                value, min_score, platform.get("domain", "platform")
            )
            value = min_score

    return max(20, min(100, value))


def _get_obs_field(item: Any, field: str, default: Any = "") -> Any:
    if isinstance(item, dict):
        return item.get(field, default)
    return getattr(item, field, default)


def _extract_ssl_grade(observations: list[dict[str, Any]]) -> str:
    """Extract the SSL/TLS grade from observations."""
    for item in observations:
        name = str(_get_obs_field(item, "name", "")).lower()
        val = _get_obs_field(item, "value")
        # Direct ssl_grade observation
        if name == "ssl_grade" and isinstance(val, str):
            return val.lower()
        # tls_inspection dict may carry a 'grade' key
        if name == "tls_inspection" and isinstance(val, dict):
            g = val.get("grade", "")
            if g:
                return str(g).lower()
    return ""


def grade(value: int) -> str:
    """Return a letter grade for a numeric score."""
    if value >= 90:
        return "A+"
    if value >= 80:
        return "A"
    if value >= 70:
        return "B"
    if value >= 60:
        return "C"
    if value >= 50:
        return "D"
    return "F"


def _suppression_reason(
    title: str,
    platform: dict[str, Any] | None,
    waf_detected: str,
    cdn_detected: str,
    login_confirmed: bool,
    finding: dict[str, Any] | None = None,
    target_host: str = "",
) -> str | None:
    normalized = title.lower()

    # Rule 1: Known Platform Suppression
    if platform:
        for suppressed in platform.get("suppress_findings", []):
            sup_low = suppressed.lower()
            sup_stem = sup_low[:-9].strip() if sup_low.endswith(" detected") else sup_low
            if sup_low in normalized or normalized in sup_low or (sup_stem and sup_stem in normalized):
                return f"Known platform context: {platform.get('domain', 'platform')}"

    # Rule 2: Email Root Domain Recheck
    if any(e in normalized for e in ("spf missing", "dmarc missing", "spf record missing", "dmarc record missing")):
        if target_host and (target_host.startswith("www.") or target_host.count(".") > 1):
            return f"Email security must be evaluated on root domain, not subdomain ({target_host})"

    # Rule 3: WAF Implies Rate Limiting Possible
    if "no rate limiting" in normalized and waf_detected:
        return "WAF provides rate-limiting capability at the edge."

    # Rule 3b: WAF Challenge Edge Header Suppression
    if "cors" in normalized:
        evidence_lower = str(finding.get("evidence", "")).lower() if finding else ""
        if "x-amzn-waf-action" in evidence_lower or "challenge" in evidence_lower:
            return "CORS header originated from edge WAF challenge script, not application."

    if "security headers" in normalized:
        evidence_lower = str(finding.get("evidence", "")).lower() if finding else ""
        if "challenge" in waf_detected or "challenge" in evidence_lower:
            return "Security headers evaluated on transient WAF challenge response, not application server."

    # Rule 4: CDN Implies WAF Possible
    if "no waf" in normalized and any(name in cdn_detected for name in ["cloudflare", "akamai", "google", "aws", "cloudfront"]):
        return "Confirmed CDN edge provides WAF capability."

    # Rule 5: MFA Without Confirmed Login Page
    if "no mfa" in normalized and not login_confirmed:
        return "No confirmed login page in scan scope."

    # Rule 6: CVE Hard Filters
    if finding and (finding.get("category") == "cve" or "cve" in str(finding.get("id", "")).lower()):
        # Check both cvss and cvss_score fields (cvss_score is used by CVEEngine)
        cvss = finding.get("cvss_score") or finding.get("cvss")
        if cvss is not None and float(cvss) == 0.0:
            return "CVE hard filter: CVSS score is 0.0"
        if finding.get("affected_versions") == "":
            return "CVE hard filter: affected versions field empty"
        evidence_lower = str(finding.get("evidence", "")).lower()
        if "seagate" in normalized or "seagate" in evidence_lower:
            return "CVE hard filter: technology vendor mismatch (Seagate CVE matched to software)"

    # Rule 7: Expired Cookie Skip
    if finding and ("cookie" in normalized or finding.get("category") == "cookie"):
        evidence_lower = str(finding.get("evidence", "")).lower()
        if (
            finding.get("is_expired")
            or "past date" in evidence_lower
            or ("expired" in evidence_lower and "missing" not in evidence_lower and "httponly" not in evidence_lower)
        ):
            return "Expired cookie skipped as harmless"

    return None


def _observation_text(observations: list[dict[str, Any]], needle: str) -> str:
    return " ".join(
        str(_get_obs_field(item, "value", ""))
        for item in observations
        if needle in str(_get_obs_field(item, "name", "")).lower()
    )


def _scan_completeness_penalty(observations: list[dict[str, Any]]) -> int:
    names = {str(_get_obs_field(item, "name", "")) for item in observations}
    text = " ".join(str(_get_obs_field(item, "value", "")) for item in observations).lower()

    # Detect if this is a local target — skip infra penalties that are
    # irrelevant for local dev servers (WHOIS, DNS, TLS)
    is_local = False
    for item in observations:
        if _get_obs_field(item, "name") == "is_local_target":
            is_local = bool(_get_obs_field(item, "value"))
            break
        ip_val = str(_get_obs_field(item, "value", ""))
        if _get_obs_field(item, "name") == "ip" and ip_val in ("127.0.0.1", "::1"):
            is_local = True
            break

    penalty = 0
    if "http_error" in names and not is_local and not _has_http_success(observations):
        penalty += 8
    if ("tls_error" in names or "tls service could not be verified" in text) and not is_local:
        penalty += 6
    if "whois_info" in names and "unavailable" in text and not is_local:
        penalty += 2
    # Port scan penalty — covers both Go engine and Python fallback observation names
    port_scan_done = (
        "open_tcp_ports" in names
        or "port_scan_results" in names
        or any("go-portscan" in name or "python-portscan" in name for name in names)
    )
    if not port_scan_done and not is_local:
        penalty += 3
    if "dns_error" in names and not is_local:
        penalty += 8
    return min(25, penalty)

