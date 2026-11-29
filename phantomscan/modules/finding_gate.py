"""Universal finding verification checkpoint (FindingGate).

Every finding from every module passes through :func:`gate_finding` before
being accepted into the report.  This is the last line of defence against
false positives reaching the final output.

Checks performed:
1. Mandatory fields present (title, severity, confidence, evidence)
2. Evidence is non-empty and substantive (≥10 chars)
3. Valid confidence and severity values
4. ``verification_method`` is present and valid
5. HIGH/Critical severity requires HIGH confidence (else downgraded)
6. Known-platform suppression (delegated to postprocess)
7. Deterministic fingerprint assignment

The gate operates on **dicts** (the pipeline's native format), not on
:class:`Finding` dataclass instances.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Optional

from phantomscan.models import (
    VALID_FINDING_STATUSES,
    VALID_VERIFICATION_METHODS,
    compute_finding_fingerprint,
)

logger = logging.getLogger(__name__)

# Canonical severity and confidence values
_VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_VALID_CONFIDENCES = {"high", "medium", "low"}


def gate_finding(
    candidate: Any,
    fp_log: list[dict[str, Any]] | None = None,
) -> Optional[dict[str, Any]]:
    """Validate and optionally adjust a candidate finding dict.

    Returns the (possibly modified) finding if it passes all checks,
    or ``None`` if it must be rejected.

    Rejected findings are logged with a reason.  If *fp_log* is provided,
    rejected entries are appended to it for audit purposes.
    """
    if hasattr(candidate, "to_dict"):
        candidate = candidate.to_dict()
    elif not isinstance(candidate, dict):
        candidate = dict(candidate)

    title = str(candidate.get("title", ""))

    # ── Check 1: mandatory fields present ─────────────────────────────────
    required = ("title", "severity", "confidence", "evidence")
    for field in required:
        val = candidate.get(field)
        if not val or (isinstance(val, str) and not val.strip()):
            _reject(candidate, fp_log, f"Missing required field: {field}")
            return None

    # ── Check 2: evidence must be substantive ─────────────────────────────
    evidence = str(candidate.get("evidence", ""))
    if len(evidence.strip()) < 10:
        _reject(candidate, fp_log, "Evidence too short (< 10 chars)")
        return None

    # ── Check 3: valid confidence value ───────────────────────────────────
    confidence = str(candidate.get("confidence", "")).lower()
    if confidence == "confirmed":
        confidence = "high"
        candidate["status"] = "confirmed"
    if confidence not in _VALID_CONFIDENCES:
        _reject(
            candidate, fp_log,
            f"Invalid confidence value: '{confidence}'",
        )
        return None
    candidate["confidence"] = confidence  # normalise to lowercase

    # ── Check 4: valid severity value ─────────────────────────────────────
    severity = str(candidate.get("severity", "")).lower()
    if severity not in _VALID_SEVERITIES:
        _reject(
            candidate, fp_log,
            f"Invalid severity value: '{severity}'",
        )
        return None
    candidate["severity"] = severity

    # ── Check 5: verification_method present and valid ────────────────────
    vm = str(candidate.get("verification_method", "")).strip()
    if not vm:
        mod = str(candidate.get("module", "")).lower()
        cat = str(candidate.get("category", "")).lower()
        ev = str(candidate.get("evidence", "")).lower()
        if (
            mod in ("headers", "whois", "dns", "ssl", "cookie", "ssl_analyzer", "header_analyzer", "cookie_analyzer")
            or cat in ("headers", "dns", "ssl", "tls", "recon", "cookies", "cookie", "info", "disclosure", "misconfiguration", "configuration")
        ):
            candidate["verification_method"] = "passive_observation"
        elif "baseline" in ev or "differential" in ev or "baseline_differential" in ev:
            candidate["verification_method"] = "baseline_differential"
        else:
            candidate["verification_method"] = "active_confirmation"
    elif vm not in VALID_VERIFICATION_METHODS:
        _reject(
            candidate, fp_log,
            f"Invalid verification_method: '{vm}'",
        )
        return None
    else:
        candidate["verification_method"] = vm

    # ── Check 6: status valid ─────────────────────────────────────────────
    status = str(candidate.get("status", "confirmed")).lower()
    if status in ("false_positive", "suppressed", "rejected"):
        _reject(candidate, fp_log, f"Finding status is '{status}'")
        return None
    if status not in VALID_FINDING_STATUSES:
        status = "confirmed"
    candidate["status"] = status

    # ── Check 7: Critical/High requires HIGH confidence ───────────────────
    if severity in ("critical", "high") and confidence != "high":
        logger.warning(
            "Downgrading '%s' — %s severity requires HIGH confidence, "
            "had %s. Capping at medium.",
            title, severity, confidence,
        )
        candidate["severity"] = "medium"
        candidate.setdefault("_gate_notes", []).append(
            f"Downgraded from {severity} to medium: "
            f"confidence was {confidence}, not high"
        )

    # ── Check: evidence must not be identical to description ──────────────
    desc = str(candidate.get("description", "")).strip()
    if desc and evidence.strip() == desc:
        _reject(candidate, fp_log, "Evidence must not be identical to description")
        return None

    # ── Check: module field must be populated ─────────────────────────────
    if not candidate.get("module") or not str(candidate.get("module", "")).strip():
        candidate["module"] = str(candidate.get("category") or "general")

    # ── Check 8: XSS findings require syntax-breaking character evidence ─
    fid = str(candidate.get("id", ""))
    if fid in ("XSS-REFLECTED", "XSS-REFLECTED-FORM", "XSS-STORED"):
        payload_part = evidence
        m_payload = re.search(
            r"Payload:\s*(.+?)(?:\s*\|\s*(?:Context|URL|Param|Response):|\n|$)",
            evidence,
            re.IGNORECASE,
        )
        if m_payload:
            payload_part = m_payload.group(1)
        if "<" not in payload_part and ">" not in payload_part and '"' not in payload_part and "'" not in payload_part:
            _reject(candidate, fp_log, "XSS finding lacks syntax-breaking character injection evidence")
            return None
        if "javascript:phantomscan_js" in payload_part:
            _reject(candidate, fp_log, "XSS finding based solely on plain javascript URI probe without HTML context escape")
            return None

    # ── Check 9: Boolean SQLi requires substantive differential ───────────
    if fid == "SQLI-BOOLEAN-BLIND" or "boolean-based" in title.lower():
        m_true = re.search(r"TRUE.*HTTP (\d+),\s*(\d+)\s*bytes", evidence)
        m_false = re.search(r"FALSE.*HTTP (\d+),\s*(\d+)\s*bytes", evidence)
        if m_true and m_false:
            t_status, t_len = int(m_true.group(1)), int(m_true.group(2))
            f_status, f_len = int(m_false.group(1)), int(m_false.group(2))
            max_len = max(t_len, f_len)
            diff = abs(t_len - f_len)
            if t_status == f_status and max_len > 2000 and (diff / max_len) < 0.05:
                _reject(
                    candidate, fp_log,
                    f"Boolean SQLi differential too small ({diff} bytes / {diff / max_len * 100:.1f}%) on large page without status change (dynamic jitter)"
                )
                return None

    # ── Check 10: Anti-CSRF token findings require state-modifying HTTP methods ──
    if fid == "CSRF-TOKEN-MISSING" or (candidate.get("category") == "csrf" and "token" in title.lower()):
        method = str(candidate.get("method", "")).upper()
        if not method and "HTTP Method:" in evidence:
            m_meth = re.search(r"HTTP Method:\s*([A-Z]+)", evidence)
            if m_meth:
                method = m_meth.group(1).upper()
        if method and method in ("GET", "HEAD", "OPTIONS"):
            _reject(
                candidate, fp_log,
                f"Anti-CSRF tokens apply strictly to state-modifying requests; '{method}' is safe per RFC 7231",
            )
            return None

    # ── Enrich: ID, UID, rule_id, fingerprint ─────────────────────────────
    if not candidate.get("id") and title:
        candidate["id"] = "FINDING-" + re.sub(r"[^A-Z0-9]+", "-", title.upper()).strip("-")[:30]
    if not candidate.get("rule_id"):
        candidate["rule_id"] = candidate.get("id", "")
    if not candidate.get("uid"):
        base_id = candidate.get("id") or "finding"
        clean_slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(base_id).lower()).strip("-")
        candidate["uid"] = f"finding-{clean_slug}"

    if not candidate.get("fingerprint"):
        candidate["fingerprint"] = compute_finding_fingerprint(
            target=str(candidate.get("target", "")),
            url=str(candidate.get("url", "")),
            rule_id=str(candidate.get("rule_id") or candidate.get("id", "")),
            param_name=str(candidate.get("parameter", "")),
            method=str(candidate.get("method", "GET")),
            evidence=evidence,
            title=title,
            cwe=str(candidate.get("cwe", "")),
        )

    return candidate


def _reject(
    candidate: dict[str, Any],
    fp_log: list[dict[str, Any]] | None,
    reason: str,
) -> None:
    """Log a rejection and optionally append to the FP log."""
    title = candidate.get("title", "<no title>")
    logger.error("FINDING GATE REJECTED — %s: %s", reason, title)
    if fp_log is not None:
        fp_log.append({
            **candidate,
            "gate_rejection_reason": reason,
        })


class FindingGate:
    """Object-oriented FindingGate wrapper."""

    def __init__(self, fp_log: list[dict[str, Any]] | None = None) -> None:
        self.fp_log = fp_log if fp_log is not None else []

    def validate(self, finding: Any) -> tuple[bool, str]:
        """Validate a candidate finding. Returns (passed, reason)."""
        d = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        local_log: list[dict[str, Any]] = []
        result = gate_finding(d, fp_log=local_log)
        if result is None:
            reason = local_log[0].get("gate_rejection_reason", "Rejected by finding gate") if local_log else "Rejected"
            return False, reason
        return True, ""

    def process(self, finding: Any) -> Optional[Any]:
        """Process and return finding or None."""
        d = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        result = gate_finding(d, fp_log=self.fp_log)
        if result is None:
            return None
        if hasattr(finding, "to_dict"):
            from phantomscan.models import Finding
            return Finding.from_dict(result)
        return result


