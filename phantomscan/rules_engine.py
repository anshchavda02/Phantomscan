"""
YAML Vulnerability Rule Engine for PhantomScan.

This module parses Nuclei/Xray style YAML templates and executes them against targets.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any, Optional
import yaml
import aiohttp

from phantomscan.models import Finding, Observation
from phantomscan.oob import oob_listener


class RuleEngine:
    def __init__(self, rules_dir: str = "rules"):
        p = Path(rules_dir)
        if not p.exists():
            fallback = Path(__file__).resolve().parent.parent / rules_dir
            if fallback.exists():
                p = fallback
        self.rules_dir = p
        self.rules = self._load_rules()
        self.current_oob_id: Optional[str] = None

    def _load_rules(self) -> list[dict[str, Any]]:
        """Load all YAML rules from the rules directory."""
        rules = []
        if not self.rules_dir.exists():
            return rules
            
        for path in self.rules_dir.rglob("*.yaml"):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    rule = yaml.safe_load(f)
                    if rule and "id" in rule and "requests" in rule:
                        rules.append(rule)
            except Exception as e:
                print(f"Failed to load rule {path}: {e}")
        return rules

    async def _execute_rule(
        self,
        session: aiohttp.ClientSession,
        target: str,
        rule: dict[str, Any],
        observations: list[Observation],
        proxy: str | None = None,
        catchall_signatures: dict[str, tuple[int, str]] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a single rule against a target and return matched rule dicts."""
        from phantomscan.scope import ScopePolicy, normalize_target
        matches: list[dict[str, Any]] = []

        target_url = (f"http://{target}" if not target.startswith("http") else target).rstrip("/")
        try:
            norm_target = normalize_target(target_url)
            policy = ScopePolicy(target=norm_target, allow_local=norm_target.is_local)
        except Exception:
            policy = None

        for req in rule.get("requests", []):
            method = req.get("method", "GET").upper()
            paths = req.get("path", [])

            for path_template in paths:
                url = path_template.replace("{{BaseURL}}", target_url)
                if policy and not policy.is_url_in_scope(url):
                    continue

                body = req.get("body", "")
                oob_id: Optional[str] = None

                # Handle OOB injection safely
                if "{{oob_url}}" in url or (body and "{{oob_url}}" in body):
                    try:
                        if not oob_listener.is_running:
                            oob_listener.start()
                        oob_id, callback_url = oob_listener.generate_payload_url()
                        url = url.replace("{{oob_url}}", callback_url)
                        if body:
                            body = body.replace("{{oob_url}}", callback_url)
                    except Exception:
                        continue

                try:
                    async with session.request(
                        method, url, data=body or None, headers=req.get("headers") or None, proxy=proxy,
                        timeout=aiohttp.ClientTimeout(total=6),
                        allow_redirects=req.get("redirects", False),
                    ) as response:
                        text = await response.text(errors="replace")
                        status = response.status
                        resp_headers = {k: v for k, v in response.headers.items()}

                        # Skip soft-404 wildcard catch-all responses when response matches random-path baseline
                        if catchall_signatures and method == "GET":
                            c_info = catchall_signatures.get("baseline")
                            if c_info and status == c_info[0] and len(text) > 0:
                                import hashlib as _hl
                                h_cur = _hl.sha256(text[:4096].encode("utf-8", errors="ignore")).hexdigest()
                                if h_cur == c_info[1]:
                                    continue

                        if await self._match_response(req, status, text, oob_id=oob_id, headers=resp_headers):
                            info = rule.get("info", {})
                            match_info = {
                                "id": rule.get("id"),
                                "name": info.get("name"),
                                "severity": info.get("severity"),
                                "matched_url": url,
                            }
                            observations.append(
                                Observation(
                                    name="yaml_rule_match",
                                    value=match_info,
                                    source="yaml_engine",
                                )
                            )
                            matches.append(match_info)
                            return matches
                except Exception:
                    pass
        return matches

    async def _match_response(
        self,
        request_def: dict[str, Any],
        status: int,
        body: str,
        oob_id: Optional[str] = None,
        headers: dict[str, str] | None = None,
    ) -> bool:
        """Check if a response matches the rule criteria.

        Fixes applied:
        - Default matchers-condition changed from "or" to "and" to match
          Nuclei/Xray semantics (all matchers must agree by default).
        - ``negative: true`` matchers are now honoured (invert result).
        - ``part: header`` matchers run against response headers instead of body.
        """
        matchers = request_def.get("matchers", [])
        if not matchers:
            return False

        condition = request_def.get("matchers-condition", "and").lower()
        results = []
        headers_text = "\r\n".join(f"{k}: {v}" for k, v in (headers or {}).items())

        for matcher in matchers:
            m_type = matcher.get("type")
            is_negative = bool(matcher.get("negative", False))

            # Determine which text pool to match against based on "part"
            part = str(matcher.get("part", "body")).lower()
            if part == "header":
                match_text = headers_text
            elif part == "all":
                match_text = f"{headers_text}\r\n\r\n{body}"
            else:
                match_text = body

            if m_type == "status":
                expected_statuses = matcher.get("status", [])
                result = status in expected_statuses
            elif m_type == "word":
                words = matcher.get("words", [])
                w_condition = matcher.get("condition", "or").lower()
                word_matches = [w in match_text for w in words]

                if w_condition == "and":
                    result = all(word_matches) if word_matches else False
                else:
                    result = any(word_matches) if word_matches else False
            elif m_type == "regex":
                regexes = matcher.get("regex", [])
                r_condition = matcher.get("condition", "or").lower()
                regex_matches = [bool(re.search(r, match_text)) for r in regexes]

                if r_condition == "and":
                    result = all(regex_matches) if regex_matches else False
                else:
                    result = any(regex_matches) if regex_matches else False
            elif m_type == "oob":
                # Wait briefly to let network callbacks arrive
                await asyncio.sleep(1.0)
                result = bool(oob_id and oob_listener.check_hit(oob_id))
            else:
                result = False  # Unknown matcher

            # Honour negative matchers: invert the result
            if is_negative:
                result = not result

            results.append(result)

        if condition == "and":
            return all(results) if results else False
        return any(results) if results else False


async def run_yaml_rules(
    target: str,
    observations: list[Observation],
    proxy: str | None = None,
) -> list[Finding]:
    """Entry point to execute all loaded rules against a target with bounded concurrency."""
    engine = RuleEngine()
    if not engine.rules:
        return []

    target_url = (f"http://{target}" if not target.startswith("http") else target).rstrip("/")
    resolver = aiohttp.ThreadedResolver()
    connector = aiohttp.TCPConnector(limit=25, ssl=False, resolver=resolver)
    sem = asyncio.Semaphore(15)
    catchall_sigs: dict[str, tuple[int, str]] = {}

    async with aiohttp.ClientSession(connector=connector) as session:
        # Capture random-path soft-404 baseline signature to filter wildcard catch-alls
        try:
            import hashlib as _hl
            import uuid as _uuid
            probe_url = f"{target_url}/phantomscan_404_check_{_uuid.uuid4().hex[:8]}"
            async with session.get(probe_url, proxy=proxy, timeout=aiohttp.ClientTimeout(total=5)) as probe_resp:
                if probe_resp.status == 200:
                    probe_text = await probe_resp.text(errors="replace")
                    catchall_sigs["baseline"] = (
                        probe_resp.status,
                        _hl.sha256(probe_text[:4096].encode("utf-8", errors="ignore")).hexdigest(),
                    )
        except Exception:
            pass

        async def _bounded_exec(rule: dict[str, Any]) -> list[dict[str, Any]]:
            async with sem:
                return await engine._execute_rule(
                    session, target_url, rule, observations, proxy=proxy, catchall_signatures=catchall_sigs
                )

        rule_results = await asyncio.gather(*(_bounded_exec(rule) for rule in engine.rules), return_exceptions=True)

    findings: list[Finding] = []
    seen_ids: set[str] = set()
    for res in rule_results:
        if not isinstance(res, list):
            continue
        for val in res:
            if not isinstance(val, dict):
                continue
            rule_id = str(val.get("id") or "MATCH")
            if rule_id in seen_ids:
                continue
            seen_ids.add(rule_id)
            rule_name = str(val.get("name") or f"YAML Rule Match: {rule_id}")
            sev = str(val.get("severity") or "medium").lower()
            if sev not in ("critical", "high", "medium", "low", "info"):
                sev = "medium"
            matched_url = str(val.get("matched_url", target))
            findings.append(
                Finding(
                    id=f"YAML-RULE-{rule_id}",
                    title=rule_name,
                    severity=sev,  # type: ignore[arg-type]
                    confidence="high",
                    category="vulnerability",
                    target=target,
                    evidence=f"YAML rule '{rule_id}' matched against target. Matched URL: {matched_url}",
                    recommendation="Review endpoint and remediate identified vulnerability.",
                )
            )
    return findings
