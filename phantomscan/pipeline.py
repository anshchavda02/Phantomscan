"""Adaptive Module Execution Pipeline and Dependency DAG Orchestrator for PhantomScan.

Provides:
- ModuleMetadata schema (dependencies, required technologies, local skip rules, timeouts)
- PipelineDAG for dependency resolution, topological stratification, and intelligent pruning
- Async pipeline executor with concurrency bounding (SEC-E03) and failure isolation (PY-03)
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import logging
import time
from typing import Any

from phantomscan.asset_graph import AssetGraph
from phantomscan.http_client import RobustHTTPClient
from phantomscan.modules import get_all_modules
from phantomscan.scope import NormalizedTarget, normalize_target

logger = logging.getLogger(__name__)


# ── Execution Pipeline State & Local Skip Modules ─────────────────────────────


LOCAL_SKIP_MODULES: set[str] = {
    "whois",
    "subdomain_enum",
    "ip_intel_external",
    "email_security",
    "known_platform_check",
    "subdomain_takeover",
}


@dataclass
class PipelineState:
    """State tracker enforcing the strict execution pipeline order:
    1. All modules execute -> raw_findings collected
    2. FindingGate validates every finding (8 checks)
    3. FP PostProcessor suppresses false positives
    4. Score Engine calculates on CLEAN findings ONLY
    5. Chain Engine correlates findings
    6. Reporter generates output
    """

    raw_collected: bool = False
    gated: bool = False
    fp_processed: bool = False
    score_calculated: bool = False
    chains_correlated: bool = False
    reported: bool = False

    def mark_raw_collected(self) -> None:
        self.raw_collected = True

    def mark_gated(self) -> None:
        self.gated = True

    def mark_fp_processed(self) -> None:
        self.fp_processed = True

    def mark_score_calculated(self) -> None:
        assert self.fp_processed is True, (
            "Score engine called before FP postprocessor — "
            "this produces incorrect scores"
        )
        self.score_calculated = True

    def mark_chains_correlated(self) -> None:
        self.chains_correlated = True

    def mark_reported(self) -> None:
        self.reported = True

    def verify_scoring_allowed(self) -> None:
        assert self.fp_processed is True, (
            "Score engine called before FP postprocessor — "
            "this produces incorrect scores"
        )


def assert_pipeline_order(state: PipelineState) -> None:
    """Assert that FP post-processing completed before score calculation."""
    assert state.fp_processed is True, (
        "Score engine called before FP postprocessor — "
        "this produces incorrect scores"
    )


# ── Module Metadata Schema ───────────────────────────────────────────────────


@dataclass
class ModuleMetadata:
    """Execution metadata and runtime prerequisites for a security module."""

    name: str
    phase: str = "active"  # "recon", "discovery", "active", "post_process"
    depends_on: list[str] = field(default_factory=list)
    requires_tech: list[str] = field(default_factory=list)
    requires_features: list[str] = field(default_factory=list)
    is_local_skip: bool = False
    timeout_seconds: float = 45.0
    description: str = ""


# Default module specifications for all 38+ PhantomScan modules
DEFAULT_MODULE_METADATA: dict[str, ModuleMetadata] = {
    # Active testing modules
    "sqli_detector": ModuleMetadata(
        name="sqli_detector",
        phase="active",
        timeout_seconds=60.0,
        description="Multi-layer SQL injection testing with error and timing verification",
    ),
    "xss_scanner": ModuleMetadata(
        name="xss_scanner",
        phase="active",
        timeout_seconds=50.0,
        description="Reflected and DOM-based XSS verification across injection points",
    ),
    "path_traversal": ModuleMetadata(
        name="path_traversal",
        phase="active",
        timeout_seconds=40.0,
        description="Path traversal and local file inclusion probing with body verification",
    ),
    "ssti_detector": ModuleMetadata(
        name="ssti_detector",
        phase="active",
        timeout_seconds=40.0,
        description="Server-Side Template Injection expression evaluation detection",
    ),
    "csrf_detector": ModuleMetadata(
        name="csrf_detector",
        phase="active",
        timeout_seconds=30.0,
        description="Anti-CSRF token verification on state-changing HTML forms",
    ),
    "ssrf": ModuleMetadata(
        name="ssrf",
        phase="active",
        timeout_seconds=40.0,
        description="Server-Side Request Forgery probing on URL parameters",
    ),
    "business_logic": ModuleMetadata(
        name="business_logic",
        phase="active",
        timeout_seconds=45.0,
        description="Business logic, price tampering, and quantity manipulation testing",
    ),
    "idor": ModuleMetadata(
        name="idor",
        phase="active",
        timeout_seconds=40.0,
        description="Insecure Direct Object Reference and numerical resource traversal",
    ),
    "jwt_oauth": ModuleMetadata(
        name="jwt_oauth",
        phase="active",
        timeout_seconds=30.0,
        description="JWT signature verification, none-algorithm, and OAuth flow checks",
    ),
    "oob_detector": ModuleMetadata(
        name="oob_detector",
        phase="active",
        timeout_seconds=35.0,
        description="Out-of-band injection and callback verification",
    ),
    "race_condition": ModuleMetadata(
        name="race_condition",
        phase="active",
        timeout_seconds=30.0,
        description="Concurrency limit and limit-overrun race condition tester",
    ),
    "http_smuggling": ModuleMetadata(
        name="http_smuggling",
        phase="active",
        timeout_seconds=30.0,
        description="CL.TE and TE.CL HTTP request smuggling probe",
    ),
    "prototype_pollution": ModuleMetadata(
        name="prototype_pollution",
        phase="active",
        timeout_seconds=30.0,
        description="Client-side and server-side JavaScript prototype pollution detection",
    ),
    "graphql": ModuleMetadata(
        name="graphql",
        phase="active",
        requires_tech=["graphql", "apollo", "hasura"],
        timeout_seconds=35.0,
        description="GraphQL introspection, query batching, and field suggestion testing",
    ),
    "websocket": ModuleMetadata(
        name="websocket",
        phase="active",
        timeout_seconds=30.0,
        description="WebSocket origin validation, auth bypass, and cross-site hijacking",
    ),
    "supply_chain": ModuleMetadata(
        name="supply_chain",
        phase="active",
        timeout_seconds=35.0,
        description="Third-party JS dependency CVE lookup and integrity checking",
    ),
    "cloud_metadata": ModuleMetadata(
        name="cloud_metadata",
        phase="active",
        timeout_seconds=25.0,
        description="Cloud provider instance metadata endpoint exposure checks",
    ),
    "second_order": ModuleMetadata(
        name="second_order",
        phase="active",
        timeout_seconds=40.0,
        description="Second-order SQLi and stored reflection verification",
    ),
    "auth_session": ModuleMetadata(
        name="auth_session",
        phase="active",
        timeout_seconds=30.0,
        description="Session fixation, cookie attribute validation, and logout invalidation",
    ),
    "auth_profiles": ModuleMetadata(
        name="auth_profiles",
        phase="active",
        timeout_seconds=40.0,
        description="Multi-role authenticated access control matrix verification",
    ),
    "diff_env": ModuleMetadata(
        name="diff_env",
        phase="active",
        timeout_seconds=30.0,
        description="Differential staging vs production environment scanner",
    ),
    "mobile_api": ModuleMetadata(
        name="mobile_api",
        phase="active",
        timeout_seconds=30.0,
        description="Mobile API endpoint parameter and secret extractor",
    ),
    "dep_confusion": ModuleMetadata(
        name="dep_confusion",
        phase="active",
        timeout_seconds=30.0,
        description="Dependency confusion and package namespace squatter checker",
    ),
    "subdomain_takeover": ModuleMetadata(
        name="subdomain_takeover",
        phase="active",
        is_local_skip=True,
        timeout_seconds=35.0,
        description="Dangling CNAME and cloud provider subdomain takeover detection",
    ),
    "anti_automation": ModuleMetadata(
        name="anti_automation",
        phase="active",
        timeout_seconds=30.0,
        description="Rate limiting, CAPTCHA bypass, and brute-force protection analysis",
    ),
    "privacy_scanner": ModuleMetadata(
        name="privacy_scanner",
        phase="active",
        timeout_seconds=30.0,
        description="PII leak, third-party tracker, and cookie consent compliance checker",
    ),
    "ai_app_security": ModuleMetadata(
        name="ai_app_security",
        phase="active",
        requires_tech=[],
        timeout_seconds=45.0,
        description="Prompt injection, tool calling tampering, system prompt leakage, and BaaS security",
    ),
    "stateful_scanner": ModuleMetadata(
        name="stateful_scanner",
        phase="active",
        timeout_seconds=40.0,
        description="Multi-step stateful workflow and wizard security verification",
    ),
    "ssl_analyzer": ModuleMetadata(
        name="ssl_analyzer",
        phase="active",
        timeout_seconds=30.0,
        description="Native SSL/TLS certificate expiry, self-signed detection, and cipher inspection",
    ),
    "cors_analyzer": ModuleMetadata(
        name="cors_analyzer",
        phase="active",
        timeout_seconds=30.0,
        description="Cross-Origin Resource Sharing wildcard, null origin, and reflection detector",
    ),
    "info_disclosure": ModuleMetadata(
        name="info_disclosure",
        phase="active",
        timeout_seconds=30.0,
        description="Sensitive stack traces, internal IP disclosures, and verbose version banners",
    ),
    "cookie_analyzer": ModuleMetadata(
        name="cookie_analyzer",
        phase="active",
        timeout_seconds=25.0,
        description="Audits HTTP Set-Cookie headers for missing Secure, HttpOnly, and SameSite flags",
    ),
    "cve_engine": ModuleMetadata(
        name="cve_engine",
        phase="active",
        timeout_seconds=30.0,
        description="Correlate detected technologies with NVD CVEs using strict CPE 2.3 matching",
    ),
    # Post-processing modules (Order & DAG dependent)
    "vuln_chain": ModuleMetadata(
        name="vuln_chain",
        phase="post_process",
        depends_on=[],
        timeout_seconds=20.0,
        description="Correlation engine chaining individual findings into compound exploits",
    ),
    "attack_path": ModuleMetadata(
        name="attack_path",
        phase="post_process",
        depends_on=["vuln_chain"],
        timeout_seconds=20.0,
        description="Graph-based visual attack path synthesis",
    ),
    "compliance": ModuleMetadata(
        name="compliance",
        phase="post_process",
        depends_on=["vuln_chain"],
        timeout_seconds=20.0,
        description="Mapping clean findings to SOC2, ISO27001, HIPAA, and PCI-DSS controls",
    ),
    "ai_narrative": ModuleMetadata(
        name="ai_narrative",
        phase="post_process",
        depends_on=["attack_path"],
        timeout_seconds=25.0,
        description="Executive summary and remediation narrative generator",
    ),
    "trend_predictor": ModuleMetadata(
        name="trend_predictor",
        phase="post_process",
        depends_on=[],
        timeout_seconds=15.0,
        description="Historical finding velocity and security posture trend forecast",
    ),
    "expiry_calendar": ModuleMetadata(
        name="expiry_calendar",
        phase="post_process",
        depends_on=[],
        timeout_seconds=15.0,
        description="SSL cert, domain registration, and API key expiration calendar",
    ),
    "scan_merger": ModuleMetadata(
        name="scan_merger",
        phase="post_process",
        depends_on=[],
        timeout_seconds=15.0,
        description="Cross-target team scan result aggregation and diffing",
    ),
    "continuous_monitor": ModuleMetadata(
        name="continuous_monitor",
        phase="post_process",
        timeout_seconds=20.0,
        description="Cron-based recurring scan scheduler and alerting module",
    ),
    "ticketing": ModuleMetadata(
        name="ticketing",
        phase="post_process",
        timeout_seconds=15.0,
        description="Jira and GitHub Issues automated finding dispatcher",
    ),
    "video_summary": ModuleMetadata(
        name="video_summary",
        phase="post_process",
        timeout_seconds=30.0,
        description="Rendered scan walkthrough video generator",
    ),
    "remediation_verifier": ModuleMetadata(
        name="remediation_verifier",
        phase="post_process",
        timeout_seconds=20.0,
        description="Differential re-tester confirming remediated findings",
    ),
    "finding_chat": ModuleMetadata(
        name="finding_chat",
        phase="post_process",
        timeout_seconds=20.0,
        description="Interactive assistant for exploratory finding queries",
    ),
}


# Pre-defined profile to module mappings for targeted scans
PROFILE_MODULE_MAP: dict[str, set[str]] = {
    "owasp": {
        "sqli_detector", "xss_scanner", "path_traversal", "ssti_detector",
        "csrf_detector", "ssrf", "business_logic", "idor", "jwt_oauth",
        "anti_automation", "second_order", "http_smuggling", "oob_detector",
        "ssl_analyzer", "cve_engine", "graphql", "websocket",
        "cors_analyzer", "cookie_analyzer", "info_disclosure",
        "cloud_metadata", "prototype_pollution", "auth_session",
        "vuln_chain", "attack_path", "compliance", "ai_narrative",
    },
    "api": {
        "graphql", "websocket", "mobile_api", "jwt_oauth", "idor",
        "ssrf", "sqli_detector", "race_condition", "anti_automation",
        "oob_detector", "prototype_pollution", "http_smuggling",
        "cors_analyzer", "cloud_metadata", "business_logic", "auth_session",
        "supply_chain", "info_disclosure", "cve_engine", "vuln_chain",
        "attack_path", "compliance", "ai_narrative",
    },
    "bug-bounty": {
        "subdomain_takeover", "ssrf", "idor", "oob_detector",
        "http_smuggling", "race_condition", "cloud_metadata",
        "dep_confusion", "privacy_scanner", "sqli_detector",
        "xss_scanner", "path_traversal", "ssti_detector", "csrf_detector",
        "second_order", "jwt_oauth", "graphql", "websocket",
        "prototype_pollution", "business_logic", "supply_chain",
        "ai_app_security", "auth_session", "cve_engine", "ssl_analyzer",
        "cookie_analyzer", "cors_analyzer", "info_disclosure",
        "vuln_chain", "attack_path", "compliance",
    },
    "network": {
        "ssl_analyzer", "cve_engine", "vuln_chain", "compliance",
    },
    "quick": {
        "info_disclosure", "cookie_analyzer", "cors_analyzer", "ssl_analyzer",
        "compliance", "ai_narrative",
    },
    "passive": set(),
}


# ── Pipeline DAG Engine ───────────────────────────────────────────────────────


class PipelineDAG:
    """Dependency Directed Acyclic Graph orchestrator for modular scan execution."""

    def __init__(self, metadata_registry: dict[str, ModuleMetadata] | None = None) -> None:
        self.registry: dict[str, ModuleMetadata] = dict(metadata_registry or DEFAULT_MODULE_METADATA)

    def get_metadata(self, name: str) -> ModuleMetadata:
        """Retrieve metadata for a module or return a generic active metadata profile."""
        return self.registry.get(
            name,
            ModuleMetadata(name=name, phase="active", timeout_seconds=35.0),
        )

    def plan(
        self,
        modules_to_run: set[str],
        target: NormalizedTarget | None = None,
        asset_graph: AssetGraph | None = None,
        force_all: bool = False,
    ) -> list[list[str]]:
        """Resolve dependencies and stratify modules into executable parallel stages.

        Pruning rules:
        1. Local targets skip external-only modules (PR-L01).
        2. Technology-specific modules are pruned if target lacks prerequisite tech unless force_all is True.
        3. Post-process modules are ordered topologically according to their dependencies.
        """
        pruned_modules: set[str] = set()

        for name in list(modules_to_run):
            meta = self.get_metadata(name)

            # Rule 1: Localhost skip (PR-L01)
            if target and target.is_local and (meta.is_local_skip or name in LOCAL_SKIP_MODULES):
                logger.info("Skipping module '%s' on local target %s (PR-L01)", name, target.host)
                continue

            # Rule 2: Technology-aware conditional execution
            if asset_graph and meta.requires_tech and not force_all:
                has_prereq = any(asset_graph.has_technology(tech) for tech in meta.requires_tech)
                if not has_prereq:
                    logger.debug(
                        "Pruning module '%s': required technologies %s not detected in asset graph",
                        name, meta.requires_tech,
                    )
                    continue

            pruned_modules.add(name)

        # Separate active and post-processing modules
        active_set = {m for m in pruned_modules if self.get_metadata(m).phase != "post_process"}
        post_set = {m for m in pruned_modules if self.get_metadata(m).phase == "post_process"}

        stages: list[list[str]] = []

        # Stage 1: Active testing modules (can run concurrently in batch)
        if active_set:
            stages.append(sorted(list(active_set)))

        # Stages 2+: Topological stratification of post-process modules
        remaining_post = set(post_set)
        completed_post: set[str] = set()

        while remaining_post:
            # Find modules whose dependencies are satisfied
            layer = [
                m for m in remaining_post
                if all(dep in completed_post or dep not in post_set for dep in self.get_metadata(m).depends_on)
            ]

            if not layer:
                # Circular dependency or unsatisfied dependency fallback: take remaining
                layer = sorted(list(remaining_post))

            stages.append(sorted(layer))
            for m in layer:
                completed_post.add(m)
                remaining_post.remove(m)

        return stages

    async def execute_pipeline(
        self,
        target: str,
        base_url: str,
        http_client: RobustHTTPClient,
        observations: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        profile: str = "advanced",
        asset_graph: AssetGraph | None = None,
        max_concurrency: int = 15,
        force_all: bool = False,
        **kwargs: Any,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Execute the module pipeline with DAG scheduling, concurrency limits, and failure isolation."""
        all_modules = get_all_modules()
        active_findings: list[dict[str, Any]] = list(findings)
        new_observations: list[dict[str, Any]] = list(observations)

        # Propagate configured auth headers/cookies into the HTTP client for all modules
        auth_headers: dict[str, str] = {}
        if kwargs.get("auth_cookie"):
            auth_headers["Cookie"] = str(kwargs["auth_cookie"])
        if kwargs.get("auth_token"):
            tok = str(kwargs["auth_token"]).strip()
            auth_headers["Authorization"] = tok if (tok.lower().startswith("bearer ") or " " in tok) else f"Bearer {tok}"
        if auth_headers and hasattr(http_client, "set_auth_context"):
            http_client.set_auth_context(headers=auth_headers)

        # Normalize target for scope & local checks
        try:
            norm_target = normalize_target(base_url or target)
        except Exception:
            norm_target = None

        # Build or leverage AssetGraph for tech-aware pruning
        if asset_graph is None:
            asset_graph = AssetGraph.from_observations(new_observations, base_url=base_url)

        # Determine requested module set from profile
        if profile in ("deep", "deepscan"):
            modules_to_run = set(all_modules.keys())
        elif profile in ("advanced", "full"):
            modules_to_run = set(all_modules.keys()) - {"continuous_monitor"}
        elif profile == "monitor":
            modules_to_run = {"continuous_monitor"}
        elif profile in PROFILE_MODULE_MAP:
            modules_to_run = set(PROFILE_MODULE_MAP[profile])
        elif profile in all_modules:
            modules_to_run = {profile}
        elif "," in profile:
            modules_to_run = {m.strip() for m in profile.split(",") if m.strip() in all_modules}
        else:
            modules_to_run = set(all_modules.keys()) - {"continuous_monitor"}

        # Force technology-gated probes on comprehensive or explicit API profiles
        if profile in ("deep", "deepscan", "api"):
            force_all = True

        # Generate execution stages via DAG planner
        stages = self.plan(
            modules_to_run=modules_to_run,
            target=norm_target,
            asset_graph=asset_graph,
            force_all=force_all,
        )

        semaphore = asyncio.Semaphore(max_concurrency)

        async def _run_single_module(name: str, is_post: bool) -> tuple[str, list[dict[str, Any]] | None, dict[str, Any]]:
            if name not in all_modules:
                return name, None, {"name": name, "status": "skipped", "duration": 0.0, "findings": 0, "engine": "python"}

            meta = self.get_metadata(name)
            cls = all_modules[name]

            # Fast-fail active modules only when the target host remained unreachable across HTTP, crawler, and headless browser
            has_recovered_http = any(
                (obs.get("name") in ("http_status", "status_code", "browser_status") and obs.get("value"))
                or (obs.get("name") == "crawler_pages_crawled" and int(obs.get("value") or 0) > 0)
                for obs in new_observations
            )
            is_target_unreachable = any(obs.get("name") == "http_error" for obs in new_observations) and not has_recovered_http
            module_timeout = min(meta.timeout_seconds, 4.0) if (is_target_unreachable and not is_post) else meta.timeout_seconds

            async with semaphore:
                t0 = time.perf_counter()
                try:
                    instance = cls(http=http_client)
                    if is_post:
                        coro = instance.run(
                            base_url=base_url,
                            observations=new_observations,
                            findings=active_findings,
                            baseline_path=kwargs.get("baseline_path"),
                            webhook_url=kwargs.get("webhook_url"),
                        )
                    else:
                        coro = instance.run(
                            base_url=base_url,
                            observations=new_observations,
                            auth_cookie=kwargs.get("auth_cookie"),
                            auth_token=kwargs.get("auth_token"),
                            source_path=kwargs.get("source_path"),
                            check_slopsquatting=kwargs.get("check_slopsquatting", False),
                            cvss_min=kwargs.get("cvss_min", 0.0),
                            module_timeout=module_timeout,
                        )

                    result = await asyncio.wait_for(coro, timeout=module_timeout)
                    elapsed = time.perf_counter() - t0
                    findings_count = len(result) if isinstance(result, list) else 0
                    logger.info("Module %s completed in %.2fs (%d findings)", name, elapsed, findings_count)
                    return name, result if isinstance(result, list) else [], {
                        "name": name,
                        "phase": meta.phase,
                        "status": "completed",
                        "duration": round(elapsed, 2),
                        "findings": findings_count,
                        "engine": "python",
                    }
                except asyncio.TimeoutError:
                    elapsed = time.perf_counter() - t0
                    logger.warning("Module %s timed out after %.1fs (PY-03/SEC-E03)", name, meta.timeout_seconds)
                    return name, None, {
                        "name": name,
                        "phase": meta.phase,
                        "status": "timeout",
                        "duration": round(elapsed, 2),
                        "findings": 0,
                        "engine": "python",
                    }
                except Exception as exc:
                    elapsed = time.perf_counter() - t0
                    logger.exception("Module %s failed gracefully: %s (PY-03)", name, exc)
                    return name, None, {
                        "name": name,
                        "phase": meta.phase,
                        "status": "failed",
                        "duration": round(elapsed, 2),
                        "findings": 0,
                        "engine": "python",
                        "error": str(exc),
                    }

        logger.info("Pipeline DAG scheduled %d execution stages across %d modules", len(stages), sum(len(s) for s in stages))

        for stage_idx, stage_modules in enumerate(stages, start=1):
            logger.debug("Executing DAG Stage %d/%d (%s)", stage_idx, len(stages), ", ".join(stage_modules))
            is_post_stage = any(self.get_metadata(m).phase == "post_process" for m in stage_modules)

            tasks = [_run_single_module(m, is_post=is_post_stage) for m in stage_modules]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in results:
                if isinstance(item, tuple) and len(item) == 3:
                    name, findings_result, telemetry = item
                    if findings_result:
                        for f in findings_result:
                            if isinstance(f, dict):
                                f.setdefault("module", name)
                        active_findings.extend(findings_result)
                    new_observations.append({
                        "name": "module_execution",
                        "value": telemetry,
                        "source": "pipeline",
                    })

        return active_findings, new_observations

