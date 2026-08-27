from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .enums import PluginState


@dataclass(frozen=True, slots=True)
class CoverageEntry:
    category: str
    name: str
    capabilities: tuple[str, ...]
    cwe: tuple[str, ...]
    automation_level: str
    validation_strength: str
    limitation: str


OWASP_COVERAGE: tuple[CoverageEntry, ...] = (
    CoverageEntry(
        "A01:2021",
        "Broken Access Control",
        (
            "idor_bola_analysis",
            "idor_validation",
            "traversal_canary_validation",
            "auth_discovery",
            "management_interfaces",
        ),
        ("CWE-22", "CWE-200", "CWE-284", "CWE-639"),
        "partial",
        "candidate_to_confirmed",
        "Automatic confirmation requires two approved test identities and declared owned objects.",
    ),
    CoverageEntry(
        "A02:2021",
        "Cryptographic Failures",
        ("tls", "cookie_security", "session_cookie_analysis", "secret_exposure"),
        ("CWE-295", "CWE-319", "CWE-614"),
        "high",
        "deterministic",
        "Data-at-rest cryptography is not externally observable.",
    ),
    CoverageEntry(
        "A03:2021",
        "Injection",
        (
            "sql_injection_validation",
            "ssti_validation",
            "crlf_validation",
            "xxe_validation",
            "traversal_canary_validation",
            "sqlmap",
            "reflection_analysis",
            "dalfox",
            "parameter_analysis",
            "path_traversal",
        ),
        ("CWE-22", "CWE-79", "CWE-89", "CWE-113", "CWE-611", "CWE-1336"),
        "partial",
        "safe_active_validation",
        "Only bounded, non-destructive payloads are used.",
    ),
    CoverageEntry(
        "A04:2021",
        "Insecure Design",
        ("manual_review",),
        ("CWE-840",),
        "manual",
        "observable_evidence_only",
        "Design defects generally require business and authenticated context.",
    ),
    CoverageEntry(
        "A05:2021",
        "Security Misconfiguration",
        ("security_headers", "cors", "directory_listing", "http_methods", "debug_interfaces"),
        ("CWE-16", "CWE-942", "CWE-548"),
        "high",
        "deterministic",
        "Internal configuration not reflected in responses is out of scope.",
    ),
    CoverageEntry(
        "A06:2021",
        "Vulnerable and Outdated Components",
        ("retirejs", "technology_fingerprinting", "cms_detection", "nuclei"),
        ("CWE-1104",),
        "high",
        "version_and_signature",
        "Versions hidden by the target may not be identifiable.",
    ),
    CoverageEntry(
        "A07:2021",
        "Identification and Authentication Failures",
        ("auth_discovery", "cookie_security", "session_cookie_analysis", "jwt_validation"),
        ("CWE-287", "CWE-347", "CWE-384"),
        "partial",
        "behavioral_observation",
        "No credential guessing, stuffing, or brute force is performed.",
    ),
    CoverageEntry(
        "A08:2021",
        "Software and Data Integrity Failures",
        ("sensitive_files", "source_maps", "component_analysis"),
        ("CWE-494", "CWE-502"),
        "partial",
        "external_artifact_evidence",
        "Build and deployment trust boundaries are usually internal.",
    ),
    CoverageEntry(
        "A09:2021",
        "Security Logging and Monitoring Failures",
        ("manual_review",),
        ("CWE-778",),
        "manual",
        "not_externally_verifiable",
        "Logging and monitoring controls are not normally visible externally.",
    ),
    CoverageEntry(
        "A10:2021",
        "Server-Side Request Forgery",
        ("ssrf_candidate_analysis", "ssrf_validation"),
        ("CWE-918",),
        "partial",
        "safe_external_validation",
        "Confirmation requires an operator-controlled public callback; internal networks are not probed.",
    ),
)


def coverage_matrix() -> list[dict[str, object]]:
    return [asdict(entry) for entry in OWASP_COVERAGE]


def assessment_coverage(
    plugins: list[Any], timed_results: list[Any], findings: list[Any]
) -> list[dict[str, object]]:
    """Build honest, scan-specific OWASP coverage from actual execution state."""
    plugin_by_name = {plugin.name: plugin for plugin in plugins}
    result_by_name = {item.result.plugin: item.result for item in timed_results}
    rows: list[dict[str, object]] = []
    successful = {PluginState.COMPLETED, PluginState.PARTIAL}
    for entry in OWASP_COVERAGE:
        category_plugins = sorted(
            name for name, plugin in plugin_by_name.items() if entry.category in plugin.owasp
        )
        results = [result_by_name[name] for name in category_plugins if name in result_by_name]
        attempted = sum(
            max(1, result.tests_attempted)
            for result in results
            if result.state not in {PluginState.BLOCKED, PluginState.NOT_APPLICABLE}
        )
        completed = sum(
            max(1, result.tests_completed)
            for result in results
            if result.state in successful
        )
        category_findings = [finding for finding in findings if entry.category in finding.owasp]
        limitations = [entry.limitation]
        limitations.extend(
            f"{result.plugin}: {result.message or result.failure_reason.value}"
            for result in results
            if result.state in {PluginState.BLOCKED, PluginState.FAILED, PluginState.TIMED_OUT}
            and result.failure_reason
        )
        limitations.extend(
            f"{result.plugin}: {result.message}"
            for result in results
            if result.state is PluginState.NOT_APPLICABLE and result.message
        )
        if not results:
            status = "not_attempted"
        elif all(result.state is PluginState.NOT_APPLICABLE for result in results):
            status = "not_attempted"
        elif all(result.state in {PluginState.COMPLETED, PluginState.NOT_APPLICABLE} for result in results):
            status = "completed"
        elif any(result.state in successful for result in results):
            status = "partial"
        else:
            status = "blocked"
        rows.append(
            {
                **asdict(entry),
                "automated_checks": list(entry.capabilities),
                "plugins": category_plugins,
                "status": status,
                "tests_attempted": attempted,
                "tests_completed": completed,
                "findings": len(category_findings),
                "limitations": sorted(set(limitations)),
                "manual_review_needs": sorted(
                    {
                        finding.title
                        for finding in category_findings
                        if finding.manual_review
                    }
                ),
            }
        )
    return rows
