"""
fortigate_audit.engine
========================

The public orchestration layer. `audit_fortigate()` is the single entrypoint
consumers (CLI, Streamlit dashboard, other Python code) should import --
everything else in this package is an implementation detail it composes.

Zero third-party dependencies -- standard library only.
"""

from __future__ import annotations

from typing import Dict, List

from .parser import FortiOSParseError, FortiOSParser
from .rules import (
    SEVERITY_RANK,
    check_crypto_weakness,
    check_firewall_policy_hygiene,
    check_global_hardening,
    check_interface_exposure,
)
from .rules_admin import check_admin_hardening
from .rules_dos_shaping import check_dos_policy, check_shaping_policy
from .rules_ha import check_ha_resilience
from .rules_inspection import check_ssl_inspection_coverage
from .rules_localin import check_local_in_policy_coverage
from .rules_ospf import check_ospf_authentication
from .rules_policy import check_firewall_policy_security, check_service_breadth
from .rules_segmentation import check_cross_zone_reachability, check_network_segmentation

__all__ = ["audit_fortigate", "render_report", "FortiOSParseError"]


def audit_fortigate(config_text: str) -> List[Dict[str, str]]:
    """
    Run the complete CRWLR-style offline audit against a raw FortiGate
    configuration export.

    Parameters
    ----------
    config_text : str
        The full contents of a FortiGate `.conf` configuration file.

    Returns
    -------
    list[dict]
        A list of finding dictionaries, each with exactly the keys:
        ["severity", "category", "target_component", "issue_description",
         "cli_remediation"], sorted by descending risk
        (CRITICAL -> HIGH -> MEDIUM -> LOW).
    """
    if not isinstance(config_text, str) or not config_text.strip():
        return []

    try:
        root = FortiOSParser(config_text).parse()
    except Exception as exc:  # pragma: no cover - defensive, parser is tolerant
        raise FortiOSParseError(f"Failed to parse FortiGate configuration: {exc}") from exc

    findings: List[Dict[str, str]] = []
    findings.extend(check_interface_exposure(root))
    findings.extend(check_global_hardening(root))
    findings.extend(check_firewall_policy_hygiene(root))
    findings.extend(check_crypto_weakness(root))
    findings.extend(check_admin_hardening(root))
    findings.extend(check_local_in_policy_coverage(root))
    findings.extend(check_network_segmentation(root))
    findings.extend(check_ssl_inspection_coverage(root))
    findings.extend(check_firewall_policy_security(root))
    findings.extend(check_dos_policy(root))
    findings.extend(check_shaping_policy(root))
    findings.extend(check_ospf_authentication(root))
    findings.extend(check_ha_resilience(root))
    findings.extend(check_cross_zone_reachability(root))
    findings.extend(check_service_breadth(root))

    findings.sort(key=lambda f: SEVERITY_RANK.get(f["severity"], 99))
    return findings


def render_report(findings: List[Dict[str, str]]) -> str:
    """Render a list of findings as a plain-text terminal report."""
    lines: List[str] = []
    lines.append("=" * 78)
    lines.append("  OFFLINE FORTIGATE CONFIGURATION AUDIT  (CRWLR-style static engine)")
    lines.append("=" * 78)

    if not findings:
        lines.append("\nNo findings detected. Configuration appears hardened against the")
        lines.append("checks implemented by this engine.\n")
        return "\n".join(lines)

    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    summary = "  ".join(
        f"{sev}: {counts.get(sev, 0)}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )
    lines.append(f"\nTotal findings: {len(findings)}   ({summary})\n")

    for idx, finding in enumerate(findings, start=1):
        lines.append("-" * 78)
        lines.append(f"[{idx}] {finding['severity']}  |  {finding['category']}")
        lines.append(f"    Target     : {finding['target_component']}")
        lines.append(f"    Issue      : {finding['issue_description']}")
        lines.append("    Remediation:")
        for rem_line in finding["cli_remediation"].splitlines():
            lines.append(f"        {rem_line}")

    lines.append("-" * 78)
    return "\n".join(lines)
