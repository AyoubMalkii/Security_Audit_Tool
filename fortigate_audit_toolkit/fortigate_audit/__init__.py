"""
fortigate_audit
================

A FortiGate (FortiOS) security toolkit with three complementary layers,
all built on one shared configuration parser:

  1. Static Audit      Offline, zero-network config hygiene rules
                        (11 categories: interface exposure, global
                        hardening, firewall/DoS/shaping policy hygiene,
                        crypto weakness, admin hardening, local-in policy
                        coverage, network segmentation, SSL/TLS inspection
                        coverage).
  2. Active Scan        Real network verification (TCP/UDP reachability,
                        TLS inspection, banner grabs) against IPs/ports
                        extracted from the config. Gated behind explicit
                        authorization in the CLI and dashboard.
  3. CVE Correlation     A curated, branch-aware database of current
                        FortiOS CVEs (2023-2026) matched against the
                        detected version, with optional live NVD lookup.

Public API (static audit -- the zero-network core)
----------------------------------------------------
    audit_fortigate(config_text: str) -> list[dict]
        Run every static detection rule against a raw configuration string
        and return normalized finding dictionaries.

    render_report(findings: list[dict]) -> str
        Render findings as a readable plain-text terminal report.

    MOCK_FORTIGATE_CONFIG: str
        A sample configuration containing at least one violation of every
        rule and CVE-relevant service, useful for demos and tests.

For active scanning and CVE correlation, import directly from their
submodules (kept separate so importing this package never implies network
access):
    from fortigate_audit.targets import parse_config
    from fortigate_audit.active_scan import scan_all
    from fortigate_audit.cve_matcher import correlate_cves, CVE_DATABASE

Submodules
----------
    parser               FortiOS grammar tokenizer / tree builder
    services             Service-object port resolver
    rules*.py            Static detection rule modules (8 files)
    engine               Orchestration (audit_fortigate, render_report)
    mock_config          Sample configuration text
    targets              Device metadata + network target extraction
    active_scan          Real network probing (opt-in, authorization-gated)
    cve_matcher          Curated CVE database + branch-aware matching
    cli                  Terminal entrypoint (audit / --cve / --scan)
"""

from .engine import FortiOSParseError, audit_fortigate, render_report
from .mock_config import MOCK_FORTIGATE_CONFIG

__all__ = [
    "audit_fortigate",
    "render_report",
    "FortiOSParseError",
    "MOCK_FORTIGATE_CONFIG",
]

__version__ = "2.0.0"
