"""
fortigate_audit.rules_ha
===========================

High-availability / resilience check (`config system ha`).

A FortiGate with no HA peer is a single point of failure: any hardware
fault, reboot, or firmware upgrade takes the device offline with no
failover. Severity is weighted by whether the device has a WAN-facing
interface (reusing `parser.is_public_facing`) -- an edge/internet-facing
firewall with no HA is a materially worse outage than an internal-only
segmentation firewall with no HA.

Zero third-party dependencies -- standard library only.

Known limitations:
  - This checks for the *presence* of HA configuration and required peer
    fields, not runtime cluster health (peer reachability, sync status,
    split-brain) -- none of that is derivable from a single static config
    export.
  - "WAN-facing" uses the same interface-name/role heuristic as the rest of
    this engine (`role wan`, or a name/alias matching wan/port1/internet/
    outside) and can misclassify unconventionally-named interfaces.
"""

from __future__ import annotations

from typing import Dict, List

from .parser import Block, find_config_blocks, is_public_facing
from .rules import make_finding


def _has_wan_facing_interface(root: Block) -> bool:
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue
            name = entry.name.strip().strip('"')
            role = entry.sets.get("role", "").strip().strip('"').lower()
            alias = entry.sets.get("alias", "").strip().strip('"')
            if role == "wan" or is_public_facing(name, alias):
                return True
    return False


def check_ha_resilience(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    ha_blocks = find_config_blocks(root, "system ha")
    wan_facing = _has_wan_facing_interface(root)
    severity = "HIGH" if wan_facing else "MEDIUM"
    wan_note = (
        " This device has a WAN-facing interface, making it a single point "
        "of failure for internet/edge connectivity specifically."
        if wan_facing
        else ""
    )

    if not ha_blocks:
        findings.append(
            make_finding(
                severity=severity,
                category="HA / Resilience",
                target_component="system ha",
                issue_description=(
                    "No `config system ha` block is present in this configuration at "
                    "all -- the device is running standalone with no failover peer. "
                    "Any hardware fault, reboot, or firmware upgrade causes a full "
                    "outage." + wan_note
                ),
                cli_remediation=(
                    "config system ha\n"
                    "    set mode a-p\n"
                    '    set group-name "ha-group"\n'
                    "    set password <ha-shared-secret>\n"
                    '    set hbdev "<heartbeat-interface>" 50\n'
                    "    set override disable\n"
                    "end\n"
                    "# Configure the equivalent block on the peer unit with a matching\n"
                    "# group-name and password before connecting the heartbeat link."
                ),
            )
        )
        return findings

    for ha in ha_blocks:
        mode = ha.sets.get("mode", "").strip().strip('"').lower()
        group_name = ha.sets.get("group-name", "").strip().strip('"')
        password = ha.sets.get("password", "").strip().strip('"')
        hbdev = ha.sets.get("hbdev", "").strip().strip('"')

        if mode in ("", "standalone"):
            findings.append(
                make_finding(
                    severity=severity,
                    category="HA / Resilience",
                    target_component="system ha -> mode",
                    issue_description=(
                        "HA mode is absent or explicitly set to 'standalone' -- no "
                        "failover peer is configured. Any hardware fault, reboot, or "
                        "firmware upgrade on this device causes a full outage."
                        + wan_note
                    ),
                    cli_remediation=(
                        "config system ha\n"
                        "    set mode a-p\n"
                        '    set group-name "ha-group"\n'
                        "    set password <ha-shared-secret>\n"
                        '    set hbdev "<heartbeat-interface>" 50\n'
                        "end"
                    ),
                )
            )
            continue  # peer-field checks below are moot without an active HA mode

        missing_peer_fields = [
            name for name, value in (("group-name", group_name), ("password", password), ("hbdev", hbdev)) if not value
        ]
        if missing_peer_fields:
            findings.append(
                make_finding(
                    severity=severity,
                    category="HA / Resilience",
                    target_component="system ha -> peer configuration",
                    issue_description=(
                        f"HA mode is set to '{mode}' but required peer/heartbeat "
                        f"field(s) are missing: {', '.join(missing_peer_fields)}. HA "
                        "cannot actually form a cluster without these -- this unit "
                        "will not fail over even though HA is nominally enabled."
                        + wan_note
                    ),
                    cli_remediation=(
                        "config system ha\n"
                        + "".join(
                            f'    set {field} "<value>"\n' if field != "hbdev" else '    set hbdev "<heartbeat-interface>" 50\n'
                            for field in missing_peer_fields
                        )
                        + "end"
                    ),
                )
            )

    return findings
