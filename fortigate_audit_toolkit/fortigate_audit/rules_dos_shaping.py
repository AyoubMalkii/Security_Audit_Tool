"""
fortigate_audit.rules_dos_shaping
====================================

Analyzers for two policy types that don't gate traffic pass/deny the way
`config firewall policy` does, but materially affect resilience and
availability:

    - `config firewall DoS-policy`      anomaly-based flood/scan protection
    - `config firewall shaping-policy`  bandwidth/QoS enforcement

Zero third-party dependencies -- standard library only.

Known limitations:
  - DoS anomaly "reasonable threshold" is not judged -- what counts as too
    high or too low depends heavily on link speed and expected traffic
    profile, and guessing at it would produce more noise than signal. This
    module instead checks whether protection exists at all, whether it's
    enabled, and whether it actually blocks (vs. just logs).
  - Shaping-policy's "no effect" check looks for the presence of a shaper
    reference, not whether the referenced shaper profile itself is
    sensibly configured (`config firewall shaper traffic-shaper` is not
    parsed here).
"""

from __future__ import annotations

from typing import Dict, List, Set

from .parser import Block, find_config_blocks, is_public_facing, tokenize_value
from .rules import make_finding

CRITICAL_ANOMALY_HINTS = ("flood", "scan", "session")


def _format_list(names: List[str], max_shown: int = 5) -> str:
    if len(names) <= max_shown:
        return ", ".join(names)
    shown = ", ".join(names[:max_shown])
    return f"{shown} +{len(names) - max_shown} more"


def _exposed_interfaces(root: Block) -> List[str]:
    exposed: List[str] = []
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue
            name = entry.name.strip().strip('"')
            role = entry.sets.get("role", "").strip().strip('"').lower()
            alias = entry.sets.get("alias", "").strip().strip('"')
            if role == "wan" or is_public_facing(name, alias):
                exposed.append(name)
    return exposed


def check_dos_policy(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    exposed_interfaces = _exposed_interfaces(root)
    dos_configs = find_config_blocks(root, "firewall dos-policy")
    dos_entries = [e for cfg in dos_configs for e in cfg.children if e.kind == "edit"]

    covered_interfaces: Set[str] = {
        e.sets.get("interface", "").strip().strip('"') for e in dos_entries
    }
    covered_interfaces.discard("")

    if exposed_interfaces:
        missing = sorted(set(exposed_interfaces) - covered_interfaces)
        if missing:
            findings.append(
                make_finding(
                    severity="MEDIUM",
                    category="DoS Policy Protection",
                    target_component="firewall dos-policy -> interface coverage",
                    issue_description=(
                        f"Public-facing interface(s) {_format_list(missing)} have no "
                        "DoS-policy applied. Without anomaly-based protection, "
                        "these interfaces have no firewall-level defense against "
                        "SYN floods, UDP/ICMP floods, or port-scan reconnaissance -- "
                        "such traffic is only limited by whatever the upstream "
                        "network or OS-level defaults allow."
                    ),
                    cli_remediation=(
                        "config firewall DoS-policy\n"
                        f"    edit <next-available-id>\n"
                        f'        set interface "{missing[0]}"\n'
                        '        set srcaddr "all"\n'
                        '        set dstaddr "all"\n'
                        '        set service "ALL"\n'
                        "        config anomaly\n"
                        '            edit "tcp_syn_flood"\n'
                        "                set status enable\n"
                        "                set log enable\n"
                        "                set action block\n"
                        "            next\n"
                        '            edit "tcp_port_scan"\n'
                        "                set status enable\n"
                        "                set log enable\n"
                        "                set action block\n"
                        "            next\n"
                        "        end\n"
                        "    next\n"
                        "end"
                    ),
                )
            )

    # --- For DoS-policies that DO exist, check the anomaly sensors within --
    for entry in dos_entries:
        iface = entry.sets.get("interface", "").strip().strip('"') or "unknown"
        disabled: List[str] = []
        monitor_only: List[str] = []
        unlogged: List[str] = []

        for child in entry.children:
            if child.kind != "config" or child.clean_name != "anomaly":
                continue
            for anomaly in child.children:
                if anomaly.kind != "edit":
                    continue
                aname = anomaly.name.strip().strip('"')
                status = anomaly.sets.get("status", "").strip().strip('"').lower()
                action = anomaly.sets.get("action", "").strip().strip('"').lower()
                log = anomaly.sets.get("log", "").strip().strip('"').lower()

                if status == "disable":
                    disabled.append(aname)
                    continue
                if action in ("pass", "monitor", ""):
                    monitor_only.append(aname)
                if log == "disable":
                    unlogged.append(aname)

        if disabled:
            findings.append(
                make_finding(
                    severity="MEDIUM",
                    category="DoS Policy Protection",
                    target_component=f'firewall dos-policy -> interface "{iface}"',
                    issue_description=(
                        f'DoS-policy on interface "{iface}" has anomaly protection '
                        f"explicitly disabled for: {_format_list(disabled)}. Traffic "
                        "matching these anomaly signatures is not monitored or "
                        "blocked at all."
                    ),
                    cli_remediation=(
                        "config firewall DoS-policy\n"
                        f"    edit <id-for-{iface}>\n"
                        "        config anomaly\n"
                        + "".join(
                            f'            edit "{name}"\n'
                            "                set status enable\n"
                            "                set action block\n"
                            "            next\n"
                            for name in disabled
                        )
                        + "        end\n"
                        "    next\n"
                        "end"
                    ),
                )
            )

        if monitor_only:
            findings.append(
                make_finding(
                    severity="LOW",
                    category="DoS Policy Protection",
                    target_component=f'firewall dos-policy -> interface "{iface}"',
                    issue_description=(
                        f'DoS-policy on interface "{iface}" has anomaly sensor(s) '
                        f"{_format_list(monitor_only)} enabled but not set to block "
                        "(action is pass/monitor). Matching flood/scan traffic is "
                        "logged but still reaches the device."
                    ),
                    cli_remediation=(
                        "config firewall DoS-policy\n"
                        f"    edit <id-for-{iface}>\n"
                        "        config anomaly\n"
                        + "".join(
                            f'            edit "{name}"\n'
                            "                set action block\n"
                            "            next\n"
                            for name in monitor_only
                        )
                        + "        end\n"
                        "    next\n"
                        "end"
                    ),
                )
            )

        if unlogged:
            findings.append(
                make_finding(
                    severity="LOW",
                    category="DoS Policy Protection",
                    target_component=f'firewall dos-policy -> interface "{iface}"',
                    issue_description=(
                        f'DoS-policy on interface "{iface}" has anomaly sensor(s) '
                        f"{_format_list(unlogged)} enabled with logging disabled, "
                        "reducing visibility into flood/scan attempts against this "
                        "interface."
                    ),
                    cli_remediation=(
                        "config firewall DoS-policy\n"
                        f"    edit <id-for-{iface}>\n"
                        "        config anomaly\n"
                        + "".join(
                            f'            edit "{name}"\n'
                            "                set log enable\n"
                            "            next\n"
                            for name in unlogged
                        )
                        + "        end\n"
                        "    next\n"
                        "end"
                    ),
                )
            )

    return findings


def check_shaping_policy(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    shaping_configs = find_config_blocks(root, "firewall shaping-policy")
    shaping_entries = [e for cfg in shaping_configs for e in cfg.children if e.kind == "edit"]

    referenced_intf_tokens: Set[str] = set()

    for entry in shaping_entries:
        sets = entry.sets
        policy_id = entry.name.strip().strip('"')
        name = sets.get("name", "").strip().strip('"') or f"policy {policy_id}"
        status = sets.get("status", "enable").strip().strip('"').lower()

        for key in ("srcintf", "dstintf"):
            referenced_intf_tokens.update(t.strip('"').lower() for t in tokenize_value(sets.get(key, "")))

        if status == "disable":
            findings.append(
                make_finding(
                    severity="LOW",
                    category="Traffic Shaping Policy",
                    target_component=f"firewall shaping-policy -> edit {policy_id} ({name})",
                    issue_description=(
                        f'Shaping policy "{name}" (edit {policy_id}) is disabled. '
                        "Bandwidth/QoS control intended for its matched traffic is "
                        "not being enforced."
                    ),
                    cli_remediation=(
                        "config firewall shaping-policy\n"
                        f"    edit {policy_id}\n"
                        "        set status enable\n"
                        "    next\n"
                        "end"
                    ),
                )
            )
            continue

        shaper = sets.get("traffic-shaper", "").strip().strip('"')
        shaper_rev = sets.get("traffic-shaper-reverse", "").strip().strip('"')
        per_ip = sets.get("per-ip-shaper", "").strip().strip('"')

        if not (shaper or shaper_rev or per_ip):
            findings.append(
                make_finding(
                    severity="MEDIUM",
                    category="Traffic Shaping Policy",
                    target_component=f"firewall shaping-policy -> edit {policy_id} ({name})",
                    issue_description=(
                        f'Shaping policy "{name}" (edit {policy_id}) matches traffic '
                        "but has no traffic-shaper, reverse shaper, or per-IP shaper "
                        "assigned. The rule matches traffic but enforces no rate "
                        "limit -- it has no practical effect."
                    ),
                    cli_remediation=(
                        "config firewall shaping-policy\n"
                        f"    edit {policy_id}\n"
                        '        set traffic-shaper "<shaper-profile-name>"\n'
                        "    next\n"
                        "end"
                    ),
                )
            )

    # --- Guest/high-risk zones with no shaping-policy at all ---------------
    guest_ifaces: List[str] = []
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue
            name = entry.name.strip().strip('"')
            alias = entry.sets.get("alias", "").strip().strip('"')
            if "guest" in name.lower() or "guest" in alias.lower():
                guest_ifaces.append(name)

    if guest_ifaces:
        uncovered_guest = [i for i in guest_ifaces if i.lower() not in referenced_intf_tokens]
        if uncovered_guest:
            findings.append(
                make_finding(
                    severity="MEDIUM",
                    category="Traffic Shaping Policy",
                    target_component="firewall shaping-policy -> guest/high-risk zone coverage",
                    issue_description=(
                        f"Guest/high-risk interface(s) {_format_list(uncovered_guest)} "
                        "have no shaping-policy at all in this configuration. A "
                        "compromised or abusive host on these interfaces has no "
                        "bandwidth ceiling, risking resource exhaustion for the "
                        "rest of the network."
                    ),
                    cli_remediation=(
                        "config firewall shaper traffic-shaper\n"
                        '    edit "guest-limit"\n'
                        "        set maximum-bandwidth 10000\n"
                        "    next\n"
                        "end\n"
                        "config firewall shaping-policy\n"
                        "    edit <next-available-id>\n"
                        f'        set srcintf "{uncovered_guest[0]}"\n'
                        '        set dstintf "any"\n'
                        '        set srcaddr "all"\n'
                        '        set dstaddr "all"\n'
                        '        set service "ALL"\n'
                        '        set traffic-shaper "guest-limit"\n'
                        "        set status enable\n"
                        "    next\n"
                        "end"
                    ),
                )
            )

    return findings
