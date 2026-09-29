"""
fortigate_audit.rules_ospf
=============================

OSPF authentication check (`config router ospf`).

OSPF has no built-in trust model -- any device that can inject OSPF packets
into a segment can influence routing unless authentication is configured.
FortiOS exposes authentication in two places that are configured
independently:

    config router ospf
        config area
            edit "0.0.0.10"
                set authentication message-digest
            next
        end
        config ospf-interface
            edit "wan1-ospf"
                set interface "port1"
                set authentication message-digest
            next
        end
    end

This module checks both, absolutely (an area or interface with no
authentication is a finding on its own) and relatively (if one layer is
secured and the other isn't at all, that inconsistency is worth a human
verifying against the specific firmware's inheritance behavior).

Zero third-party dependencies -- standard library only.

Known limitations:
  - FortiOS's exact inheritance behavior between area-level and
    interface-level authentication has varied across firmware versions and
    isn't asserted here as a specific vulnerable outcome -- this module
    flags the inconsistency for review rather than claiming which layer
    "wins."
  - Area-to-interface binding (`config router ospf` -> `config network` ->
    `set area`) isn't cross-referenced, so a specific interface can't be
    tied back to a specific area's authentication setting -- findings are
    reported at the area and interface level independently.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from .parser import Block, find_config_blocks
from .rules import make_finding

SECURED_AUTH_VALUES = {"message-digest", "text"}


def _is_secured(auth_value: str) -> bool:
    return auth_value.strip().strip('"').lower() in SECURED_AUTH_VALUES


def check_ospf_authentication(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    ospf_blocks = find_config_blocks(root, "router ospf")
    if not ospf_blocks:
        return findings

    for ospf in ospf_blocks:
        areas: List[Tuple[str, bool]] = []
        ospf_ifaces: List[Tuple[str, str, bool]] = []  # (edit-name, bound-interface, secured)

        for child in ospf.children:
            if child.kind != "config":
                continue

            if child.clean_name == "area":
                for entry in child.children:
                    if entry.kind != "edit":
                        continue
                    area_id = entry.name.strip().strip('"')
                    secured = _is_secured(entry.sets.get("authentication", ""))
                    areas.append((area_id, secured))

            elif child.clean_name == "ospf-interface":
                for entry in child.children:
                    if entry.kind != "edit":
                        continue
                    edit_name = entry.name.strip().strip('"')
                    bound_iface = entry.sets.get("interface", "").strip().strip('"')
                    secured = _is_secured(entry.sets.get("authentication", ""))
                    ospf_ifaces.append((edit_name, bound_iface, secured))

        # --- Per-area findings: each unauthenticated area is a finding on its own ---
        for area_id, secured in areas:
            if not secured:
                findings.append(
                    make_finding(
                        severity="HIGH",
                        category="OSPF Authentication",
                        target_component=f'router ospf -> area "{area_id}"',
                        issue_description=(
                            f'OSPF area "{area_id}" has no authentication configured '
                            "(missing, or set to 'none'). Any device able to inject OSPF "
                            "packets into this area can advertise routes, redirect "
                            "traffic, or black-hole it -- a route-hijack risk with no "
                            "credential barrier."
                        ),
                        cli_remediation=(
                            "config router ospf\n"
                            "    config area\n"
                            f'        edit "{area_id}"\n'
                            "            set authentication message-digest\n"
                            "        next\n"
                            "    end\n"
                            "end\n"
                            "# Each participating interface also needs a matching md5-key:\n"
                            "config router ospf\n"
                            "    config ospf-interface\n"
                            f'        edit "{area_id}-auth"\n'
                            '            set interface "<interface-in-this-area>"\n'
                            "            set authentication message-digest\n"
                            "            set md5-keys\n"
                            "                edit 1\n"
                            "                    set key-string <shared-secret>\n"
                            "                next\n"
                            "            end\n"
                            "        next\n"
                            "    end\n"
                            "end"
                        ),
                    )
                )

        # --- Per-interface findings ------------------------------------------
        for edit_name, bound_iface, secured in ospf_ifaces:
            if not secured:
                iface_display = bound_iface or edit_name
                findings.append(
                    make_finding(
                        severity="HIGH",
                        category="OSPF Authentication",
                        target_component=f'router ospf -> ospf-interface "{edit_name}"',
                        issue_description=(
                            f'OSPF interface entry "{edit_name}" (bound to '
                            f'"{iface_display}") has no authentication configured. '
                            "Neighbors are formed and routes accepted from this "
                            "interface with no credential check."
                        ),
                        cli_remediation=(
                            "config router ospf\n"
                            "    config ospf-interface\n"
                            f'        edit "{edit_name}"\n'
                            "            set authentication message-digest\n"
                            "            set md5-keys\n"
                            "                edit 1\n"
                            "                    set key-string <shared-secret>\n"
                            "                next\n"
                            "            end\n"
                            "        next\n"
                            "    end\n"
                            "end"
                        ),
                    )
                )

        # --- Inconsistency between the two layers ----------------------------
        any_area_secured = any(secured for _, secured in areas)
        any_iface_secured = any(secured for _, _, secured in ospf_ifaces)

        if not areas and not ospf_ifaces:
            findings.append(
                make_finding(
                    severity="CRITICAL",
                    category="OSPF Authentication",
                    target_component="router ospf",
                    issue_description=(
                        "OSPF is configured (`config router ospf` is present) but neither "
                        "an area nor an ospf-interface block sets any authentication at "
                        "all. OSPF is running with zero authentication anywhere -- "
                        "susceptible to unauthenticated route injection or hijacking from "
                        "any device that can reach an OSPF-speaking interface."
                    ),
                    cli_remediation=(
                        "config router ospf\n"
                        "    config ospf-interface\n"
                        '        edit "secure-ospf"\n'
                        '            set interface "<ospf-speaking-interface>"\n'
                        "            set authentication message-digest\n"
                        "            set md5-keys\n"
                        "                edit 1\n"
                        "                    set key-string <shared-secret>\n"
                        "                next\n"
                        "            end\n"
                        "        next\n"
                        "    end\n"
                        "end"
                    ),
                )
            )
        elif any_area_secured != any_iface_secured:
            findings.append(
                make_finding(
                    severity="MEDIUM",
                    category="OSPF Authentication",
                    target_component="router ospf -> area vs. ospf-interface authentication",
                    issue_description=(
                        "OSPF authentication is inconsistent between the area and "
                        "interface layers: "
                        + (
                            "area-level authentication is configured, but no "
                            "ospf-interface entry sets authentication at all."
                            if any_area_secured
                            else "interface-level authentication is configured, but no "
                            "area sets authentication at all."
                        )
                        + " Verify which layer actually governs the effective "
                        "authentication FortiOS applies on this firmware version -- "
                        "area and interface settings can diverge in practice."
                    ),
                    cli_remediation=(
                        "# Ensure BOTH layers are set consistently rather than relying on\n"
                        "# one to imply the other:\n"
                        "config router ospf\n"
                        "    config area\n"
                        '        edit "<area-id>"\n'
                        "            set authentication message-digest\n"
                        "        next\n"
                        "    end\n"
                        "    config ospf-interface\n"
                        '        edit "<interface-entry-name>"\n'
                        '            set interface "<matching-interface>"\n'
                        "            set authentication message-digest\n"
                        "        next\n"
                        "    end\n"
                        "end"
                    ),
                )
            )

    return findings
