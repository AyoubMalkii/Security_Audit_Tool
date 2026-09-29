"""
fortigate_audit.rules_segmentation
=====================================

Network segmentation check for management access (`config system zone` +
`config system interface`).

Groups interfaces into zones (using explicit `config system zone` mappings
where present, falling back to treating each unzoned interface as its own
implicit zone), then flags the case where management protocols are enabled
on interfaces spanning many *internal* (non-WAN-facing) zones with no
apparent dedicated management segment -- i.e. no meaningful blast-radius
containment if any one internal zone is compromised.

Zero third-party dependencies -- standard library only.

Known limitations:
  - Only explicit `config system zone` groupings are modeled; VDOM-based or
    SD-WAN zone/virtual-interface groupings are not expanded.
  - "Internal" is determined the same way as the rest of this engine: the
    absence of a WAN/port1/internet/outside naming hint. A zone or
    interface named unconventionally may be misclassified.
"""

from __future__ import annotations

from typing import Dict, List, Set, Tuple

from .parser import Block, find_config_blocks, is_public_facing, tokenize_value
from .rules import make_finding

ADMIN_PROTOCOLS = {"http", "https", "ssh", "telnet", "snmp", "fgfm", "fabric"}

# Below this many internal zones with management access, we don't flag --
# a single internal management zone/VLAN is the expected, hardened pattern.
INTERNAL_ZONE_THRESHOLD = 2

# Name-hint lists for the cross-zone reachability check. A zone or interface
# name/alias matching one of these is classified low- or high-trust; names
# matching neither are left unclassified and never participate in a
# cross-zone finding (better to miss an unconventionally-named zone than to
# misclassify one and produce a false positive).
LOW_TRUST_HINTS = ("guest", "public", "iot")
HIGH_TRUST_HINTS = ("mgmt", "management", "internal", "dc", "datacenter", "core")


def _format_zone_list(names: List[str], max_shown: int = 5) -> str:
    if len(names) <= max_shown:
        return ", ".join(names)
    shown = ", ".join(names[:max_shown])
    remaining = len(names) - max_shown
    return f"{shown} +{remaining} more"


def build_zone_maps(root: Block) -> "Tuple[Dict[str, List[str]], Dict[str, str]]":
    """
    Shared zone-resolution helper, used by both checks in this module.

    Returns (zone_to_interfaces, interface_to_zone):
      - zone_to_interfaces: explicit `config system zone` name -> member
        interface names, PLUS an implicit single-interface "zone" for every
        interface not covered by an explicit zone (so every interface is
        classifiable one way or another).
      - interface_to_zone: reverse lookup, lowercased interface OR zone name
        -> the zone name it belongs to. Zone names map to themselves so a
        firewall policy's srcintf/dstintf can be resolved uniformly whether
        it names a physical interface or a zone directly (FortiOS allows
        both in that field).
    """
    zone_to_ifaces: Dict[str, List[str]] = {}
    assigned_ifaces: Set[str] = set()
    for zone_config in find_config_blocks(root, "system zone"):
        for entry in zone_config.children:
            if entry.kind != "edit":
                continue
            zname = entry.name.strip().strip('"')
            members = [m.strip('"') for m in tokenize_value(entry.sets.get("interface", ""))]
            zone_to_ifaces[zname] = members
            assigned_ifaces.update(m.lower() for m in members)

    all_iface_names: List[str] = []
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind == "edit":
                all_iface_names.append(entry.name.strip().strip('"'))

    for iname in all_iface_names:
        if iname.lower() not in assigned_ifaces:
            zone_to_ifaces.setdefault(iname, [iname])

    interface_to_zone: Dict[str, str] = {}
    for zname, members in zone_to_ifaces.items():
        for m in members:
            interface_to_zone[m.lower()] = zname
    for zname in zone_to_ifaces:
        interface_to_zone.setdefault(zname.lower(), zname)

    return zone_to_ifaces, interface_to_zone


def _classify_trust(zone_name: str) -> str:
    """Return 'low', 'high', or '' (unclassified) based on name-hint matching."""
    lname = zone_name.lower()
    if any(hint in lname for hint in LOW_TRUST_HINTS):
        return "low"
    if any(hint in lname for hint in HIGH_TRUST_HINTS):
        return "high"
    return ""


def check_network_segmentation(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    # interface_name -> set of admin protocol tokens enabled via allowaccess
    iface_admin: Dict[str, Set[str]] = {}
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue
            iname = entry.name.strip().strip('"')
            allowed = {t.lower() for t in tokenize_value(entry.sets.get("allowaccess", ""))}
            hits = allowed & ADMIN_PROTOCOLS
            if hits:
                iface_admin[iname] = hits

    if not iface_admin:
        return findings

    # explicit zone -> [interfaces], reusing the shared helper (see also
    # check_cross_zone_reachability below, which uses the same helper).
    zone_to_ifaces, _interface_to_zone = build_zone_maps(root)

    # the shared helper's implicit zones cover every interface, but this
    # check only cares about ones that also carry admin access -- restrict
    # to the same set the pre-refactor version did, so behavior is unchanged.
    zone_to_ifaces = {
        zname: members for zname, members in zone_to_ifaces.items()
        if any(m in iface_admin for m in members) or zname in iface_admin
    }

    zone_mgmt: Dict[str, Set[str]] = {}
    for zname, members in zone_to_ifaces.items():
        combined: Set[str] = set()
        for m in members:
            combined |= iface_admin.get(m, set())
        if combined:
            zone_mgmt[zname] = combined

    internal_zones_with_mgmt = sorted(z for z in zone_mgmt if not is_public_facing(z))

    if len(internal_zones_with_mgmt) >= INTERNAL_ZONE_THRESHOLD:
        all_protocols: Set[str] = set()
        for z in internal_zones_with_mgmt:
            all_protocols |= zone_mgmt[z]
        protocol_display = ", ".join(
            sorted({"fgfm": "FABRIC", "fabric": "FABRIC"}.get(p, p.upper()) for p in all_protocols)
        )

        findings.append(
            make_finding(
                severity="MEDIUM",
                category="Network Segmentation",
                target_component="system zone -> management access scope",
                issue_description=(
                    f"{len(internal_zones_with_mgmt)} internal zones/segments "
                    f"({_format_zone_list(internal_zones_with_mgmt)}) all permit "
                    f"management access ({protocol_display}) with no apparent "
                    "dedicated management VLAN or zone. A compromise in any one "
                    "of these segments has a direct path to firewall management, "
                    "eliminating the containment benefit of network segmentation."
                ),
                cli_remediation=(
                    "config system interface\n"
                    f'    edit "<interface-in-{internal_zones_with_mgmt[0]}>"\n'
                    "        set allowaccess ping\n"
                    "    next\n"
                    "end\n"
                    "# Create/confirm a single dedicated management zone, then "
                    "restrict allowaccess to it:\n"
                    "config system zone\n"
                    '    edit "mgmt-zone"\n'
                    '        set interface "<dedicated-mgmt-interface>"\n'
                    "    next\n"
                    "end\n"
                    "config firewall local-in-policy\n"
                    "    edit <new-id>\n"
                    '        set intf "<dedicated-mgmt-interface>"\n'
                    '        set srcaddr "<mgmt-admin-hosts>"\n'
                    '        set dstaddr "all"\n'
                    "        set action accept\n"
                    "        set service HTTPS SSH\n"
                    '        set schedule "always"\n'
                    "    next\n"
                    "end"
                ),
            )
        )

    return findings


def check_cross_zone_reachability(root: Block) -> List[Dict[str, str]]:
    """
    Flag any enabled ACCEPT firewall policy whose source touches a
    low-trust zone (guest/public/IoT name hints) while its destination
    touches a high-trust zone (mgmt/internal/dc/core name hints).

    This is a different question from `check_network_segmentation` above:
    that function asks "which zones have management protocols reachable
    via allowaccess on their own interfaces"; this one asks "does an
    actual firewall policy exist that lets a low-trust zone traverse into
    a high-trust one" -- a genuine segmentation failure at the policy
    layer, independent of what allowaccess permits.

    Both zone name-hint lists are intentionally conservative: a zone or
    interface matching neither list is left unclassified and never
    triggers a finding here, since guessing trust tiers from an unfamiliar
    naming convention risks false positives in a way that missing an
    unconventionally-named zone doesn't.
    """
    findings: List[Dict[str, str]] = []
    _, interface_to_zone = build_zone_maps(root)

    for policy_config in find_config_blocks(root, "firewall policy"):
        for entry in policy_config.children:
            if entry.kind != "edit":
                continue

            sets = entry.sets
            if sets.get("status", "enable").strip().strip('"').lower() == "disable":
                continue
            if sets.get("action", "").strip().strip('"').lower() != "accept":
                continue

            srcintf_tokens = [t.strip('"').lower() for t in tokenize_value(sets.get("srcintf", ""))]
            dstintf_tokens = [t.strip('"').lower() for t in tokenize_value(sets.get("dstintf", ""))]

            src_zones = {interface_to_zone.get(t, t) for t in srcintf_tokens}
            dst_zones = {interface_to_zone.get(t, t) for t in dstintf_tokens}

            low_src_zones = sorted(z for z in src_zones if _classify_trust(z) == "low")
            high_dst_zones = sorted(z for z in dst_zones if _classify_trust(z) == "high")

            if low_src_zones and high_dst_zones:
                policy_id = entry.name.strip().strip('"')
                name = sets.get("name", "").strip().strip('"') or f"policy {policy_id}"

                findings.append(
                    make_finding(
                        severity="CRITICAL",
                        category="Network Segmentation",
                        target_component=f"firewall policy -> edit {policy_id} ({name})",
                        issue_description=(
                            f'Policy "{name}" (edit {policy_id}) permits traffic from '
                            f"low-trust zone(s) {', '.join(low_src_zones)} directly into "
                            f"high-trust zone(s) {', '.join(high_dst_zones)}. This is a "
                            "direct segmentation failure at the policy layer -- a "
                            "compromised or malicious host in the low-trust zone has a "
                            "policy-sanctioned path into the protected zone, regardless "
                            "of what any single interface's allowaccess permits."
                        ),
                        cli_remediation=(
                            "config firewall policy\n"
                            f"    edit {policy_id}\n"
                            "        set status disable\n"
                            "    next\n"
                            "end\n"
                            "# If limited access is genuinely required, replace the broad\n"
                            "# allow with tightly scoped srcaddr/dstaddr/service, explicit\n"
                            "# logging, and security profiles -- never a direct low-trust-\n"
                            "# to-high-trust path with no further restriction."
                        ),
                    )
                )

    return findings
