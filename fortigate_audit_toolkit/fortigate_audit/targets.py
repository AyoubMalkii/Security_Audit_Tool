"""
fortigate_audit.targets
==========================

Extracts device metadata and network-reachable targets (IP/port/service
tuples) from an already-parsed FortiOS `Block` tree, for hand-off to the
active scanner (`fortigate_audit.active_scan`) and CVE correlator
(`fortigate_audit.cve_matcher`).

This intentionally reuses `fortigate_audit.parser` (the same tree the
static audit rules run against) instead of a second, independent regex
parser -- one parser, one source of truth, no risk of the two halves of
the toolkit disagreeing about what a config file says.

The one exception is the FortiOS version/build banner, which lives in a
`#config-version=...` comment line above the actual CLI grammar (comment
lines are intentionally skipped by the tree parser), so it's read directly
from the raw text via a small dedicated regex.

Zero third-party dependencies -- standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from .parser import Block, find_config_blocks, find_config_blocks_where, tokenize_value


@dataclass
class NetworkTarget:
    ip: str
    port: int
    service: str
    source: str
    protocol: str = "tcp"
    notes: str = ""


def _is_public_ip(ip: str) -> bool:
    """Return True if the IP is a routable public address (RFC1918/loopback/link-local excluded)."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    private = (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
        or ip.startswith("169.254.")
    )
    return not private


def extract_device_metadata(config_text: str, root: Block) -> Dict[str, str]:
    device: Dict[str, str] = {}

    m = re.search(
        r"#config-version=([^:]+):opmode=\d+:vdom=\d+:user=(\S+)", config_text
    )
    if m:
        device["version_string"] = m.group(1)
        device["config_user"] = m.group(2)
        vm = re.search(r"-(\d+\.\d+\.\d+)-FW-build(\d+)", m.group(1))
        if vm:
            device["fortios_version"] = vm.group(1)
            device["build"] = vm.group(2)

    for global_block in find_config_blocks(root, "system global"):
        hostname = global_block.sets.get("hostname", "").strip().strip('"')
        if hostname:
            device["hostname"] = hostname

    return device


def extract_admin_ports(root: Block) -> Dict[str, int]:
    ports: Dict[str, int] = {}
    for global_block in find_config_blocks(root, "system global"):
        for key, label in (
            ("admin-port", "http-admin"),
            ("admin-sport", "https-admin"),
            ("admin-ssh-port", "ssh-admin"),
        ):
            raw = global_block.sets.get(key, "").strip().strip('"')
            if raw.isdigit():
                ports[label] = int(raw)
    return ports


def extract_interfaces(root: Block) -> List[Dict[str, str]]:
    interfaces: List[Dict[str, str]] = []
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue
            ip_tokens = entry.sets.get("ip", "").split()
            interfaces.append(
                {
                    "name": entry.name.strip().strip('"'),
                    "ip": ip_tokens[0] if ip_tokens else "",
                    "mask": ip_tokens[1] if len(ip_tokens) > 1 else "",
                    "alias": entry.sets.get("alias", "").strip().strip('"'),
                    "role": entry.sets.get("role", "").strip().strip('"'),
                    "allowaccess": entry.sets.get("allowaccess", "").strip(),
                    "type": entry.sets.get("type", "").strip().strip('"') or "physical",
                }
            )
    return interfaces


def extract_ssl_vpn(root: Block) -> Dict[str, object]:
    result: Dict[str, object] = {}
    blocks = find_config_blocks(root, "vpn ssl settings")
    if blocks:
        b = blocks[0]
        status = b.sets.get("status", "").strip().strip('"').lower()
        result["enabled"] = status != "disable"
        port_raw = b.sets.get("port", "").strip().strip('"')
        result["port"] = int(port_raw) if port_raw.isdigit() else 443
        result["cert"] = b.sets.get("servercert", "").strip().strip('"')
        result["min_tls"] = b.sets.get("ssl-min-proto-ver", "").strip().strip('"')
    return result


def extract_ipsec_peers(root: Block) -> List[Dict[str, str]]:
    peers: List[Dict[str, str]] = []
    for phase1_config in find_config_blocks(root, "vpn ipsec phase1-interface"):
        for entry in phase1_config.children:
            if entry.kind != "edit":
                continue
            gw = entry.sets.get("remote-gw", "").strip().strip('"')
            if not gw:
                continue
            ike_version = entry.sets.get("ike-version", "1").strip().strip('"') or "1"
            peers.append(
                {
                    "name": entry.name.strip().strip('"'),
                    "remote_gw": gw,
                    "ike_version": ike_version,
                }
            )
    return peers


def extract_snmp(root: Block) -> Dict[str, object]:
    snmp: Dict[str, object] = {"enabled": False, "v3_users": [], "has_v2c": False, "v2c_communities": []}

    for sysinfo_block in find_config_blocks(root, "system snmp sysinfo"):
        status = sysinfo_block.sets.get("status", "").strip().strip('"').lower()
        snmp["enabled"] = status == "enable"

    for user_config in find_config_blocks(root, "system snmp user"):
        for entry in user_config.children:
            if entry.kind != "edit":
                continue
            snmp["v3_users"].append(
                {
                    "name": entry.name.strip().strip('"'),
                    "notify_host": entry.sets.get("notify-hosts", "").strip().strip('"'),
                    "security_level": entry.sets.get("security-level", "unknown").strip().strip('"'),
                }
            )

    community_blocks = find_config_blocks(root, "system snmp community")
    if community_blocks:
        snmp["has_v2c"] = True
        for community_config in community_blocks:
            for entry in community_config.children:
                if entry.kind == "edit":
                    cname = entry.sets.get("name", "").strip().strip('"') or entry.name.strip().strip('"')
                    snmp["v2c_communities"].append(cname)

    return snmp


def extract_syslog(root: Block) -> List[str]:
    servers: List[str] = []
    blocks = find_config_blocks_where(
        root, lambda name: name.startswith("log syslogd") and name.endswith("setting")
    )
    for block in blocks:
        server = block.sets.get("server", "").strip().strip('"')
        if server:
            servers.append(server)
    return servers


def extract_dns(root: Block) -> Dict[str, str]:
    dns: Dict[str, str] = {}
    for dns_block in find_config_blocks(root, "system dns"):
        dns["primary"] = dns_block.sets.get("primary", "").strip().strip('"')
        dns["secondary"] = dns_block.sets.get("secondary", "").strip().strip('"')
    return dns


def extract_ntp(root: Block) -> Dict[str, object]:
    ntp: Dict[str, object] = {"server_mode": False, "servers": []}
    for ntp_block in find_config_blocks(root, "system ntp"):
        server_mode = ntp_block.sets.get("server-mode", "").strip().strip('"').lower()
        ntp["server_mode"] = server_mode == "enable"

        nested_found = False
        for child in ntp_block.children:
            if child.kind == "config" and child.clean_name == "ntpserver":
                nested_found = True
                for entry in child.children:
                    if entry.kind == "edit":
                        srv = entry.sets.get("server", "").strip().strip('"')
                        if srv:
                            ntp["servers"].append(srv)

        if not nested_found:
            raw = ntp_block.sets.get("ntpserver", "")
            ntp["servers"].extend(t.strip('"') for t in tokenize_value(raw))

    return ntp


def extract_vips(root: Block) -> List[Dict[str, Optional[object]]]:
    vips: List[Dict[str, Optional[object]]] = []
    for vip_config in find_config_blocks(root, "firewall vip"):
        for entry in vip_config.children:
            if entry.kind != "edit":
                continue
            extip = entry.sets.get("extip", "").strip().strip('"')
            if not extip:
                continue
            extport = entry.sets.get("extport", "").strip().strip('"')
            mappedport = entry.sets.get("mappedport", "").strip().strip('"')
            vips.append(
                {
                    "name": entry.name.strip().strip('"'),
                    "extip": extip,
                    "mapped_ip": entry.sets.get("mappedip", "").strip().strip('"'),
                    "ext_port": int(extport) if extport.isdigit() else None,
                    "mapped_port": int(mappedport) if mappedport.isdigit() else None,
                }
            )
    return vips


def build_targets(interfaces, admin_ports, ssl_vpn, ipsec_peers, snmp) -> List[NetworkTarget]:
    """Consolidate parsed sections into a flat list of network-reachable probe targets."""
    targets: List[NetworkTarget] = []

    wan_ips = [i["ip"] for i in interfaces if i.get("role") == "wan" and i.get("ip")]
    public_ips = [i["ip"] for i in interfaces if i.get("ip") and _is_public_ip(i["ip"])]
    all_wan = sorted(set(wan_ips + public_ips))

    for ip in all_wan:
        if admin_ports.get("https-admin"):
            targets.append(
                NetworkTarget(
                    ip=ip,
                    port=admin_ports["https-admin"],
                    service="https-admin",
                    source="system.global:admin-sport",
                    notes="FortiGate HTTPS management -- check for auth bypass CVEs",
                )
            )
        if admin_ports.get("http-admin"):
            targets.append(
                NetworkTarget(
                    ip=ip,
                    port=admin_ports["http-admin"],
                    service="http-admin",
                    source="system.global:admin-port",
                    notes="HTTP admin (non-TLS)",
                )
            )
        if admin_ports.get("ssh-admin"):
            targets.append(
                NetworkTarget(
                    ip=ip,
                    port=admin_ports["ssh-admin"],
                    service="ssh-admin",
                    source="system.global:admin-ssh-port",
                    protocol="tcp",
                    notes="SSH management",
                )
            )

    if ssl_vpn:
        for ip in all_wan:
            targets.append(
                NetworkTarget(
                    ip=ip,
                    port=ssl_vpn.get("port", 443),
                    service="ssl-vpn",
                    source="vpn.ssl.settings:port",
                    notes=(
                        f"SSL-VPN {'DISABLED in config' if not ssl_vpn.get('enabled') else 'ENABLED'} "
                        f"-- port {ssl_vpn.get('port', 443)}"
                    ),
                )
            )

    for peer in ipsec_peers:
        for port, svc in ((500, "ike"), (4500, "ipsec-nat-t")):
            targets.append(
                NetworkTarget(
                    ip=peer["remote_gw"],
                    port=port,
                    service=svc,
                    source=f"vpn.ipsec.phase1:{peer['name']}",
                    protocol="udp",
                    notes=f"IKEv{peer['ike_version']} peer -- probing from outside",
                )
            )

    snmp_ifaces = [i for i in interfaces if "snmp" in i.get("allowaccess", "").lower().split() and i.get("ip")]
    for iface in snmp_ifaces:
        v3_names = [u["name"] for u in snmp.get("v3_users", [])]
        targets.append(
            NetworkTarget(
                ip=iface["ip"],
                port=161,
                service="snmp",
                source=f"interface:{iface['name']}:allowaccess",
                protocol="udp",
                notes=f"SNMP configured (v3 users: {v3_names})" if v3_names else "SNMP configured",
            )
        )

    fabric_ifaces = [
        i for i in interfaces
        if ("fgfm" in i.get("allowaccess", "").lower().split() or "fabric" in i.get("allowaccess", "").lower().split())
        and i.get("ip")
    ]
    for iface in fabric_ifaces:
        targets.append(
            NetworkTarget(
                ip=iface["ip"],
                port=541,
                service="fabric",
                source=f"interface:{iface['name']}:allowaccess",
                protocol="tcp",
                notes="FGFM/Security Fabric management (fgfmd) -- relevant to CVE-2024-23113, CVE-2025-25249, CVE-2025-53847",
            )
        )

    capwap_ifaces = [i for i in interfaces if "capwap" in i.get("allowaccess", "").lower().split() and i.get("ip")]
    for iface in capwap_ifaces:
        targets.append(
            NetworkTarget(
                ip=iface["ip"],
                port=5246,
                service="capwap",
                source=f"interface:{iface['name']}:allowaccess",
                protocol="udp",
                notes="CAPWAP wireless controller tunnel -- relevant to CAPWAP daemon CVEs",
            )
        )

    return targets


def parse_config(config_text: str, root: Block) -> Dict[str, object]:
    """
    Extract every section this module knows how to read from an already-
    parsed FortiOS `Block` tree, matching the shape previously produced by
    the scanner's standalone regex parser (so `active_scan` / `cve_matcher`
    / the dashboard don't need to change).
    """
    interfaces = extract_interfaces(root)
    admin_ports = extract_admin_ports(root)
    ssl_vpn = extract_ssl_vpn(root)
    ipsec_vpn = extract_ipsec_peers(root)
    snmp = extract_snmp(root)
    vips = extract_vips(root)

    result: Dict[str, object] = {
        "device": extract_device_metadata(config_text, root),
        "interfaces": interfaces,
        "admin_ports": admin_ports,
        "ssl_vpn": ssl_vpn,
        "ipsec_vpn": ipsec_vpn,
        "snmp": snmp,
        "syslog": extract_syslog(root),
        "dns": extract_dns(root),
        "ntp": extract_ntp(root),
        "vips": vips,
    }
    result["targets"] = build_targets(interfaces, admin_ports, ssl_vpn, ipsec_vpn, snmp)

    for vip in vips:
        if vip["ext_port"]:
            result["targets"].append(
                NetworkTarget(
                    ip=vip["extip"],
                    port=vip["ext_port"],
                    service="vip-portforward",
                    source=f"firewall.vip:{vip['name']}",
                    notes=f"Port-forward -> {vip['mapped_ip']}:{vip['mapped_port']}",
                )
            )

    return result
