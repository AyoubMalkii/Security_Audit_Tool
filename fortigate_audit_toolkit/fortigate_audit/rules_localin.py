"""
fortigate_audit.rules_localin
================================

Local-in policy coverage checks (`config firewall local-in-policy`).

FortiOS `allowaccess` on an interface controls *which protocols* the
management daemons will accept; it does not, by itself, restrict *which
source addresses* may reach those daemons. That restriction is the job of
`config firewall local-in-policy`. A common, high-impact misconfiguration
this module detects:

  1. An interface has management protocols enabled via allowaccess, but no
     local-in-policy entry references that interface at all -- management
     is reachable from anywhere allowaccess permits, unfiltered by policy.
  2. A local-in-policy does reference the interface, but its `service` list
     doesn't cover every protocol allowaccess permits there (a partial-
     coverage gap).
  3. The admin SSH/HTTPS port has been moved away from the FortiOS default
     (`admin-ssh-port` / `admin-sport` in `config system global`), but the
     local-in-policy's service objects still only cover the *default* port
     -- so the policy silently does not apply to the daemon's real port.

Zero third-party dependencies -- standard library only.

Known limitations (documented so results aren't over-trusted):
  - Coverage is evaluated using each policy's literal `intf` value; zone-
    based local-in policies (where `intf` names a `config system zone`
    rather than a physical interface) are matched by name only -- if your
    local-in-policy targets a zone name, make sure that zone name doesn't
    collide with an interface name, or coverage may be misreported.
  - Only `action accept` local-in-policy entries are treated as providing
    coverage; explicit deny entries are not currently modeled as intentional
    blocks (a deny-only interface will be reported as uncovered).
"""

from __future__ import annotations

from typing import Dict, List, Set

from .parser import Block, find_config_blocks, tokenize_value
from .rules import make_finding
from .services import parse_custom_services, service_covers_port, service_covers_protocol_only

# allowaccess token -> (display service name, protocol, default port or None)
ADMIN_PROTOCOL_MAP = {
    "http": ("HTTP", "TCP", 80),
    "https": ("HTTPS", "TCP", 443),
    "ssh": ("SSH", "TCP", 22),
    "telnet": ("TELNET", "TCP", 23),
    "snmp": ("SNMP", "UDP", 161),
    "ping": ("PING", "ICMP", None),
    "fgfm": ("FABRIC", "TCP", 541),
    "fabric": ("FABRIC", "TCP", 541),
}


def _collect_interface_admin_protocols(root: Block) -> Dict[str, Set[str]]:
    """Return {interface_name: {'https','ssh',...}} for interfaces with any admin protocol enabled."""
    result: Dict[str, Set[str]] = {}
    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue
            iface_name = entry.name.strip().strip('"')
            allowed = {t.lower() for t in tokenize_value(entry.sets.get("allowaccess", ""))}
            admin_tokens = allowed & set(ADMIN_PROTOCOL_MAP.keys())
            if admin_tokens:
                result[iface_name] = admin_tokens
    return result


def check_local_in_policy_coverage(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    iface_admin_map = _collect_interface_admin_protocols(root)
    if not iface_admin_map:
        return findings

    # Effective admin daemon ports (may differ from FortiOS defaults).
    global_sets: Dict[str, str] = {}
    for gb in find_config_blocks(root, "system global"):
        global_sets.update(gb.sets)
    admin_ssh_port_raw = global_sets.get("admin-ssh-port", "").strip().strip('"')
    admin_https_port_raw = global_sets.get("admin-sport", "").strip().strip('"')
    admin_ssh_port = int(admin_ssh_port_raw) if admin_ssh_port_raw.isdigit() else 22
    admin_https_port = int(admin_https_port_raw) if admin_https_port_raw.isdigit() else 443

    service_table = parse_custom_services(root)

    local_in_entries: List[Block] = []
    for li_config in find_config_blocks(root, "firewall local-in-policy"):
        local_in_entries.extend(e for e in li_config.children if e.kind == "edit")

    for iface_name, admin_tokens in iface_admin_map.items():
        matching = [
            e
            for e in local_in_entries
            if e.sets.get("intf", "").strip().strip('"').lower() == iface_name.lower()
            and e.sets.get("action", "accept").strip().strip('"').lower() == "accept"
        ]

        if not matching:
            display = ", ".join(sorted(ADMIN_PROTOCOL_MAP[t][0] for t in admin_tokens))
            findings.append(
                make_finding(
                    severity="CRITICAL",
                    category="Local-In Policy Coverage",
                    target_component=f'firewall local-in-policy -> "{iface_name}"',
                    issue_description=(
                        f'Interface "{iface_name}" allows management protocol(s) '
                        f"{display} via allowaccess, but no local-in-policy entry "
                        "restricts which source addresses may reach them on this "
                        "interface. Management is effectively reachable from any "
                        "address the interface itself permits."
                    ),
                    cli_remediation=(
                        "config firewall local-in-policy\n"
                        "    edit <next-available-policy-id>\n"
                        f'        set intf "{iface_name}"\n'
                        '        set srcaddr "<trusted-mgmt-subnet>"\n'
                        '        set dstaddr "all"\n'
                        "        set action accept\n"
                        f"        set service {' '.join(sorted(ADMIN_PROTOCOL_MAP[t][0] for t in admin_tokens))}\n"
                        '        set schedule "always"\n'
                        "    next\n"
                        "end"
                    ),
                )
            )
            continue

        # Determine which admin tokens are actually covered by matching policies,
        # accounting for non-default admin ports where relevant.
        covered: Set[str] = set()
        port_mismatch_tokens: Set[str] = set()

        for token in admin_tokens:
            _display, proto, default_port = ADMIN_PROTOCOL_MAP[token]
            effective_port = {
                "ssh": admin_ssh_port,
                "https": admin_https_port,
            }.get(token, default_port)

            for entry in matching:
                svc_tokens = tokenize_value(entry.sets.get("service", ""))
                for svc in svc_tokens:
                    if effective_port is None:
                        if service_covers_protocol_only(svc, proto, service_table):
                            covered.add(token)
                            break
                    else:
                        if service_covers_port(svc, effective_port, proto, service_table):
                            covered.add(token)
                            break
                if token in covered:
                    break

            if token not in covered and effective_port is not None and effective_port != default_port:
                # Check whether the *default* port would have been covered --
                # if so, this is specifically a port-mismatch, not a full gap.
                for entry in matching:
                    svc_tokens = tokenize_value(entry.sets.get("service", ""))
                    if any(
                        service_covers_port(svc, default_port, proto, service_table)
                        for svc in svc_tokens
                    ):
                        port_mismatch_tokens.add(token)
                        break

        missing = admin_tokens - covered

        if port_mismatch_tokens:
            for token in sorted(port_mismatch_tokens):
                display, proto, default_port = ADMIN_PROTOCOL_MAP[token]
                effective_port = {"ssh": admin_ssh_port, "https": admin_https_port}[token]
                findings.append(
                    make_finding(
                        severity="MEDIUM",
                        category="Local-In Policy Coverage",
                        target_component=f'firewall local-in-policy -> "{iface_name}"',
                        issue_description=(
                            f'{display} on interface "{iface_name}" has been moved to '
                            f"non-default port {effective_port} (via "
                            f"{'admin-ssh-port' if token == 'ssh' else 'admin-sport'} "
                            f"in system global), but the matching local-in-policy's "
                            f"service list only covers the standard {display} port "
                            f"({default_port}). The policy does not actually apply "
                            "to the port the daemon is listening on."
                        ),
                        cli_remediation=(
                            "config firewall service custom\n"
                            f'    edit "CUSTOM-{display}-{effective_port}"\n'
                            f"        set tcp-portrange {effective_port}\n"
                            "    next\n"
                            "end\n"
                            "config firewall local-in-policy\n"
                            f"    edit <matching-policy-id-for-{iface_name}>\n"
                            f'        set service "CUSTOM-{display}-{effective_port}"\n'
                            "    next\n"
                            "end"
                        ),
                    )
                )
            missing -= port_mismatch_tokens

        if missing:
            display_missing = ", ".join(sorted(ADMIN_PROTOCOL_MAP[t][0] for t in missing))
            findings.append(
                make_finding(
                    severity="HIGH",
                    category="Local-In Policy Coverage",
                    target_component=f'firewall local-in-policy -> "{iface_name}"',
                    issue_description=(
                        f'Local-in-policy for interface "{iface_name}" has partial '
                        f"coverage: {display_missing} {'is' if len(missing) == 1 else 'are'} "
                        "enabled via allowaccess but not included in any matching "
                        "local-in-policy's service list on this interface."
                    ),
                    cli_remediation=(
                        "config firewall local-in-policy\n"
                        f"    edit <matching-policy-id-for-{iface_name}>\n"
                        f"        set service {' '.join(sorted(ADMIN_PROTOCOL_MAP[t][0] for t in missing))}\n"
                        "    next\n"
                        "end"
                    ),
                )
            )

    return findings
