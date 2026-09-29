"""
fortigate_audit.services
==========================

Resolves FortiOS service objects (built-in and user-defined
`config firewall service custom`) to concrete protocol/port ranges.

This exists specifically to answer questions like:
    "The local-in-policy allows service 'SSH' on this interface -- does
     that actually cover the port the admin SSH daemon is listening on
     (which may have been changed away from the default 22 via
     `config system global -> set admin-ssh-port`)?"

Zero third-party dependencies -- standard library only.

Known limitations (documented so results aren't over-trusted):
  - FortiOS ships many more built-in service objects than are listed in
    DEFAULT_SERVICE_PORTS below; only the ones relevant to admin/management
    traffic (HTTP/HTTPS/SSH/TELNET/PING/SNMP/FABRIC/ALL) are modeled.
  - Service *groups* (`config firewall service group`) are not expanded.
  - ICMP-based services (PING) are treated as protocol-only matches (no
    port concept), which is correct for ICMP but means "coverage" for PING
    is presence-based, not port-based.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .parser import Block, find_config_blocks, tokenize_value

# (protocol, start_port, end_port) -- start/end are None for protocols
# without a port concept (ICMP, ANY).
PortRange = Tuple[str, Optional[int], Optional[int]]

DEFAULT_SERVICE_PORTS: Dict[str, List[PortRange]] = {
    "HTTP": [("TCP", 80, 80)],
    "HTTPS": [("TCP", 443, 443)],
    "SSH": [("TCP", 22, 22)],
    "TELNET": [("TCP", 23, 23)],
    "FTP": [("TCP", 21, 21)],
    "DNS": [("TCP", 53, 53), ("UDP", 53, 53)],
    "PING": [("ICMP", None, None)],
    "SNMP": [("UDP", 161, 161), ("UDP", 162, 162)],
    "FABRIC": [("TCP", 541, 541)],   # FGFM / Security Fabric management
    "FGFM": [("TCP", 541, 541)],
    "ALL": [("ANY", None, None)],
    "ANY": [("ANY", None, None)],
}


def _parse_port_range(token: str) -> Optional[Tuple[int, int]]:
    """Parse a FortiOS port-range token like '22' or '8000-9000' or '22:1-65535'."""
    token = token.strip()
    if not token:
        return None
    # FortiOS sometimes writes 'dst-port:src-port' (e.g. '44322:1-65535');
    # only the destination-port portion (before ':') matters for our checks.
    token = token.split(":", 1)[0]
    try:
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            return int(start_s), int(end_s)
        val = int(token)
        return val, val
    except ValueError:
        return None


def parse_custom_services(root: Block) -> Dict[str, List[PortRange]]:
    """
    Parse `config firewall service custom` into the same shape as
    DEFAULT_SERVICE_PORTS, merged on top of the defaults (custom objects
    are additive; they don't override the handful of built-ins modeled
    here since FortiOS does not allow redefining reserved service names).
    """
    table: Dict[str, List[PortRange]] = {
        name: list(ranges) for name, ranges in DEFAULT_SERVICE_PORTS.items()
    }

    for svc_config in find_config_blocks(root, "firewall service custom"):
        for entry in svc_config.children:
            if entry.kind != "edit":
                continue
            name = entry.clean_name.upper()
            ranges: List[PortRange] = []

            protocol = entry.sets.get("protocol", "").strip().strip('"').upper()

            for key, proto in (
                ("tcp-portrange", "TCP"),
                ("udp-portrange", "UDP"),
                ("sctp-portrange", "SCTP"),
            ):
                raw = entry.sets.get(key, "")
                for tok in tokenize_value(raw):
                    parsed = _parse_port_range(tok)
                    if parsed:
                        ranges.append((proto, parsed[0], parsed[1]))

            if protocol == "ICMP":
                ranges.append(("ICMP", None, None))
            elif protocol == "ALL" or (not ranges and not protocol):
                # No explicit port range and no restrictive protocol given --
                # treat conservatively as matching anything, rather than
                # silently excluding it from coverage calculations.
                ranges.append(("ANY", None, None))

            if name and ranges:
                table.setdefault(name, [])
                table[name].extend(ranges)

    return table


def service_covers_port(
    service_name: str,
    port: int,
    proto: str,
    service_table: Dict[str, List[PortRange]],
) -> bool:
    """
    Return True if `service_name` (as referenced in a policy's `set service`
    list) covers the given port/protocol, per `service_table`.

    'ALL' / 'ANY' always match. Unknown service names are treated as
    non-matching (conservative: we don't assume coverage we can't verify).
    """
    key = service_name.strip().strip('"').upper()
    if key in ("ALL", "ANY"):
        return True

    for entry_proto, start, end in service_table.get(key, []):
        if entry_proto == "ANY":
            return True
        if entry_proto != proto.upper():
            continue
        if start is None or end is None:
            return True
        if start <= port <= end:
            return True

    return False


def service_covers_protocol_only(
    service_name: str,
    proto: str,
    service_table: Dict[str, List[PortRange]],
) -> bool:
    """
    Presence-based coverage check for port-less protocols (e.g. ICMP/PING):
    True if `service_name` includes an entry for `proto` (or ALL/ANY).
    """
    key = service_name.strip().strip('"').upper()
    if key in ("ALL", "ANY"):
        return True
    for entry_proto, _start, _end in service_table.get(key, []):
        if entry_proto in ("ANY", proto.upper()):
            return True
    return False
