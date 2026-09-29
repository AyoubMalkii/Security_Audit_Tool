"""
fortigate_audit.rules_admin
=============================

Administrative account hardening checks (`config system admin`).

Mirrors the "Management Access" findings surfaced by commercial FortiGate
config auditors: accounts without two-factor authentication, and accounts
whose trusted-host restriction is either absent or too broad to meaningfully
restrict source addresses.

Two-factor coverage is aggregated per issue type (one finding listing all
affected accounts), same as before. Trusted-host severity is now weighted
along two axes instead of a flat boolean:

  1. Breadth   -- absent entirely, "unrestricted" (a trusthost entry that's
                  functionally equivalent to no restriction, e.g. 0.0.0.0
                  0.0.0.0), "broad" (present but wider than a /24), or
                  "scoped" (a /24 or tighter -- treated as acceptable, no
                  finding).
  2. Privilege -- whether the account's `accprofile` is the built-in
                  `super_admin` profile. A missing or overly broad
                  restriction on a super_admin account is a materially
                  worse exposure than the same gap on a lower-privilege
                  account, since a compromised super_admin session has no
                  further privilege boundary to contain it.

Findings are still aggregated per severity level (not per account), listing
every affected account with its profile and breadth inline, so the report
stays readable rather than producing one line per account.

Zero third-party dependencies -- standard library only.

Known limitations:
  - Privilege tiering only recognizes the literal built-in `super_admin`
    profile name. A custom accprofile that grants equivalent (or greater)
    privileges under a different name won't be classified as high-privilege
    -- FortiOS custom profiles don't carry a machine-readable "this is
    effectively super_admin" marker to key off of.
  - Breadth is computed from the widest (most permissive) of an account's
    trusthost1..trusthost10 entries, since FortiOS ORs them together --
    access is allowed from any one of them, so the loosest entry governs
    actual exposure regardless of how tight the others are.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .parser import Block, find_config_blocks
from .rules import make_finding

SUPER_ADMIN_PROFILE = "super_admin"

# Ordered so bucket lookups in _severity_for() read top-to-bottom by severity.
_TRUST_SEVERITY_MATRIX = {
    # (breadth, is_super_admin) -> severity, or None for "acceptable, no finding"
    ("absent", True): "HIGH",
    ("absent", False): "MEDIUM",
    ("unrestricted", True): "HIGH",
    ("unrestricted", False): "MEDIUM",
    ("broad", True): "MEDIUM",
    ("broad", False): "LOW",
    ("scoped", True): None,
    ("scoped", False): None,
}


def _format_account_list(names: List[str], max_shown: int = 3) -> str:
    """Render ['admin_ops','admin_net','admin_audit','bob'] -> 'admin_ops, admin_net, admin_audit +1 more'."""
    if not names:
        return ""
    if len(names) <= max_shown:
        return ", ".join(names)
    shown = ", ".join(names[:max_shown])
    remaining = len(names) - max_shown
    return f"{shown} +{remaining} more"


def _netmask_to_prefix(mask: str) -> Optional[int]:
    """Convert a dotted-decimal netmask ('255.255.255.0') to a prefix length (24), or None if unparseable."""
    try:
        octets = mask.strip().split(".")
        if len(octets) != 4:
            return None
        bits = "".join(f"{int(o):08b}" for o in octets)
        if len(bits) != 32:
            return None
        return bits.count("1")
    except ValueError:
        return None


def _trusthost_breadth(entry: Block) -> Tuple[str, str]:
    """
    Inspect trusthost1..trusthost10 on an admin account entry and return
    (breadth_label, display_string) for the WIDEST (most permissive) entry
    found, since FortiOS ORs multiple trusthost entries together -- the
    loosest one governs actual exposure.

    breadth_label is one of: "absent", "unrestricted", "broad", "scoped".
    """
    parsed: List[Tuple[int, str]] = []
    unparseable_raw: Optional[str] = None

    for i in range(1, 11):
        raw = entry.sets.get(f"trusthost{i}", "").strip()
        if not raw:
            continue
        parts = raw.split()
        if len(parts) != 2:
            continue
        ip, mask = parts
        prefix = _netmask_to_prefix(mask)
        if prefix is None:
            unparseable_raw = f"{ip} {mask}"
            continue
        parsed.append((prefix, f"{ip}/{prefix}"))

    if not parsed and unparseable_raw is None:
        return "absent", ""

    if not parsed:
        # A trusthost entry exists but its mask didn't parse -- treat
        # conservatively as broad rather than silently ignoring it.
        return "broad", unparseable_raw or ""

    widest_prefix, widest_display = min(parsed, key=lambda p: p[0])
    if widest_prefix == 0:
        return "unrestricted", widest_display
    if widest_prefix < 24:
        return "broad", widest_display
    return "scoped", widest_display


def _severity_for(accprofile: str, breadth: str) -> Optional[str]:
    is_super = accprofile == SUPER_ADMIN_PROFILE
    return _TRUST_SEVERITY_MATRIX.get((breadth, is_super))


def _collect_admin_accounts(root: Block) -> List[Dict[str, object]]:
    """
    Return a list of per-account dicts:
        {"name": str, "has_2fa": bool, "accprofile": str,
         "trust_breadth": str, "trust_display": str}
    for every `edit` entry under every `config system admin` block found.
    """
    accounts: List[Dict[str, object]] = []

    for admin_config in find_config_blocks(root, "system admin"):
        for entry in admin_config.children:
            if entry.kind != "edit":
                continue

            name = entry.name.strip().strip('"')
            two_factor_val = entry.sets.get("two-factor", "").strip().strip('"').lower()
            has_2fa = two_factor_val not in ("", "disable")
            accprofile = entry.sets.get("accprofile", "").strip().strip('"').lower()
            breadth, display = _trusthost_breadth(entry)

            accounts.append(
                {
                    "name": name,
                    "has_2fa": has_2fa,
                    "accprofile": accprofile,
                    "trust_breadth": breadth,
                    "trust_display": display,
                }
            )

    return accounts


def check_admin_hardening(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    accounts = _collect_admin_accounts(root)
    if not accounts:
        return findings

    total = len(accounts)
    no_2fa = [a["name"] for a in accounts if not a["has_2fa"]]

    # --- 2FA coverage (unchanged from before) -------------------------------
    if no_2fa:
        severity = "CRITICAL" if len(no_2fa) == total else "HIGH"
        example_name = no_2fa[0]
        findings.append(
            make_finding(
                severity=severity,
                category="Admin Account Hardening",
                target_component="system admin -> two-factor authentication",
                issue_description=(
                    f"{len(no_2fa)} of {total} administrator account(s) lack "
                    "two-factor authentication: "
                    f"{_format_account_list(no_2fa)}. Password-only admin "
                    "accounts are a primary target for credential-stuffing "
                    "and phishing-driven compromise of the management plane."
                ),
                cli_remediation=(
                    "config system admin\n"
                    f'    edit "{example_name}"\n'
                    "        set two-factor fortitoken\n"
                    '        set fortitoken "<assigned-fortitoken-serial>"\n'
                    "    next\n"
                    "end\n"
                    f"# Repeat for each remaining account without 2FA: "
                    f"{', '.join(no_2fa[1:]) if len(no_2fa) > 1 else '(none remaining)'}"
                ),
            )
        )

    # --- Trusted-host restriction, weighted by breadth x privilege ----------
    buckets: Dict[str, List[str]] = {"HIGH": [], "MEDIUM": [], "LOW": []}
    for account in accounts:
        severity = _severity_for(account["accprofile"], account["trust_breadth"])
        if severity is None:
            continue
        profile_display = account["accprofile"] or "unknown profile"
        breadth_display = account["trust_breadth"]
        if account["trust_display"]:
            breadth_display += f": {account['trust_display']}"
        buckets[severity].append(f"{account['name']} ({profile_display}, {breadth_display})")

    _BREADTH_EXPLANATION = {
        "HIGH": (
            "These accounts have no meaningful source restriction at all "
            "(either no trusthost entry, or one equivalent to 'anywhere') "
            "on a super_admin profile -- a compromised session for any of "
            "these has no further privilege boundary to contain it, and "
            "authentication can be attempted from any reachable address."
        ),
        "MEDIUM": (
            "These accounts either have no source restriction on a "
            "standard-privilege profile, or a present-but-broad "
            "restriction (wider than a /24) on a super_admin profile -- "
            "still meaningfully weaker than a tightly scoped range."
        ),
        "LOW": (
            "These accounts have a trusthost restriction present but "
            "broader than a /24 on a standard-privilege profile -- lower "
            "risk than the items above, but still wider than necessary "
            "for a named administrator account."
        ),
    }

    for severity in ("HIGH", "MEDIUM", "LOW"):
        names = buckets[severity]
        if not names:
            continue
        findings.append(
            make_finding(
                severity=severity,
                category="Admin Account Hardening",
                target_component="system admin -> trusthost restriction",
                issue_description=(
                    f"{len(names)} administrator account(s) rated {severity} for "
                    f"trusted-host exposure once privilege level is factored in: "
                    f"{_format_account_list(names, max_shown=2)}. " + _BREADTH_EXPLANATION[severity]
                ),
                cli_remediation=(
                    "config system admin\n"
                    '    edit "<account-name>"\n'
                    "        set trusthost1 <tight-management-subnet> <subnet-mask>\n"
                    "    next\n"
                    "end\n"
                    "# Prefer a /24 or tighter. A super_admin account with no restriction\n"
                    "# is the single highest-value credential on the device to scope down first."
                ),
            )
        )

    return findings
