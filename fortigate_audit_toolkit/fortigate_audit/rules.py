"""
fortigate_audit.rules
=======================

The four CRWLR-style detection rules, implemented as independent,
single-responsibility functions. Each takes a parsed `Block` tree (the root
returned by `fortigate_audit.parser.FortiOSParser.parse()`) and returns a
list of finding dictionaries.

Every finding dictionary strictly contains these keys:
    ["severity", "category", "target_component", "issue_description",
     "cli_remediation"]

Zero third-party dependencies -- standard library only.
"""

from __future__ import annotations

from typing import Dict, List

from .parser import Block, find_config_blocks, is_public_facing, tokenize_value

# --------------------------------------------------------------------------- #
# Shared constants
# --------------------------------------------------------------------------- #

# Severity ordering (used for deterministic, risk-prioritized report output)
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Protocols considered plaintext / unencrypted management channels
UNENCRYPTED_PROTOCOLS = {"http", "telnet"}

# Protocols considered administrative/management-plane access
ADMIN_PROTOCOLS = {"ssh", "https"}

# Weak cryptographic primitives / protocol versions to flag anywhere in VPN
# or SSL configuration blocks.
WEAK_TLS_VERSIONS = {"tls1-0", "tls1-1", "tls1.0", "tls1.1", "sslv3", "ssl-3.0"}
WEAK_CRYPTO_TOKENS = {"3des", "des", "md5", "sha1", "des-cbc"}

# Keys that represent what IS enabled/negotiated (an allow-list) -- a weak
# token appearing in one of these means the weak primitive is actually in
# use. This is an explicit allow-list rather than "scan every key" on
# purpose: FortiOS also has deny-list-shaped keys (e.g. `banned-cipher`,
# `deny-cipher-suite`) where a weak token appearing means that primitive is
# *blocked*, not enabled -- scanning those the same way as an allow-list
# key inverts the finding (flagging a config for blocking SHA-1 as if it
# were using SHA-1). Only keys confirmed to describe negotiated/enabled
# primitives are scanned; anything else, including deny-list keys, is
# skipped rather than guessed at.
CRYPTO_ENABLEMENT_KEYS = {
    "proposal",          # IPsec phase1/phase2 encryption-authentication proposal
    "cipher-suite",       # TLS cipher suite selection
    "ssl-cipher-suites",   # SSL/TLS cipher suite selection (alternate naming)
    "encryption",           # generic encryption algorithm field
    "hash",                  # generic hash/HMAC algorithm field
    "encrypt-alg",             # IPsec encryption algorithm
    "auth-alg",                 # IPsec authentication/HMAC algorithm
    "algorithm",                 # generic algorithm field
    "dhgrp",                       # DH group (weak groups aren't in WEAK_CRYPTO_TOKENS
                                     # today, but this key describes what's negotiated,
                                     # not what's blocked, so it belongs on this list)
}

DEFAULT_HTTPS_ADMIN_PORT = "443"
DEFAULT_SSH_ADMIN_PORT = "22"


def make_finding(
    severity: str,
    category: str,
    target_component: str,
    issue_description: str,
    cli_remediation: str,
) -> Dict[str, str]:
    """Build a single, schema-consistent finding dictionary."""
    return {
        "severity": severity,
        "category": category,
        "target_component": target_component,
        "issue_description": issue_description,
        "cli_remediation": cli_remediation.strip("\n"),
    }


# --------------------------------------------------------------------------- #
# Rule 1: Interface Exposure Scan  (config system interface)
# --------------------------------------------------------------------------- #

def check_interface_exposure(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    for iface_config in find_config_blocks(root, "system interface"):
        for entry in iface_config.children:
            if entry.kind != "edit":
                continue

            iface_name = entry.name.strip().strip('"')
            allowaccess_raw = entry.sets.get("allowaccess", "")
            allowed = [tok.lower() for tok in tokenize_value(allowaccess_raw)]
            alias_raw = entry.sets.get("alias", "")

            if not allowed:
                continue

            # --- CRITICAL: plaintext protocols enabled -----------------
            plaintext_hits = sorted(set(allowed) & UNENCRYPTED_PROTOCOLS)
            if plaintext_hits:
                hardened = [p for p in allowed if p not in UNENCRYPTED_PROTOCOLS]
                hardened_str = " ".join(hardened) if hardened else "ping"
                findings.append(
                    make_finding(
                        severity="CRITICAL",
                        category="Interface Exposure",
                        target_component=f'system interface -> "{iface_name}"',
                        issue_description=(
                            f'Interface "{iface_name}" has unencrypted management '
                            f"protocol(s) enabled via allowaccess: "
                            f"{', '.join(p.upper() for p in plaintext_hits)}. "
                            "Traffic (including admin credentials) can be captured "
                            "in cleartext by anyone with network visibility to this "
                            "interface."
                        ),
                        cli_remediation=(
                            "config system interface\n"
                            f'    edit "{iface_name}"\n'
                            f"        set allowaccess {hardened_str}\n"
                            "    next\n"
                            "end"
                        ),
                    )
                )

            # --- HIGH: admin access exposed on a public-facing interface --
            if is_public_facing(iface_name, alias_raw):
                admin_hits = sorted(set(allowed) & ADMIN_PROTOCOLS)
                if admin_hits:
                    remaining = [p for p in allowed if p not in ADMIN_PROTOCOLS]
                    remaining_str = " ".join(remaining) if remaining else "ping"
                    findings.append(
                        make_finding(
                            severity="HIGH",
                            category="Interface Exposure",
                            target_component=f'system interface -> "{iface_name}"',
                            issue_description=(
                                f'Public-facing interface "{iface_name}" exposes '
                                f"administrative access protocol(s) "
                                f"{', '.join(p.upper() for p in admin_hits)} directly "
                                "to an untrusted/external network segment, "
                                "significantly increasing brute-force and exploit "
                                "exposure of the management plane."
                            ),
                            cli_remediation=(
                                "config system interface\n"
                                f'    edit "{iface_name}"\n'
                                f"        set allowaccess {remaining_str}\n"
                                "    next\n"
                                "end\n"
                                "config system accprofile\n"
                                '    edit "restricted-admin"\n'
                                "    next\n"
                                "end\n"
                                "config system admin\n"
                                '    edit "admin"\n'
                                '        set trusthost1 "<trusted-mgmt-subnet>" "<mask>"\n'
                                "    next\n"
                                "end"
                            ),
                        )
                    )

    return findings


# --------------------------------------------------------------------------- #
# Rule 2: Global Hardening Audit  (config system global)
# --------------------------------------------------------------------------- #

def check_global_hardening(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    for global_block in find_config_blocks(root, "system global"):
        sets = global_block.sets

        # --- MEDIUM: HTTP->HTTPS admin redirect disabled or missing -----
        redirect_val = sets.get("admin-https-redirect", "").strip().strip('"').lower()
        if redirect_val == "disable" or redirect_val == "":
            findings.append(
                make_finding(
                    severity="MEDIUM",
                    category="Global Hardening",
                    target_component="system global -> admin-https-redirect",
                    issue_description=(
                        "Automatic redirection from plaintext HTTP to HTTPS for the "
                        "administrative GUI is disabled or not explicitly configured "
                        "(defaults may vary by firmware). This allows an "
                        "administrator session to be initiated over an unencrypted "
                        "channel before any redirect occurs."
                    ),
                    cli_remediation=(
                        "config system global\n"
                        "    set admin-https-redirect enable\n"
                        "end"
                    ),
                )
            )

        # --- HIGH: plaintext HTTP admin GUI explicitly enabled ----------
        http_enable_val = sets.get("admin-http-enable", "").strip().strip('"').lower()
        if http_enable_val == "enable":
            findings.append(
                make_finding(
                    severity="HIGH",
                    category="Global Hardening",
                    target_component="system global -> admin-http-enable",
                    issue_description=(
                        "Plaintext HTTP administrative management is explicitly "
                        "enabled device-wide (admin-http-enable is set to 'enable'). "
                        "This permits full unencrypted access to the management "
                        "GUI regardless of per-interface allowaccess settings."
                    ),
                    cli_remediation=(
                        "config system global\n"
                        "    set admin-http-enable disable\n"
                        "end"
                    ),
                )
            )

        # --- LOW: default administrative ports left unmodified ----------
        https_port = sets.get("admin-sport", "").strip().strip('"')
        if https_port == "" or https_port == DEFAULT_HTTPS_ADMIN_PORT:
            findings.append(
                make_finding(
                    severity="LOW",
                    category="Global Hardening",
                    target_component="system global -> admin-sport",
                    issue_description=(
                        "The HTTPS administrative access port is left at its "
                        f"default value ({DEFAULT_HTTPS_ADMIN_PORT}) or is not "
                        "explicitly configured. Default management ports are the "
                        "first targets of automated internet-wide scanning and "
                        "credential-stuffing campaigns."
                    ),
                    cli_remediation=(
                        "config system global\n"
                        "    set admin-sport 8443\n"
                        "end"
                    ),
                )
            )

        ssh_port = sets.get("admin-ssh-port", "").strip().strip('"')
        if ssh_port == "" or ssh_port == DEFAULT_SSH_ADMIN_PORT:
            findings.append(
                make_finding(
                    severity="LOW",
                    category="Global Hardening",
                    target_component="system global -> admin-ssh-port",
                    issue_description=(
                        "The SSH administrative access port is left at its default "
                        f"value ({DEFAULT_SSH_ADMIN_PORT}) or is not explicitly "
                        "configured, making it trivially discoverable by automated "
                        "port scanners and SSH brute-force tooling."
                    ),
                    cli_remediation=(
                        "config system global\n"
                        "    set admin-ssh-port 2222\n"
                        "end"
                    ),
                )
            )

    return findings


# --------------------------------------------------------------------------- #
# Rule 3: Firewall Rule Hygiene Check  (config firewall policy)
# --------------------------------------------------------------------------- #

def check_firewall_policy_hygiene(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    WIDE_ADDR_TOKENS = {"all"}
    WIDE_SERVICE_TOKENS = {"all", "any"}

    for policy_block in find_config_blocks(root, "firewall policy"):
        for entry in policy_block.children:
            if entry.kind != "edit":
                continue

            policy_id = entry.name.strip().strip('"')
            sets = entry.sets

            action = sets.get("action", "").strip().strip('"').lower()
            if action != "accept":
                continue

            srcaddr = [t.lower() for t in tokenize_value(sets.get("srcaddr", ""))]
            dstaddr = [t.lower() for t in tokenize_value(sets.get("dstaddr", ""))]
            service = [t.lower() for t in tokenize_value(sets.get("service", ""))]

            wide_src = any(a in WIDE_ADDR_TOKENS for a in srcaddr)
            wide_dst = any(a in WIDE_ADDR_TOKENS for a in dstaddr)
            wide_svc = any(s in WIDE_SERVICE_TOKENS for s in service)

            if wide_src and wide_dst and wide_svc:
                findings.append(
                    make_finding(
                        severity="CRITICAL",
                        category="Firewall Rule Hygiene",
                        target_component=f"firewall policy -> edit {policy_id}",
                        issue_description=(
                            f"Policy ID {policy_id} is an active ACCEPT rule with "
                            "source, destination, and service all set to fully "
                            'open values (srcaddr "all", dstaddr "all", service '
                            '"ALL"/"any"). This effectively permits unrestricted '
                            "traffic through the firewall in violation of "
                            "least-privilege segmentation principles."
                        ),
                        cli_remediation=(
                            "config firewall policy\n"
                            f"    edit {policy_id}\n"
                            '        set srcaddr "<specific-source-object>"\n'
                            '        set dstaddr "<specific-destination-object>"\n'
                            '        set service "<specific-service-object>"\n'
                            "    next\n"
                            "end"
                        ),
                    )
                )

    return findings


# --------------------------------------------------------------------------- #
# Rule 4: Cryptographic & Protocol Weakness Audit (VPN / SSL)
# --------------------------------------------------------------------------- #

def _normalize_tls_token(token: str) -> str:
    return token.strip().strip('"').lower().replace(".", "-")


def check_crypto_weakness(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    crypto_scopes = [
        ("vpn ssl settings", "vpn ssl settings"),
        ("vpn ipsec phase1-interface", "vpn ipsec phase1-interface"),
        ("vpn ipsec phase2-interface", "vpn ipsec phase2-interface"),
    ]

    for config_name, label in crypto_scopes:
        for block in find_config_blocks(root, config_name):
            # A block may either hold sets directly (vpn ssl settings) or
            # hold 'edit' sub-entries, one per tunnel/phase (ipsec phases).
            targets: List[Block] = [block] if block.sets else []
            targets.extend(child for child in block.children if child.kind == "edit")
            if not targets and block.sets:
                targets = [block]

            for target in targets:
                entry_label = (
                    f"{label} -> \"{target.name.strip().strip(chr(34))}\""
                    if target.kind == "edit"
                    else label
                )

                # --- Weak TLS protocol version --------------------------
                tls_val = target.sets.get("ssl-min-proto-ver", "")
                if tls_val:
                    normalized = _normalize_tls_token(tls_val)
                    if normalized in {_normalize_tls_token(v) for v in WEAK_TLS_VERSIONS}:
                        findings.append(
                            make_finding(
                                severity="HIGH",
                                category="Cryptographic Weakness",
                                target_component=f"{entry_label} -> ssl-min-proto-ver",
                                issue_description=(
                                    f"Minimum SSL/TLS protocol version is set to "
                                    f"'{tls_val.strip(chr(34))}', which is a "
                                    "deprecated protocol version with known "
                                    "cryptographic weaknesses (e.g. BEAST, POODLE-"
                                    "adjacent downgrade attacks) and should not be "
                                    "permitted for VPN or management SSL "
                                    "negotiation."
                                ),
                                cli_remediation=(
                                    f"config {config_name}\n"
                                    "    set ssl-min-proto-ver tls1-2\n"
                                    "end"
                                ),
                            )
                        )

                # --- Weak cipher / hash primitives, allow-list keys only ---
                # Only keys in CRYPTO_ENABLEMENT_KEYS are scanned. This is the
                # fix for the banned-cipher inversion bug: the previous
                # implementation scanned every `set key value` pair in the
                # block indiscriminately, so a deny-list like
                # `set banned-cipher SHA1 SHA256 SHA384` (which *blocks*
                # SHA-1) was flagged the same way as an allow-list like
                # `set proposal 3des-md5` (which *enables* it) -- exactly
                # backwards. Restricting the scan to keys that describe what
                # is actually negotiated/enabled removes that false positive
                # without needing to special-case every possible deny-list
                # key name.
                weak_hits_by_key: Dict[str, List[str]] = {}
                for key, raw_value in target.sets.items():
                    if key not in CRYPTO_ENABLEMENT_KEYS:
                        continue
                    tokens = [t.lower() for t in tokenize_value(raw_value)]
                    for tok in tokens:
                        normalized_tok = tok.replace("-", "").replace("_", "")
                        for weak in WEAK_CRYPTO_TOKENS:
                            weak_norm = weak.replace("-", "")
                            if weak_norm in normalized_tok:
                                weak_hits_by_key.setdefault(key, [])
                                if tok not in weak_hits_by_key[key]:
                                    weak_hits_by_key[key].append(tok)

                for key, weak_tokens in weak_hits_by_key.items():
                    findings.append(
                        make_finding(
                            severity="HIGH",
                            category="Cryptographic Weakness",
                            target_component=f"{entry_label} -> {key}",
                            issue_description=(
                                f"Weak cryptographic primitive(s) detected in "
                                f"'{key}': {', '.join(weak_tokens)}. Algorithms "
                                "such as 3DES, DES, MD5, and SHA-1 are considered "
                                "cryptographically broken or significantly "
                                "weakened and should be removed from VPN "
                                "proposals/hash configuration."
                            ),
                            cli_remediation=(
                                f"config {config_name}\n"
                                + (f'    edit "{target.name.strip().strip(chr(34))}"\n'
                                   if target.kind == "edit" else "")
                                + f"        set {key} aes256-sha256 aes128-sha256\n"
                                + ("    next\n" if target.kind == "edit" else "")
                                + "end"
                            ),
                        )
                    )

    return findings
