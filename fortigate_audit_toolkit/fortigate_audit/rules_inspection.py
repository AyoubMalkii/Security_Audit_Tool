"""
fortigate_audit.rules_inspection
===================================

Per-policy SSL/TLS inspection coverage check.

Classifies each `config firewall policy` entry's inspection depth by
resolving its `ssl-ssh-profile` reference against `config firewall
ssl-ssh-profile` blocks:

    - "deep"        any sub-profile (https/ftps/imaps/pop3s/smtps) has
                     `set status deep-inspection`
    - "certificate"  best sub-profile status is `certificate-inspection`
    - "none"        no ssl-ssh-profile assigned, or the referenced profile
                     could not be resolved

Internet-facing ACCEPT policies (source or destination interface matches a
WAN/public-facing hint) that permit a wide-open service (`ALL`/`any`) with
no inspection at all are flagged -- this is the pattern CRWLR calls out as
"needs your review" (e.g. a scoped source group but ALL services outbound
to the internet, unencrypted-traffic-blind).

Zero third-party dependencies -- standard library only.

Known limitations:
  - FortiOS ships default built-in profiles literally named
    "deep-inspection" and "certificate-inspection"; those are recognized by
    name even when no matching `config firewall ssl-ssh-profile` block
    appears in the export (which is normal -- built-ins usually aren't
    dumped in a `full-configuration` export unless modified).
  - Only the `https` sub-block's `status` is inspected explicitly; other
    protocol sub-blocks (ftps/imaps/pop3s/smtps) are also scanned using the
    same generic loop, but profiles that inspect non-HTTPS protocols only
    will still be correctly classified.
"""

from __future__ import annotations

from typing import Dict, List

from .parser import Block, find_config_blocks, is_public_facing, tokenize_value
from .rules import make_finding

WIDE_SERVICE_TOKENS = {"all", "any"}


def _classify_profile(profile_block: Block) -> str:
    """Return 'deep', 'certificate', or 'none' for a parsed ssl-ssh-profile block."""
    best = "none"
    for child in profile_block.children:
        if child.kind != "config":
            continue
        status = child.sets.get("status", "").strip().strip('"').lower()
        if status == "deep-inspection":
            return "deep"
        if status == "certificate-inspection":
            best = "certificate"
    return best


def check_ssl_inspection_coverage(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    profile_status: Dict[str, str] = {}
    for profile_block in find_config_blocks(root, "firewall ssl-ssh-profile"):
        for entry in profile_block.children:
            if entry.kind == "edit":
                profile_status[entry.clean_name] = _classify_profile(entry)

    for policy_config in find_config_blocks(root, "firewall policy"):
        for entry in policy_config.children:
            if entry.kind != "edit":
                continue

            sets = entry.sets
            if sets.get("action", "").strip().strip('"').lower() != "accept":
                continue

            srcintf = [t.lower() for t in tokenize_value(sets.get("srcintf", ""))]
            dstintf = [t.lower() for t in tokenize_value(sets.get("dstintf", ""))]
            if not is_public_facing(*srcintf, *dstintf):
                continue

            service = [t.lower() for t in tokenize_value(sets.get("service", ""))]
            wide_open_service = any(s in WIDE_SERVICE_TOKENS for s in service)
            if not wide_open_service:
                continue

            ssl_profile_raw = sets.get("ssl-ssh-profile", "").strip().strip('"')
            if not ssl_profile_raw:
                level = "none"
            else:
                key = ssl_profile_raw.lower()
                if "deep-inspection" in key:
                    level = "deep"
                elif "certificate-inspection" in key:
                    level = "certificate"
                else:
                    level = profile_status.get(ssl_profile_raw.strip('"'), "none")

            if level == "none":
                policy_id = entry.name.strip().strip('"')
                policy_name = sets.get("name", "").strip().strip('"') or f"policy {policy_id}"
                findings.append(
                    make_finding(
                        severity="MEDIUM",
                        category="SSL/TLS Inspection Coverage",
                        target_component=f"firewall policy -> edit {policy_id} ({policy_name})",
                        issue_description=(
                            f'Internet-facing policy "{policy_name}" (edit {policy_id}) '
                            'permits an unrestricted service ("ALL"/"any") with no '
                            "SSL/TLS inspection profile assigned. Any protocol can "
                            "traverse this rule to/from the internet with zero "
                            "content visibility, including encrypted C2 or "
                            "data-exfiltration channels."
                        ),
                        cli_remediation=(
                            "config firewall policy\n"
                            f"    edit {policy_id}\n"
                            '        set service "<specific-required-services>"\n'
                            '        set ssl-ssh-profile "certificate-inspection"\n'
                            "    next\n"
                            "end"
                        ),
                    )
                )

            elif level == "certificate":
                policy_id = entry.name.strip().strip('"')
                policy_name = sets.get("name", "").strip().strip('"') or f"policy {policy_id}"
                findings.append(
                    make_finding(
                        severity="LOW",
                        category="SSL/TLS Inspection Coverage",
                        target_component=f"firewall policy -> edit {policy_id} ({policy_name})",
                        issue_description=(
                            f'Internet-facing policy "{policy_name}" (edit {policy_id}) '
                            "uses certificate-only SSL/TLS inspection (validates the "
                            "certificate chain but does not decrypt payload). This is "
                            "a common, deliberate trade-off when deep inspection isn't "
                            "feasible or needed, but it means content-based threats -- "
                            "malware in an encrypted download, C2 over HTTPS -- are not "
                            "inspected. Confirm this is the intended posture for this "
                            "policy's destination scope, rather than an unreviewed "
                            "default."
                        ),
                        cli_remediation=(
                            "config firewall policy\n"
                            f"    edit {policy_id}\n"
                            '        set ssl-ssh-profile "deep-inspection"  '
                            "# only if decrypting this traffic is acceptable/compliant\n"
                            "    next\n"
                            "end"
                        ),
                    )
                )

    return findings
