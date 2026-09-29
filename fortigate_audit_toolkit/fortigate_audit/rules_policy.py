"""
fortigate_audit.rules_policy
===============================

Extended firewall policy security checks (`config firewall policy`),
distinct from the wide-open source/dest/service triple already covered by
`fortigate_audit.rules.check_firewall_policy_hygiene`. This module looks at
what happens to traffic *after* a policy permits it: is it inspected by
any security profile, and is it logged.

Zero third-party dependencies -- standard library only.

Known limitations:
  - FortiOS security profile assignment syntax has varied across major
    releases (explicit `utm-status enable` + per-feature toggles on older
    branches vs. direct per-feature profile fields on newer ones). This
    module checks for the presence of the per-feature profile fields
    directly (`av-profile`, `ips-sensor`, `webfilter-profile`,
    `dnsfilter-profile`, `application-list`), which works across branches,
    but does not attempt to parse `utm-status`.
  - Disabled policies (`set status disable`) are skipped entirely, since
    they don't pass live traffic.
"""

from __future__ import annotations

from typing import Dict, List, Set

from .parser import Block, find_config_blocks, is_public_facing, tokenize_value
from .rules import make_finding

PROFILE_FIELDS = ("av-profile", "ips-sensor", "webfilter-profile", "dnsfilter-profile", "application-list")
CORE_INSPECTION_FIELDS = {"av-profile", "ips-sensor"}


def _policy_identity(entry: Block) -> str:
    policy_id = entry.name.strip().strip('"')
    name = entry.sets.get("name", "").strip().strip('"')
    return f"{name} (edit {policy_id})" if name else f"edit {policy_id}"


def check_firewall_policy_security(root: Block) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    for policy_config in find_config_blocks(root, "firewall policy"):
        for entry in policy_config.children:
            if entry.kind != "edit":
                continue

            sets = entry.sets
            if sets.get("status", "enable").strip().strip('"').lower() == "disable":
                continue
            if sets.get("action", "").strip().strip('"').lower() != "accept":
                continue

            policy_id = entry.name.strip().strip('"')
            identity = _policy_identity(entry)

            srcintf = [t.lower() for t in tokenize_value(sets.get("srcintf", ""))]
            dstintf = [t.lower() for t in tokenize_value(sets.get("dstintf", ""))]
            internet_facing = is_public_facing(*srcintf, *dstintf)

            # --- Missing UTM inspection on internet-facing accept policies --
            if internet_facing:
                present: Set[str] = {
                    field for field in PROFILE_FIELDS if sets.get(field, "").strip().strip('"')
                }

                if not present:
                    findings.append(
                        make_finding(
                            severity="CRITICAL",
                            category="Firewall Policy Security",
                            target_component=f"firewall policy -> {identity}",
                            issue_description=(
                                f'Internet-facing policy "{identity}" permits traffic '
                                "with no UTM security profile of any kind attached "
                                "(no antivirus, IPS, web filter, DNS filter, or "
                                "application control). Traffic passes completely "
                                "uninspected in both directions."
                            ),
                            cli_remediation=(
                                "config firewall policy\n"
                                f"    edit {policy_id}\n"
                                '        set av-profile "default"\n'
                                '        set ips-sensor "default"\n'
                                '        set application-list "default"\n'
                                "    next\n"
                                "end"
                            ),
                        )
                    )
                elif not (CORE_INSPECTION_FIELDS & present) == CORE_INSPECTION_FIELDS:
                    missing_core = sorted(CORE_INSPECTION_FIELDS - present)
                    findings.append(
                        make_finding(
                            severity="HIGH",
                            category="Firewall Policy Security",
                            target_component=f"firewall policy -> {identity}",
                            issue_description=(
                                f'Internet-facing policy "{identity}" is missing core '
                                f"inspection profile(s): {', '.join(missing_core)}. "
                                "Other profiles are attached, but malware and exploit "
                                "traffic covered specifically by antivirus/IPS "
                                "signatures can still pass uninspected."
                            ),
                            cli_remediation=(
                                "config firewall policy\n"
                                f"    edit {policy_id}\n"
                                + "".join(
                                    f'        set {field} "default"\n' for field in missing_core
                                )
                                + "    next\n"
                                "end"
                            ),
                        )
                    )

            # --- Traffic logging disabled -----------------------------------
            logtraffic = sets.get("logtraffic", "").strip().strip('"').lower()
            if logtraffic == "disable":
                findings.append(
                    make_finding(
                        severity="LOW",
                        category="Firewall Policy Security",
                        target_component=f"firewall policy -> {identity}",
                        issue_description=(
                            f'Policy "{identity}" has traffic logging explicitly '
                            "disabled (logtraffic disable). This reduces visibility "
                            "for incident investigation, forensics, and compliance "
                            "reporting for any traffic this policy permits."
                        ),
                        cli_remediation=(
                            "config firewall policy\n"
                            f"    edit {policy_id}\n"
                            "        set logtraffic all\n"
                            "    next\n"
                            "end"
                        ),
                    )
                )

    return findings


def check_service_breadth(root: Block) -> List[Dict[str, str]]:
    """
    Flag enabled ACCEPT policies where `service` is 'ALL'/'any' even when
    source and/or destination address IS scoped.

    This is deliberately a separate, standalone check from the
    source+destination+service triple already covered by
    `rules.check_firewall_policy_hygiene` (CRITICAL only when all three are
    wide-open simultaneously). A policy with a tightly scoped address but
    an unrestricted service still permits any protocol/port between the
    matched hosts -- a real, distinct problem that the triple-wide-open
    check can't see because it requires all three conditions at once. To
    avoid reporting the exact same policy twice for what is functionally
    the same root cause, this check explicitly skips policies that already
    qualify as fully wide-open (src AND dst both 'all').
    """
    findings: List[Dict[str, str]] = []

    for policy_config in find_config_blocks(root, "firewall policy"):
        for entry in policy_config.children:
            if entry.kind != "edit":
                continue

            sets = entry.sets
            if sets.get("status", "enable").strip().strip('"').lower() == "disable":
                continue
            if sets.get("action", "").strip().strip('"').lower() != "accept":
                continue

            srcaddr = [t.lower() for t in tokenize_value(sets.get("srcaddr", ""))]
            dstaddr = [t.lower() for t in tokenize_value(sets.get("dstaddr", ""))]
            service = [t.lower() for t in tokenize_value(sets.get("service", ""))]

            wide_svc = any(s in ("all", "any") for s in service)
            wide_src = any(a == "all" for a in srcaddr)
            wide_dst = any(a == "all" for a in dstaddr)

            # Already reported as CRITICAL by the triple-wide-open check --
            # don't duplicate it here.
            if wide_svc and not (wide_src and wide_dst):
                identity = _policy_identity(entry)
                policy_id = entry.name.strip().strip('"')
                findings.append(
                    make_finding(
                        severity="MEDIUM",
                        category="Firewall Policy Security",
                        target_component=f"firewall policy -> {identity}",
                        issue_description=(
                            f'Policy "{identity}" permits service "ALL"/"any" even '
                            "though its source and/or destination address is scoped. "
                            "An unrestricted service on an otherwise-restricted rule "
                            "still permits any protocol/port between the matched "
                            "hosts, undermining the intent of the address scoping."
                        ),
                        cli_remediation=(
                            "config firewall policy\n"
                            f"    edit {policy_id}\n"
                            '        set service "<specific-required-services>"\n'
                            "    next\n"
                            "end"
                        ),
                    )
                )

    return findings
