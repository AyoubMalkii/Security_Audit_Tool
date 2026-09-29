"""
fortigate_audit.cve_matcher
==============================

Correlates a device's FortiOS version against a curated database of known
FortiOS vulnerabilities, and (optionally) live NVD data.

Design notes
------------
Fortinet maintains several parallel release branches (6.2, 6.4, 7.0, 7.2,
7.4, 7.6, ...) and patches each one independently. A vulnerability
disclosed against "FortiOS < 7.2.7" usually does NOT mean every version
below 7.2.7 is affected -- it means the 7.2 branch is affected up to
7.2.6, while the 7.0 branch has its own separate affected range and fix,
and older branches (6.x) may not be affected at all. A single linear
"less than X" comparison across branches produces false positives and
false negatives.

To avoid that, each CVE record here lists `fixed_versions` as explicit
(branch, fixed_version) pairs sourced directly from Fortinet's own PSIRT
advisories (and cross-checked against secondary reporting). A branch not
listed is treated as **not affected**, matching the `defaultStatus:
unaffected` convention used in the official MITRE CVE records for these
advisories. Branches with no available fix (end-of-life at disclosure
time) are listed separately in `unfixed_branches`.

Every entry's description is written in this module's own words. No PoC
or exploit code is included or referenced beyond public advisory URLs --
this module is informational/correlation only.

Last verified against public sources: September 2026. FortiOS ships new
advisories continually; treat this table as a starting point and confirm
against https://www.fortiguard.com/psirt for anything safety-critical.

Zero required third-party dependencies -- the optional live NVD lookup
uses `urllib.request` from the standard library only.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ("branch", "minimum_fixed_version")
BranchFix = Tuple[str, str]


@dataclass
class CVERecord:
    cve_id: str
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    cvss: float
    cwe: str
    description: str
    service_tags: List[str]          # matches NetworkTarget.service values
    fixed_versions: List[BranchFix]  # branches confirmed affected, with their fix
    unfixed_branches: List[str] = field(default_factory=list)  # affected, no fix -- must migrate
    kev: bool = False                # in CISA's Known Exploited Vulnerabilities catalog
    cloud_side_fix: bool = False     # fix was deployed server-side by Fortinet; version-independent
    workaround: str = ""
    advisory: str = ""
    references: List[str] = field(default_factory=list)


def _version_tuple(v: str) -> Tuple[int, ...]:
    parts = []
    for chunk in v.strip().split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _branch_of(version: str) -> str:
    pieces = version.strip().split(".")
    return ".".join(pieces[:2]) if len(pieces) >= 2 else version.strip()


def _version_lt(a: str, b: str) -> bool:
    return _version_tuple(a) < _version_tuple(b)


# --------------------------------------------------------------------------- #
# Curated FortiOS CVE database (2023 - 2026)
# --------------------------------------------------------------------------- #

CVE_DATABASE: List[CVERecord] = [
    CVERecord(
        cve_id="CVE-2026-24858",
        title="FortiCloud SSO Cross-Tenant Authentication Bypass",
        severity="CRITICAL",
        cvss=9.4,
        cwe="CWE-288 Authentication Bypass Using an Alternate Path or Channel",
        description=(
            "Disclosed January 27, 2026 and confirmed under active zero-day "
            "exploitation. On devices with FortiCloud SSO login enabled, an "
            "attacker who holds their own FortiCloud account and registered "
            "device can authenticate into other organizations' devices "
            "registered to different FortiCloud accounts -- a cross-tenant "
            "authentication bypass, not a device-local software bug. "
            "Fortinet deployed the fix to the FortiCloud service itself, so "
            "no firmware upgrade closes this on its own; the operative "
            "control is whether FortiCloud SSO login is enabled on the "
            "device at all."
        ),
        service_tags=["https-admin"],
        fixed_versions=[],
        cloud_side_fix=True,
        kev=True,
        workaround=(
            "Disable 'Allow administrative login using FortiCloud SSO' if not "
            "required. Cannot be conclusively confirmed or ruled out from a "
            "static configuration export alone -- verify FortiCloud "
            "registration/SSO status directly on the device or in FortiCloud."
        ),
        advisory="Fortinet PSIRT advisory, January 27, 2026",
        references=[
            "https://www.cisa.gov/news-events/alerts/2026/01/28/fortinet-releases-guidance-address-ongoing-exploitation-authentication-bypass-vulnerability-cve-2026",
        ],
    ),
    CVERecord(
        cve_id="CVE-2025-59718",
        title="FortiCloud SSO SAML Signature Verification Bypass",
        severity="CRITICAL",
        cvss=9.8,
        cwe="CWE-347 Improper Verification of Cryptographic Signature",
        description=(
            "Disclosed December 9, 2025 and added to CISA's Known Exploited "
            "Vulnerabilities catalog one week later. An unauthenticated "
            "remote attacker can bypass FortiCloud SSO login authentication "
            "by sending a crafted SAML response with an improperly-verified "
            "signature, gaining administrative access. FortiCloud SSO is "
            "disabled by default, but registering a device to FortiCare via "
            "the GUI enables it unless explicitly declined during "
            "registration."
        ),
        service_tags=["https-admin"],
        fixed_versions=[
            ("7.6", "7.6.4"), ("7.4", "7.4.9"), ("7.2", "7.2.12"), ("7.0", "7.0.18"),
        ],
        kev=True,
        workaround="Disable FortiCloud SSO login until upgraded.",
        advisory="FG-IR-25-647",
        references=[
            "https://fortiguard.fortinet.com/psirt/FG-IR-25-647",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-59718",
        ],
    ),
    CVERecord(
        cve_id="CVE-2025-25249",
        title="CAPWAP Daemon (cw_acd) Heap-Based Buffer Overflow -- Unauthenticated RCE",
        severity="CRITICAL",
        cvss=9.8,
        cwe="CWE-122 Heap-Based Buffer Overflow",
        description=(
            "Disclosed January 13, 2026. A heap-based buffer overflow in the "
            "CAPWAP Wireless Aggregate Controller Daemon (cw_acd) allows an "
            "unauthenticated remote attacker to execute arbitrary code via "
            "specially crafted packets. cw_acd is reachable wherever "
            "Security Fabric ('fabric'/fgfm) or wireless-controller CAPWAP "
            "access is enabled on an interface."
        ),
        service_tags=["fabric"],
        fixed_versions=[
            ("7.6", "7.6.4"), ("7.4", "7.4.9"), ("7.2", "7.2.12"), ("7.0", "7.0.18"),
        ],
        unfixed_branches=["6.4"],
        kev=False,
        workaround="Remove 'fabric' access from interfaces that don't require it.",
        advisory="FG-IR-25-084",
        references=["https://www.fortiguard.com/psirt/FG-IR-25-084"],
    ),
    CVERecord(
        cve_id="CVE-2025-53847",
        title="CAPWAP Daemon Missing Authentication for Config Write",
        severity="MEDIUM",
        cvss=6.2,
        cwe="CWE-306 Missing Authentication for Critical Function",
        description=(
            "Disclosed April 14, 2026. An attacker on the same local IP "
            "subnet can write device configuration via crafted requests to "
            "the FortiOS CAPWAP daemon, without authentication -- but only "
            "when the device is running a non-default configuration "
            "(managed FortiAP deployments, inter-controller peering, or "
            "Security Fabric connections across segments). Layer-2 "
            "adjacency required, not internet-reachable by itself."
        ),
        service_tags=["fabric"],
        fixed_versions=[
            ("7.6", "7.6.4"), ("7.4", "7.4.9"), ("7.2", "7.2.12"), ("7.0", "7.0.18"),
        ],
        unfixed_branches=["6.4", "6.2"],
        kev=False,
        workaround=(
            "Disable Security Fabric access on interfaces that don't need it; "
            "restrict managed FortiAPs to authorized devices; remove unused "
            "inter-controller-peer configuration; confirm "
            "auto-auth-extension-device is disabled (default off)."
        ),
        advisory="FG-IR-26-125",
        references=["https://www.fortiguard.com/psirt/FG-IR-26-125"],
    ),
    CVERecord(
        cve_id="CVE-2025-53844",
        title="CAPWAP Daemon Out-of-Bounds Write -- Authenticated RCE via FortiAP/FortiSwitch/FortiExtender",
        severity="HIGH",
        cvss=8.8,
        cwe="CWE-787 Out-of-Bounds Write",
        description=(
            "Disclosed May 12, 2026. A separate out-of-bounds write in the "
            "same CAPWAP daemon family as CVE-2025-53847 above, but a "
            "distinct bug: an attacker who has already compromised or "
            "controls an authenticated FortiAP, FortiSwitch, or "
            "FortiExtender unit managed by this FortiGate can corrupt "
            "memory in the CAPWAP daemon and gain code execution on the "
            "FortiGate itself. Unlike CVE-2025-25249, this requires an "
            "already-authenticated managed device as the attack origin, "
            "not an arbitrary unauthenticated remote packet -- but a "
            "compromised access point is a realistic starting point in "
            "many deployments. FortiOS 7.0.x and 6.x are not affected."
        ),
        service_tags=["fabric"],
        fixed_versions=[("7.6", "7.6.4"), ("7.4", "7.4.9"), ("7.2", "7.2.12")],
        kev=False,
        workaround=(
            "Ensure managed FortiAP/FortiSwitch/FortiExtender units are on a "
            "dedicated, monitored management segment; treat any compromise of "
            "a managed access point as a potential pivot to the controlling "
            "FortiGate until patched."
        ),
        advisory="FG-IR-26-123",
        references=["https://fortiguard.fortinet.com/psirt/FG-IR-26-123"],
    ),
    CVERecord(
        cve_id="CVE-2025-53744",
        title="Security Fabric Privilege Escalation via Malicious FortiManager Registration",
        severity="HIGH",
        cvss=6.8,
        cwe="CWE-266 Incorrect Privilege Assignment",
        description=(
            "Disclosed August 12, 2026. A FortiGate that joins a Security "
            "Fabric can be induced to register with an attacker-controlled "
            "FortiManager, which can then push configuration that escalates "
            "privileges on the FortiGate beyond what the legitimate fabric "
            "relationship should allow. Relevant to any device with Security "
            "Fabric / central-management registration enabled, particularly "
            "where the upstream FortiManager identity isn't pinned or "
            "verified out-of-band."
        ),
        service_tags=["fabric"],
        fixed_versions=[("7.6", "7.6.3"), ("7.4", "7.4.8")],
        unfixed_branches=["7.2", "7.0", "6.4"],
        kev=False,
        workaround=(
            "Pin/verify the expected FortiManager identity for Security Fabric "
            "registration rather than accepting the first responder; restrict "
            "which networks can reach this device's fabric/fgfm port at all."
        ),
        advisory="FG-IR-25-173",
        references=["https://fortiguard.fortinet.com/psirt/FG-IR-25-173"],
    ),
    CVERecord(
        cve_id="CVE-2024-55591",
        title="Node.js WebSocket Module Authentication Bypass -- Super-Admin Escalation",
        severity="CRITICAL",
        cvss=9.8,
        cwe="CWE-288 Authentication Bypass Using an Alternate Path or Channel",
        description=(
            "Disclosed January 14, 2025 after in-the-wild zero-day "
            "exploitation since November 2024; added to CISA KEV the same "
            "day. The Node.js WebSocket module's admin-channel handling "
            "only checks for the presence of a local_access_token parameter, "
            "without validating that it corresponds to a legitimate session, "
            "before forwarding the request to the REST API -- allowing an "
            "unauthenticated remote attacker to obtain super-admin "
            "privileges. Only the FortiOS 7.0.x branch is affected; "
            "6.4, 7.2, 7.4, and 7.6 are not."
        ),
        service_tags=["https-admin"],
        fixed_versions=[("7.0", "7.0.17")],
        kev=True,
        workaround="Disable the HTTP/HTTPS administrative interface, or restrict access via local-in policy.",
        advisory="FG-IR-24-535",
        references=["https://fortiguard.fortinet.com/psirt/FG-IR-24-535"],
    ),
    CVERecord(
        cve_id="CVE-2024-23113",
        title="fgfmd Daemon Externally-Controlled Format String -- Unauthenticated RCE",
        severity="CRITICAL",
        cvss=9.8,
        cwe="CWE-134 Use of Externally-Controlled Format String",
        description=(
            "Disclosed February 8, 2024; added to CISA KEV October 9, 2024 "
            "after in-the-wild exploitation was observed. The fgfmd daemon "
            "(handles FortiGate-to-FortiManager communication) passes "
            "attacker-controlled data as a format-string argument without "
            "sanitization, permitting an unauthenticated remote attacker to "
            "read/write process memory and ultimately execute arbitrary "
            "code. Reachable wherever 'fgfm'/fabric management access is "
            "enabled. FortiOS 6.x is not affected."
        ),
        service_tags=["fabric"],
        fixed_versions=[("7.4", "7.4.3"), ("7.2", "7.2.7"), ("7.0", "7.0.14")],
        kev=True,
        workaround=(
            "Remove FGFM access from each interface (this still allows outbound "
            "connections from the FortiGate; it only blocks the vulnerable "
            "inbound path). A local-in policy scoping FGFM to a specific "
            "management IP reduces -- but does not eliminate -- exposure."
        ),
        advisory="FG-IR-24-029",
        references=["https://www.helpnetsecurity.com/2024/10/15/cve-2024-23113/"],
    ),
    CVERecord(
        cve_id="CVE-2024-21762",
        title="SSL-VPN sslvpnd Out-of-Bounds Write -- Unauthenticated Pre-Auth RCE",
        severity="CRITICAL",
        cvss=9.8,
        cwe="CWE-787 Out-of-Bounds Write",
        description=(
            "Disclosed February 8, 2024; added to CISA KEV the same day and "
            "later tied to ransomware campaigns. An out-of-bounds write in "
            "the sslvpnd process lets a remote, unauthenticated attacker "
            "corrupt memory and execute arbitrary code via crafted HTTP "
            "requests to the SSL-VPN interface -- no credentials required. "
            "Devices with SSL-VPN disabled are not affected regardless of "
            "firmware version."
        ),
        service_tags=["ssl-vpn"],
        fixed_versions=[
            ("7.4", "7.4.3"), ("7.2", "7.2.7"), ("7.0", "7.0.14"),
            ("6.4", "6.4.15"), ("6.2", "6.2.16"),
        ],
        unfixed_branches=["6.0"],
        kev=True,
        workaround="Disable SSL-VPN entirely until patched (disabling web-mode only is NOT sufficient).",
        advisory="FG-IR-24-015",
        references=["https://fortiguard.fortinet.com/psirt/FG-IR-24-015"],
    ),
    CVERecord(
        cve_id="CVE-2024-23110",
        title="CLI Interpreter Stack-Based Buffer Overflow (Authenticated)",
        severity="HIGH",
        cvss=7.4,
        cwe="CWE-121 Stack-Based Buffer Overflow",
        description=(
            "Disclosed June 12, 2024. Multiple stack-based buffer overflow "
            "defects in the FortiOS command-line interpreter allow an "
            "already-authenticated attacker to execute unauthorized code or "
            "commands via specially crafted CLI arguments -- reachable via "
            "SSH or the GUI's CLI console. Requires valid admin credentials "
            "first, so this compounds risk from weak/shared admin "
            "credentials rather than being independently exploitable."
        ),
        service_tags=["ssh-admin", "https-admin"],
        fixed_versions=[
            ("7.4", "7.4.3"), ("7.2", "7.2.7"), ("7.0", "7.0.14"),
            ("6.4", "6.4.15"), ("6.2", "6.2.16"),
        ],
        kev=False,
        workaround="Restrict CLI/SSH/GUI admin access to trusted hosts; enforce 2FA on admin accounts.",
        advisory="FG-IR-23-460",
        references=["https://cert.europa.eu/publications/security-advisories/2024-059/"],
    ),
    CVERecord(
        cve_id="CVE-2023-27997",
        title="SSL-VPN Heap-Based Buffer Overflow (\"XORtigate\") -- Unauthenticated Pre-Auth RCE",
        severity="CRITICAL",
        cvss=9.2,
        cwe="CWE-122 Heap-Based Buffer Overflow",
        description=(
            "Disclosed June 13, 2023 and confirmed exploited in a limited "
            "number of cases against government, manufacturing, and "
            "critical-infrastructure targets before public disclosure. A "
            "heap-based buffer overflow in the SSL-VPN daemon allows a "
            "remote, unauthenticated attacker to execute arbitrary code via "
            "specially crafted requests -- discovered during a code audit "
            "prompted by the earlier CVE-2022-42475 SSL-VPN exploitation."
        ),
        service_tags=["ssl-vpn"],
        fixed_versions=[
            ("7.4", "7.4.0"), ("7.2", "7.2.5"), ("7.0", "7.0.12"),
            ("6.4", "6.4.13"), ("6.2", "6.2.14"), ("6.0", "6.0.17"),
        ],
        kev=True,
        workaround="Disable SSL-VPN if not required until patched.",
        advisory="FG-IR-23-097",
        references=["https://www.helpnetsecurity.com/2023/06/11/cve-2023-27997/"],
    ),
]


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #

def match_version(installed_version: str, cve: CVERecord) -> Tuple[bool, str]:
    """
    Determine whether `installed_version` (e.g. "7.2.9") is affected by `cve`.

    Returns (is_affected, explanation).
    """
    if cve.cloud_side_fix:
        return (
            True,
            "Cannot be confirmed or ruled out by firmware version alone -- "
            "fix is server-side. Verify feature usage directly.",
        )

    branch = _branch_of(installed_version)

    for fix_branch, fixed_version in cve.fixed_versions:
        if fix_branch == branch:
            if _version_lt(installed_version, fixed_version):
                return True, f"Branch {branch} is affected below {fixed_version}; upgrade to {fixed_version} or later."
            return False, f"Branch {branch} is patched at {fixed_version}; installed version is not older."

    if branch in cve.unfixed_branches:
        return True, f"Branch {branch} is affected with no fix available -- migrate to a supported, patched branch."

    return False, f"Branch {branch} is not listed as affected by this CVE."


def correlate_cves(
    fortios_version: Optional[str],
    available_services: List[str],
    database: Optional[List[CVERecord]] = None,
) -> List[Dict[str, object]]:
    """
    Correlate a device's FortiOS version and set of reachable/configured
    services against the curated CVE database.

    Parameters
    ----------
    fortios_version : e.g. "7.2.9", or None if it couldn't be determined.
    available_services : service tags present in this config/scan
        (e.g. ["https-admin", "ssh-admin", "ssl-vpn"]) -- used to prioritize
        and contextualize results, not to hide otherwise-relevant CVEs.

    Returns a list of result dicts, most severe first.
    """
    db = database if database is not None else CVE_DATABASE
    results: List[Dict[str, object]] = []

    for cve in db:
        if fortios_version:
            affected, explanation = match_version(fortios_version, cve)
        else:
            affected, explanation = True, "FortiOS version could not be determined -- assuming affected until verified."

        if not affected:
            continue

        relevant_services = sorted(set(cve.service_tags) & set(available_services))

        results.append(
            {
                "cve_id": cve.cve_id,
                "title": cve.title,
                "severity": cve.severity,
                "cvss": cve.cvss,
                "cwe": cve.cwe,
                "description": cve.description,
                "explanation": explanation,
                "service_tags": cve.service_tags,
                "relevant_services": relevant_services,
                "kev": cve.kev,
                "workaround": cve.workaround,
                "advisory": cve.advisory,
                "references": cve.references,
            }
        )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    results.sort(key=lambda r: (severity_rank.get(r["severity"], 99), -r["cvss"]))
    return results


# --------------------------------------------------------------------------- #
# Optional live NVD lookup (supplementary, not required)
# --------------------------------------------------------------------------- #

def fetch_nvd_cve(cve_id: str, api_key: Optional[str] = None, timeout: float = 8.0) -> Optional[Dict]:
    """
    Best-effort live lookup of a single CVE from the NVD REST API. Returns
    the raw NVD JSON for that CVE, or None on any failure (network error,
    rate limit, not found). This is purely supplementary -- the curated
    CVE_DATABASE above is authoritative for this tool's own findings.
    """
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    headers = {"User-Agent": "fortigate-audit-toolkit/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        vulns = data.get("vulnerabilities", [])
        return vulns[0]["cve"] if vulns else None
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, KeyError, json.JSONDecodeError):
        return None
