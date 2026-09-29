"""
fortigate_audit.cli
=====================

Terminal entrypoint for the audit engine.

Usage:
    python -m fortigate_audit.cli                  # audit the built-in mock config
    python -m fortigate_audit.cli /path/to/fw.conf  # audit a real export
"""

from __future__ import annotations

import argparse
import sys

from .engine import audit_fortigate, render_report
from .mock_config import MOCK_FORTIGATE_CONFIG


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="fortigate-audit",
        description=(
            "Offline, zero-dependency FortiGate configuration security auditor "
            "(CRWLR-style static analysis engine), with optional CVE correlation "
            "and active network verification."
        ),
    )
    parser.add_argument(
        "config_path",
        nargs="?",
        default=None,
        help=(
            "Path to a FortiGate '.conf' configuration export to audit. "
            "If omitted, a built-in mock configuration is audited to "
            "demonstrate engine behavior."
        ),
    )
    parser.add_argument(
        "--cve",
        action="store_true",
        help="Also correlate the config-detected FortiOS version against the curated CVE database.",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help=(
            "Also actively probe IPs/ports extracted from the config (real network "
            "connections). Requires --i-am-authorized."
        ),
    )
    parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Required alongside --scan: confirms you own or are authorized to test the target systems.",
    )
    args = parser.parse_args()

    if args.scan and not args.i_am_authorized:
        print(
            "ERROR: --scan requires --i-am-authorized to confirm you own or have "
            "explicit written authorization to actively test these systems.",
            file=sys.stderr,
        )
        return 2

    if args.config_path:
        try:
            with open(args.config_path, "r", encoding="utf-8", errors="replace") as fh:
                config_text = fh.read()
        except OSError as exc:
            print(f"ERROR: could not read '{args.config_path}': {exc}", file=sys.stderr)
            return 1
        source_label = args.config_path
    else:
        config_text = MOCK_FORTIGATE_CONFIG
        source_label = "<built-in mock configuration>"

    print(f"Auditing configuration source: {source_label}\n")

    findings = audit_fortigate(config_text)
    print(render_report(findings))

    if args.cve or args.scan:
        from .parser import FortiOSParser
        from .targets import parse_config as extract_targets
        from .cve_matcher import correlate_cves

        root = FortiOSParser(config_text).parse()
        parsed = extract_targets(config_text, root)
        device = parsed["device"]
        targets = parsed["targets"]

        print("\n" + "=" * 78)
        print("  DEVICE / TARGET SUMMARY")
        print("=" * 78)
        print(f"Hostname: {device.get('hostname', 'unknown')}")
        print(f"FortiOS version (config header): {device.get('fortios_version', 'unknown')}")
        print(f"Targets extracted: {len(targets)}")

        effective_version = device.get("fortios_version")

        if args.scan:
            from .active_scan import scan_all

            print(f"\nLaunching active scan against {len(targets)} target(s)...")
            print("(Real network connections -- authorized per --i-am-authorized)\n")
            results = scan_all(targets)
            reachable = [r for r in results if r.reachable]
            print(f"{len(reachable)}/{len(results)} targets reachable.")
            for r in results:
                status = "REACHABLE" if r.reachable else f"unreachable ({r.error})"
                print(f"  {r.ip}:{r.port} [{r.service}] -- {status}")
                if r.fortios_version:
                    effective_version = r.fortios_version
                    print(f"    -> FortiOS version leaked in banner: {r.fortios_version}")

        if args.cve:
            services = sorted({t.service for t in targets})
            cves = correlate_cves(effective_version, services)
            print("\n" + "=" * 78)
            print(f"  CVE CORRELATION ({len(cves)} matches for FortiOS {effective_version or 'unknown'})")
            print("=" * 78)
            for c in cves:
                kev = " [ACTIVELY EXPLOITED / CISA KEV]" if c["kev"] else ""
                print(f"\n[{c['severity']}] {c['cve_id']} (CVSS {c['cvss']}){kev}")
                print(f"  {c['title']}")
                print(f"  {c['explanation']}")
                if c["workaround"]:
                    print(f"  Workaround: {c['workaround']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
