"""
fortigate_audit.cve_feed
===========================

Ongoing CVE-currency helper: queries NVD for recently-published FortiOS
CVEs and reports which ones are NOT yet present in the curated
`cve_matcher.CVE_DATABASE`, for manual review.

This deliberately does NOT auto-merge anything into CVE_DATABASE. NVD's
raw CVE records are frequently coarse or incomplete on exactly the detail
that matters most for this tool -- per-branch fixed-version data -- and a
single feed's CPE matching can misattribute a CVE to the wrong product
variant (FortiOS vs FortiProxy vs FortiSASE share a lot of surface area
and get confused in aggregators regularly; see the mixed-up CVE-2025-53844
/ CVE-2025-53847 descriptions found circulating on at least one aggregator
during this project's own research). Auto-ingesting that risks introducing
wrong severity or fixed-version data into a security tool, which is worse
than a stale-but-correct table. This module's job is narrowly to answer
"what's new that I haven't looked at yet" -- verifying and writing the
actual CVERecord is still a deliberate, sourced step, same as every entry
already in cve_matcher.py.

Zero third-party dependencies -- standard library only (urllib).

Usage:
    python3 -m fortigate_audit.cve_feed --since-days 180

Or programmatically:
    from fortigate_audit.cve_feed import find_new_fortios_cves
    candidates = find_new_fortios_cves(since_days=180)
    for c in candidates:
        print(c["cve_id"], c["published"], c["title"])
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from .cve_matcher import CVE_DATABASE

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD's CPE match string for the FortiOS product. Deliberately matches only
# the OS itself, not FortiProxy/FortiSASE/etc, to reduce cross-product
# misattribution -- narrow recall on purpose, since a human reviews the
# output anyway and a missed CVE is safer than a wrongly-attributed one.
FORTIOS_CPE = "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"


def _known_cve_ids() -> "set[str]":
    return {c.cve_id for c in CVE_DATABASE}


def find_new_fortios_cves(
    since_days: int = 180,
    known_ids: Optional["set[str]"] = None,
    timeout: float = 15.0,
    api_key: Optional[str] = None,
) -> List[Dict[str, object]]:
    """
    Query NVD for FortiOS-CPE-tagged CVEs published in the last `since_days`
    days, and return the ones NOT already in `known_ids` (defaults to
    every cve_id currently in CVE_DATABASE).

    Returns a list of dicts (NOT CVERecord instances -- these are raw
    candidates for a human to verify, not vetted entries):
        {"cve_id", "published", "cvss", "severity", "title", "url"}

    Returns an empty list on any network failure (offline, rate-limited,
    NVD outage) rather than raising -- this is a convenience check, not a
    hard dependency of the audit engine.
    """
    known = known_ids if known_ids is not None else _known_cve_ids()

    pub_end = datetime.now(timezone.utc)
    pub_start = pub_end - timedelta(days=since_days)

    params = {
        "cpeName": FORTIOS_CPE,
        "pubStartDate": pub_start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": pub_end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": "200",
    }
    url = f"{NVD_CVE_API}?{urllib.parse.urlencode(params)}"
    headers = {"User-Agent": "fortigate-audit-toolkit/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, json.JSONDecodeError):
        return []

    candidates: List[Dict[str, object]] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id or cve_id in known:
            continue

        descriptions = cve.get("descriptions", [])
        title = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")[:200]

        metrics = cve.get("metrics", {})
        cvss = None
        severity = "UNKNOWN"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                m = metrics[key][0]
                cvss = m.get("cvssData", {}).get("baseScore")
                severity = m.get("cvssData", {}).get("baseSeverity", m.get("baseSeverity", "UNKNOWN"))
                break

        candidates.append(
            {
                "cve_id": cve_id,
                "published": cve.get("published", ""),
                "cvss": cvss,
                "severity": severity,
                "title": title,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        )

    candidates.sort(key=lambda c: c["published"], reverse=True)
    return candidates


def _print_report(candidates: List[Dict[str, object]], since_days: int) -> None:
    print(f"Checked NVD for FortiOS CVEs published in the last {since_days} days.")
    print(f"{len(candidates)} candidate(s) not currently in cve_matcher.CVE_DATABASE:\n")

    if not candidates:
        print("(none -- curated table is current for this window, or NVD was unreachable)")
        return

    for c in candidates:
        print(f"  {c['cve_id']}  (CVSS {c['cvss']} {c['severity']}, published {c['published'][:10]})")
        print(f"    {c['title']}")
        print(f"    {c['url']}")
        print()

    print(
        "These are unverified NVD candidates, not vetted entries -- confirm each "
        "against https://www.fortiguard.com/psirt (for accurate per-branch fixed-"
        "version data) before adding a CVERecord to cve_matcher.py."
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check NVD for FortiOS CVEs not yet in the curated CVE_DATABASE (review-queue only, no auto-merge)."
    )
    parser.add_argument("--since-days", type=int, default=180, help="Look back this many days (default: 180)")
    parser.add_argument("--api-key", default=None, help="Optional NVD API key (raises rate limits)")
    args = parser.parse_args()

    candidates = find_new_fortios_cves(since_days=args.since_days, api_key=args.api_key)
    _print_report(candidates, args.since_days)
    return 0


if __name__ == "__main__":
    sys.exit(main())
