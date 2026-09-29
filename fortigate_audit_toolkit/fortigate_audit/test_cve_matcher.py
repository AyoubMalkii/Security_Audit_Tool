"""
tests/test_cve_matcher.py
============================

Zero-dependency regression tests for `fortigate_audit.cve_matcher`'s
branch-aware version matching. Plain asserts -- no pytest/unittest
dependency, consistent with the rest of this project's philosophy.

Run directly:
    python3 tests/test_cve_matcher.py

Exits 0 with "All N tests passed" on success, exits 1 and prints each
failure otherwise -- safe to wire into CI as a plain subprocess check.

These specifically guard against the three failure modes a naive
"less than the highest known fixed version" implementation would get
wrong, per the confirmed-real gap: Fortinet patches release branches
(7.0, 7.2, 7.4, 7.6, ...) independently, so version comparison must never
cross branches.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running this file directly (`python3 tests/test_cve_matcher.py`)
# without installing the package or fiddling with PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fortigate_audit.cve_matcher import CVERecord, match_version  # noqa: E402


def _dummy_cve(**overrides) -> CVERecord:
    """Build a minimal CVERecord for testing, with sane defaults for unused fields."""
    base = dict(
        cve_id="TEST-0000",
        title="Test CVE",
        severity="HIGH",
        cvss=7.0,
        cwe="CWE-000",
        description="",
        service_tags=[],
        fixed_versions=[],
        unfixed_branches=[],
        kev=False,
        cloud_side_fix=False,
        workaround="",
        advisory="",
        references=[],
    )
    base.update(overrides)
    return CVERecord(**base)


def test_branch_exclusive_excludes_unlisted_branch() -> None:
    """
    A CVE affecting only the 7.0.x branch must NOT match a 7.2.x install,
    even though 7.2.x is a "later" branch numerically. This mirrors the
    real CVE-2024-55591 (Node.js websocket auth bypass), which only ever
    affected FortiOS 7.0.x.
    """
    cve = _dummy_cve(fixed_versions=[("7.0", "7.0.17")])

    affected, _ = match_version("7.2.1", cve)
    assert affected is False, "7.2.x must not be affected by a 7.0-only CVE"

    affected, _ = match_version("7.0.10", cve)
    assert affected is True, "7.0.10 is below the 7.0.17 fix and should be affected"

    affected, _ = match_version("7.0.17", cve)
    assert affected is False, "7.0.17 is exactly the fixed version and should not be affected"

    affected, _ = match_version("6.4.15", cve)
    assert affected is False, "a branch never mentioned in fixed_versions must not be flagged"


def test_branch_patched_locally_despite_higher_numeric_fix_elsewhere() -> None:
    """
    Branch 7.2 is fixed at 7.2.7; branch 7.4 is fixed at a NUMERICALLY
    HIGHER 7.4.9. A naive "affected if version < max(all fix versions)"
    implementation would incorrectly flag 7.2.8 as still vulnerable
    (7.2.8 < 7.4.9). Correct per-branch matching must not.
    """
    cve = _dummy_cve(fixed_versions=[("7.4", "7.4.9"), ("7.2", "7.2.7")])

    affected, explanation = match_version("7.2.8", cve)
    assert affected is False, (
        "7.2.8 is above its OWN branch's fix (7.2.7) and must not be flagged, "
        f"even though 7.4's fix (7.4.9) is numerically higher. Got: {explanation}"
    )

    affected, _ = match_version("7.2.6", cve)
    assert affected is True, "7.2.6 is below its branch's fix (7.2.7) and should be flagged"

    affected, _ = match_version("7.4.5", cve)
    assert affected is True, "7.4.5 is below its branch's fix (7.4.9) and should be flagged"

    affected, _ = match_version("7.4.9", cve)
    assert affected is False, "7.4.9 is exactly the fixed version and should not be affected"


def test_unfixed_branches_behave_correctly() -> None:
    """
    A branch listed in `unfixed_branches` is always affected (no fix ever
    shipped for it) -- but a branch that appears in NEITHER fixed_versions
    NOR unfixed_branches must still be treated as not affected, not as
    "unknown -> assume affected."
    """
    cve = _dummy_cve(fixed_versions=[("7.2", "7.2.12")], unfixed_branches=["6.4"])

    affected, explanation = match_version("6.4.10", cve)
    assert affected is True, "a branch with no available fix must always be reported as affected"
    assert "migrate" in explanation.lower() or "no fix" in explanation.lower(), (
        f"expected the explanation to mention no fix / migration, got: {explanation!r}"
    )

    affected, _ = match_version("6.2.5", cve)
    assert affected is False, (
        "a branch that is neither fixed nor explicitly unfixed must NOT be "
        "assumed affected -- that would silently over-report on every branch "
        "we simply have no data for"
    )

    affected, _ = match_version("7.2.12", cve)
    assert affected is False, "the fixed branch, at exactly its fix version, must not be affected"


def test_cloud_side_fix_always_flagged_for_manual_review() -> None:
    """
    Cloud-side fixes (e.g. CVE-2026-24858) can't be confirmed or ruled out
    by firmware version alone -- they must always surface, regardless of
    how new the installed version is, so a human verifies feature usage.
    """
    cve = _dummy_cve(cloud_side_fix=True, fixed_versions=[])

    affected, explanation = match_version("7.6.9", cve)
    assert affected is True, "cloud-side fixes must always surface for manual verification"
    assert "verify" in explanation.lower() or "server-side" in explanation.lower()


def test_unknown_version_is_handled_by_correlate_cves_not_match_version() -> None:
    """
    match_version() itself requires a version string -- the "unknown
    version -> assume affected" fallback lives one layer up, in
    correlate_cves(). This test documents that boundary so a future
    refactor doesn't accidentally move the fallback into match_version()
    and change its (intentionally strict) contract.
    """
    from fortigate_audit.cve_matcher import correlate_cves

    results = correlate_cves(None, [])
    assert len(results) > 0, "an unknown version should conservatively surface every CVE in the database"
    assert all("could not be determined" in r["explanation"].lower() for r in results)


TESTS = [
    test_branch_exclusive_excludes_unlisted_branch,
    test_branch_patched_locally_despite_higher_numeric_fix_elsewhere,
    test_unfixed_branches_behave_correctly,
    test_cloud_side_fix_always_flagged_for_manual_review,
    test_unknown_version_is_handled_by_correlate_cves_not_match_version,
]


def main() -> int:
    failed = 0
    for test in TESTS:
        try:
            test()
            print(f"PASS  {test.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL  {test.__name__}: {exc}")
        except Exception as exc:  # pragma: no cover -- surfaces setup bugs, not assertion failures
            failed += 1
            print(f"ERROR {test.__name__}: {exc!r}")

    print()
    if failed:
        print(f"{failed}/{len(TESTS)} test(s) FAILED")
        return 1

    print(f"All {len(TESTS)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
