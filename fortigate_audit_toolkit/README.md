# FortiGate Security Toolkit

A FortiGate (FortiOS) security toolkit combining three layers on one shared
parser:

1. **Static Audit** — offline, zero-network config hygiene rules (11 categories)
2. **Active Scan** — real network verification against IPs/ports extracted from the config (authorization-gated)
3. **CVE Correlation** — a curated, branch-aware database of current FortiOS CVEs (2023–2026), with optional live NVD confirmation

## Structure

```
fortigate_audit_toolkit/
├── fortigate_audit/
│   ├── __init__.py               # public API (static audit core)
│   ├── parser.py                  # FortiOS grammar tokenizer -> Block tree (shared by everything below)
│   ├── services.py                 # service-object port resolver (default + custom)
│   ├── rules.py                     # interface / global / firewall-policy-hygiene / crypto rules
│   ├── rules_admin.py                # admin account 2FA + trusted-host checks
│   ├── rules_localin.py               # local-in policy coverage + admin-port mismatch
│   ├── rules_segmentation.py           # zone-based management segmentation check
│   ├── rules_inspection.py              # per-policy SSL/TLS inspection classification
│   ├── rules_policy.py                   # firewall policy: missing UTM profiles, disabled logging
│   ├── rules_dos_shaping.py               # DoS-policy + shaping-policy analyzers
│   ├── engine.py                           # orchestration: audit_fortigate(), render_report()
│   ├── mock_config.py                       # sample config covering every rule + CVE service tag
│   ├── targets.py                            # device metadata + network target extraction (built on parser.py)
│   ├── active_scan.py                         # real network probing (opt-in, authorization-gated)
│   ├── cve_matcher.py                          # curated CVE database + branch-aware version matching
│   └── cli.py                                    # `python -m fortigate_audit.cli [path] [--cve] [--scan --i-am-authorized]`
├── app.py                            # unified Streamlit dashboard (6 tabs)
├── requirements.txt
└── README.md
```

One parser, one source of truth: `targets.py` builds network targets and
device metadata by walking the *same* `Block` tree the static rules run
against — there's no second regex-based parser to drift out of sync.

## Quick start

```bash
pip install -r requirements.txt
streamlit run app.py
```

Or, with zero installs, run the static audit + CVE correlation from the CLI:

```bash
python3 -m fortigate_audit.cli /path/to/fw.conf --cve
```

## The dashboard (`app.py`)

Six tabs:

- **📊 Overview** — device info, static findings by severity/category, quick CVE exposure count (no scan required).
- **🔒 Static Audit** — all offline findings, filterable by severity/category, each with exact CLI remediation.
- **🌐 Active Scan** — **makes real network connections.** Gated behind an explicit "I own this system or have authorization" checkbox that must be checked before the Launch Scan button becomes clickable — this is enforced in code, not just written in a warning. Shows reachability, TLS cert/cipher issues, leaked version banners.
- **🚨 CVE Correlation** — matches the config-detected (or, if you've scanned, live-detected) FortiOS version against the curated CVE database. Toggle to show only CVEs on scan-confirmed-reachable services. Optional one-click live NVD confirmation per CVE.
- **⚙️ Config Details** — parsed interfaces, admin ports, SSL-VPN, IPsec peers, SNMP, DNS/NTP/syslog, VIPs.
- **📤 Export** — full JSON bundle (static findings + CVE matches + scan results + targets), or individual JSON/CSV downloads.

## Static audit rule categories

1. **Interface Exposure** — CRITICAL for `http`/`telnet` in `allowaccess`; HIGH for `ssh`/`https` on WAN-named interfaces.
2. **Global Hardening** — MEDIUM for missing/disabled HTTPS redirect; HIGH for plaintext HTTP admin; LOW for default admin ports.
3. **Firewall Rule Hygiene** — CRITICAL for policies with source, destination, *and* service all wide-open simultaneously.
4. **Cryptographic Weakness** — HIGH for deprecated TLS versions or weak ciphers/hashes (3DES, DES, MD5, SHA-1) in VPN/SSL config.
5. **Admin Account Hardening** — CRITICAL/HIGH for accounts lacking 2FA; MEDIUM for accounts with no `trusthost` restriction.
6. **Local-In Policy Coverage** — CRITICAL when management protocols are enabled but no local-in-policy restricts source access; HIGH for partial coverage; MEDIUM when the admin port has moved but local-in-policy still only covers the default port.
7. **Network Segmentation** — MEDIUM when 2+ internal zones all permit management access with no dedicated management VLAN.
8. **SSL/TLS Inspection Coverage** — MEDIUM for internet-facing ACCEPT policies with wide-open service and no SSL inspection profile.
9. **Firewall Policy Security** — CRITICAL for internet-facing ACCEPT policies with zero UTM profiles of any kind; HIGH when core inspection (AV/IPS) specifically is missing; LOW for disabled traffic logging.
10. **DoS Policy Protection** — MEDIUM when public-facing interfaces have no `DoS-policy` at all; MEDIUM for disabled anomaly sensors; LOW for monitor-only (non-blocking) or unlogged anomalies.
11. **Traffic Shaping Policy** — LOW for disabled shaping policies; MEDIUM for shaping policies with no shaper actually assigned (no effect), and for guest/high-risk interfaces with no shaping-policy at all.

## CVE correlation

`cve_matcher.py` ships a curated database of 9 FortiOS CVEs spanning
2023–2026 (verified against Fortinet PSIRT advisories, CISA KEV, and NVD as
of September 2026), covering the admin GUI, SSH, SSL-VPN, and Security
Fabric/CAPWAP (`fgfm`) attack surfaces:

| CVE | Severity | Area | KEV |
|---|---|---|---|
| CVE-2026-24858 | CRITICAL | FortiCloud SSO cross-tenant bypass | ✓ |
| CVE-2025-59718 | CRITICAL | FortiCloud SSO SAML bypass | ✓ |
| CVE-2025-25249 | CRITICAL | CAPWAP daemon RCE (unauthenticated) | |
| CVE-2025-53847 | MEDIUM | CAPWAP daemon missing auth | |
| CVE-2024-55591 | CRITICAL | Node.js websocket auth bypass (7.0.x only) | ✓ |
| CVE-2024-23113 | CRITICAL | fgfmd format string RCE | ✓ |
| CVE-2024-21762 | CRITICAL | SSL-VPN out-of-bounds write RCE | ✓ |
| CVE-2024-23110 | HIGH | CLI stack buffer overflow (authenticated) | |
| CVE-2023-27997 | CRITICAL | SSL-VPN heap overflow ("XORtigate") | ✓ |

**Branch-aware matching**: Fortinet patches release branches (7.0, 7.2,
7.4, 7.6, ...) independently. Each CVE record lists the exact
`(branch, fixed_version)` pairs from the official advisory rather than a
single linear threshold — so, for example, CVE-2024-55591 (7.0.x-only)
correctly does *not* fire against a 7.2 or 7.4 device, while CVE-2025-25249
correctly flags 6.4 as "affected, no fix, must migrate" since that branch
never received a patch.

This table needs periodic refreshing — treat it as a snapshot, not a live
feed. Cross-check anything safety-critical against
[fortiguard.com/psirt](https://www.fortiguard.com/psirt).

## ⚠️ Active scanning — read before use

`active_scan.py` and the dashboard's Active Scan tab make **real network
connections**: TCP connect, TLS handshakes, banner grabs, a single ICMP
ping, and best-effort UDP probes (SNMP, IKE). It does **not** send exploit
payloads, brute-force credentials, or flood targets.

**Only run this against systems you own or have explicit written
authorization to test.** Both the CLI (`--scan` requires
`--i-am-authorized`) and the dashboard (checkbox gate before the Launch
Scan button is enabled) enforce an explicit authorization step in code —
neither will run a scan silently.

## Known limitations

- No multi-hop attack-path graph traversal, blast-radius scoring, or a
  composite configuration-complexity index — these require modeling the
  full zone/policy reachability graph, a meaningfully larger effort than
  static per-block rule checks.
- Service *groups* (`config firewall service group`) aren't expanded when
  resolving local-in-policy port coverage.
- DoS-policy anomaly thresholds are checked for existence/enabled/blocking
  status, not judged as "too high" or "too low" — that depends on link
  speed and traffic profile in ways a static reviewer shouldn't guess at.
- Zone-based local-in-policy matching is by literal `intf` name; if your
  local-in-policy targets a zone name that collides with an interface
  name, coverage may be misreported.
