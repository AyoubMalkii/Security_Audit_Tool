"""
app.py — Unified FortiGate Security Toolkit Dashboard
========================================================

Combines three previously-separate capabilities into one dashboard:

  1. Static Audit    -- offline, zero-network config hygiene rules
                         (fortigate_audit.engine.audit_fortigate)
  2. Active Scan      -- real network probes against IPs/ports extracted
                         from the config (fortigate_audit.active_scan)
  3. CVE Correlation  -- curated FortiOS CVE database matched against the
                         detected version and configured/reachable services
                         (fortigate_audit.cve_matcher)

*** The Active Scan tab makes real network connections. *** It is gated
behind an explicit authorization checkbox that must be checked before the
Launch Scan button becomes available -- this is enforced in code, not just
documented, because a static config file alone can never establish that
the person running this tool is authorized to probe the described
infrastructure.

Run with:
    streamlit run app.py
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, List

import pandas as pd
import streamlit as st

from fortigate_audit import FortiOSParseError, audit_fortigate
from fortigate_audit.active_scan import ScanResult, scan_all
from fortigate_audit.cve_matcher import correlate_cves, fetch_nvd_cve
from fortigate_audit.mock_config import MOCK_FORTIGATE_CONFIG
from fortigate_audit.ollama_client import (
    DEFAULT_HOST as OLLAMA_DEFAULT_HOST,
    DEFAULT_MODEL as OLLAMA_DEFAULT_MODEL,
    SYSTEM_PROMPT as OLLAMA_SYSTEM_PROMPT,
    build_findings_context,
    chat as ollama_chat,
    list_models as ollama_list_models,
)
from fortigate_audit.parser import FortiOSParser
from fortigate_audit.targets import parse_config as extract_targets

# --------------------------------------------------------------------------- #
# Page configuration & styling
# --------------------------------------------------------------------------- #

st.set_page_config(
    page_title="FortiGate Security Toolkit",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

SEVERITY_COLORS = {"CRITICAL": "#7f1d1d", "HIGH": "#b45309", "MEDIUM": "#a16207", "LOW": "#166534"}
SEVERITY_BG = {"CRITICAL": "#fee2e2", "HIGH": "#ffedd5", "MEDIUM": "#fef9c3", "LOW": "#dcfce7"}
SEVERITY_ICON = {"CRITICAL": "🟥", "HIGH": "🟧", "MEDIUM": "🟨", "LOW": "🟩"}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

st.markdown(
    """
    <style>
        .finding-card {
            border-radius: 10px; padding: 14px 18px; margin-bottom: 12px;
            border-left: 6px solid var(--accent); background-color: var(--bg);
        }
        .finding-title { font-weight: 700; font-size: 1.02rem; color: var(--accent); margin-bottom: 2px; }
        .finding-meta { font-size: 0.85rem; color: #444; margin-bottom: 8px; }
    </style>
    """,
    unsafe_allow_html=True,
)


# --------------------------------------------------------------------------- #
# Session state
# --------------------------------------------------------------------------- #

_DEFAULTS = {
    "config_text": "",
    "source_label": "",
    "audited_at": None,
    "audit_error": None,
    "static_findings": [],
    "parsed": None,
    "scan_results": None,
    "scan_authorized": False,
    "nvd_cache": {},
    "ollama_host": OLLAMA_DEFAULT_HOST,
    "ollama_models": [],
    "ai_summary": "",
    "ai_chat_history": [],
}
for key, default in _DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = default


def load_config(config_text: str, source_label: str) -> None:
    st.session_state.config_text = config_text
    st.session_state.source_label = source_label
    st.session_state.audited_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st.session_state.scan_results = None
    st.session_state.nvd_cache = {}
    st.session_state.ai_summary = ""
    st.session_state.ai_chat_history = []

    try:
        root = FortiOSParser(config_text).parse()
        st.session_state.static_findings = audit_fortigate(config_text)
        st.session_state.parsed = extract_targets(config_text, root)
        st.session_state.audit_error = None
    except FortiOSParseError as exc:
        st.session_state.audit_error = str(exc)
        st.session_state.static_findings = []
        st.session_state.parsed = None


# --------------------------------------------------------------------------- #
# Sidebar — input
# --------------------------------------------------------------------------- #

with st.sidebar:
    st.title("🛡️ FortiGate Security Toolkit")
    st.caption("Offline audit + active verification + CVE correlation")
    st.divider()

    st.subheader("1. Provide a configuration")
    tab_upload, tab_paste, tab_sample = st.tabs(["📁 Upload", "📋 Paste", "🧪 Sample"])

    with tab_upload:
        uploaded = st.file_uploader("FortiGate `.conf` export", type=["conf", "txt"])
        if uploaded is not None:
            text = uploaded.getvalue().decode("utf-8", errors="replace")
            if st.button("Load & analyze uploaded file", type="primary", width='stretch'):
                load_config(text, f"Uploaded: {uploaded.name}")

    with tab_paste:
        pasted = st.text_area("Paste raw FortiOS configuration text", height=180)
        if st.button("Load & analyze pasted text", width='stretch'):
            if pasted.strip():
                load_config(pasted, "Pasted configuration")
            else:
                st.warning("Paste some configuration text first.")

    with tab_sample:
        st.caption("Loads a built-in sample with issues covering every rule and CVE service tag.")
        if st.button("Load sample config", width='stretch'):
            load_config(MOCK_FORTIGATE_CONFIG, "Built-in sample configuration")

    st.divider()
    st.caption(
        "Static Audit runs entirely offline. Active Scan (separate tab) makes "
        "real network connections and requires explicit authorization."
    )


# --------------------------------------------------------------------------- #
# Landing state
# --------------------------------------------------------------------------- #

st.title("FortiGate Security Toolkit")

if not st.session_state.source_label:
    st.info(
        "👈 Upload a `.conf` file, paste raw configuration text, or load the "
        "built-in sample from the sidebar to begin.",
        icon="ℹ️",
    )
    st.stop()

if st.session_state.audit_error:
    st.error(f"Failed to parse configuration: {st.session_state.audit_error}")
    st.stop()

parsed = st.session_state.parsed or {}
device = parsed.get("device", {})
targets = parsed.get("targets", [])
static_findings: List[Dict[str, str]] = st.session_state.static_findings

st.markdown(f"**Source:** `{st.session_state.source_label}`  \u2003 **Loaded:** {st.session_state.audited_at}")

tab_overview, tab_audit, tab_scan, tab_cve, tab_config, tab_ai, tab_export = st.tabs(
    ["📊 Overview", "🔒 Static Audit", "🌐 Active Scan", "🚨 CVE Correlation", "⚙️ Config Details", "🤖 AI Assistant", "📤 Export"]
)

live_versions = [r.fortios_version for r in (st.session_state.scan_results or []) if r.fortios_version]
effective_version = live_versions[0] if live_versions else device.get("fortios_version")


# ═══════════════════════════════════════════════════════════════════════════
# TAB: OVERVIEW
# ═══════════════════════════════════════════════════════════════════════════
with tab_overview:
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Device", device.get("hostname", "Unknown"))
    col2.metric("FortiOS Version", device.get("fortios_version", "Unknown"))
    col3.metric("Static Findings", len(static_findings))
    col4.metric("Targets Extracted", len(targets))

    st.divider()

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in static_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    col_a, col_b = st.columns([2, 1])
    with col_a:
        st.subheader("Static findings by severity")
        st.bar_chart({s: counts[s] for s in SEVERITY_ORDER})
    with col_b:
        st.subheader("By category")
        cat_counts: Dict[str, int] = {}
        for f in static_findings:
            cat_counts[f["category"]] = cat_counts.get(f["category"], 0) + 1
        for cat, n in sorted(cat_counts.items(), key=lambda kv: -kv[1]):
            st.write(f"**{n}** — {cat}")

    st.divider()
    st.subheader("Quick CVE exposure (config-detected version, no scan required)")
    configured_services = sorted({t.service for t in targets})
    quick_cves = correlate_cves(effective_version, configured_services)
    if quick_cves:
        qc1, qc2, qc3 = st.columns(3)
        qc1.metric("Critical", sum(1 for c in quick_cves if c["severity"] == "CRITICAL"))
        qc2.metric("High", sum(1 for c in quick_cves if c["severity"] == "HIGH"))
        qc3.metric("KEV-listed (actively exploited)", sum(1 for c in quick_cves if c["kev"]))
        st.caption("See the CVE Correlation tab for full details and remediation guidance.")
    else:
        st.success("No known CVEs matched for the detected version, or version could not be determined.")


# ═══════════════════════════════════════════════════════════════════════════
# TAB: STATIC AUDIT
# ═══════════════════════════════════════════════════════════════════════════
with tab_audit:
    st.subheader("Static Configuration Audit")
    st.caption("Offline rule-based findings — no network connections made.")

    if not static_findings:
        st.success("No findings detected by any static rule.", icon="✅")
    else:
        col_f1, col_f2 = st.columns(2)
        with col_f1:
            severity_filter = st.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER, key="audit_sev")
        with col_f2:
            category_options = sorted({f["category"] for f in static_findings})
            category_filter = st.multiselect("Category", category_options, default=category_options, key="audit_cat")

        visible = [f for f in static_findings if f["severity"] in severity_filter and f["category"] in category_filter]
        st.caption(f"Showing {len(visible)} of {len(static_findings)} findings")

        for idx, finding in enumerate(visible, start=1):
            sev = finding["severity"]
            accent, bg, icon = SEVERITY_COLORS.get(sev, "#333"), SEVERITY_BG.get(sev, "#f3f4f6"), SEVERITY_ICON.get(sev, "⬜")
            st.markdown(
                f"""<div class="finding-card" style="--accent:{accent}; --bg:{bg};">
                    <div class="finding-title">{icon} [{sev}] {finding['category']}</div>
                    <div class="finding-meta">Target: <code>{finding['target_component']}</code></div>
                </div>""",
                unsafe_allow_html=True,
            )
            with st.expander(f"Details — finding #{idx}", expanded=(sev == "CRITICAL" and idx <= 3)):
                st.markdown("**Issue Description**")
                st.write(finding["issue_description"])
                st.markdown("**CLI Remediation**")
                st.code(finding["cli_remediation"], language="bash")


# ═══════════════════════════════════════════════════════════════════════════
# TAB: ACTIVE SCAN
# ═══════════════════════════════════════════════════════════════════════════
with tab_scan:
    st.subheader("Active Network Probe")
    st.warning(
        "⚠️ **This makes real network connections** (TCP connect, TLS handshake, "
        "banner grabs, a single ICMP ping, and best-effort UDP probes) to the "
        "IPs/ports extracted from this configuration. **Only run this against "
        "systems you own or have explicit written authorization to test.**",
        icon="⚠️",
    )

    if not targets:
        st.info("No network-reachable targets were extracted from this configuration.")
    else:
        all_services = sorted({t.service for t in targets})
        col_s1, col_s2, col_s3 = st.columns(3)
        with col_s1:
            scope = st.multiselect("Scan scope (service types)", all_services, default=all_services)
        with col_s2:
            max_workers = st.slider("Parallel threads", 1, 20, 8)
        with col_s3:
            scan_timeout = st.slider("Timeout per probe (s)", 2, 15, 5)

        filtered_targets = [t for t in targets if t.service in scope]
        st.write(f"**{len(filtered_targets)}** targets in scope (of {len(targets)} extracted)")
        if filtered_targets:
            st.dataframe(
                pd.DataFrame([{"IP": t.ip, "Port": t.port, "Service": t.service, "Protocol": t.protocol} for t in filtered_targets]),
                width='stretch',
                hide_index=True,
            )

        st.divider()
        authorized = st.checkbox(
            "I own this system, or I have explicit written authorization to actively test it.",
            value=st.session_state.scan_authorized,
        )
        st.session_state.scan_authorized = authorized

        run_scan = st.button(
            "🚀 Launch Scan",
            type="primary",
            disabled=not (authorized and filtered_targets),
            help="Requires the authorization checkbox above and at least one in-scope target.",
        )

        if run_scan:
            progress_bar = st.progress(0, text="Scanning...")

            def _update_progress(done: int, total: int) -> None:
                progress_bar.progress(done / total, text=f"Scanning... {done}/{total}")

            with st.spinner("Running probes..."):
                results = scan_all(filtered_targets, timeout=scan_timeout, max_workers=max_workers, progress_cb=_update_progress)
            progress_bar.progress(1.0, text="Scan complete.")
            st.session_state.scan_results = results
            st.rerun()

        if st.session_state.scan_results:
            st.divider()
            results: List[ScanResult] = st.session_state.scan_results
            mc1, mc2, mc3, mc4 = st.columns(4)
            mc1.metric("Total Probed", len(results))
            mc2.metric("Reachable", sum(1 for r in results if r.reachable))
            mc3.metric("TLS Issues", sum(1 for r in results if r.tls_cert_self_signed or r.tls_cert_expired or r.tls_weak_cipher))
            mc4.metric("Version Leaked", sum(1 for r in results if r.fortios_version or r.ssh_version))

            rows = []
            for r in results:
                tls_issues = []
                if r.tls_cert_self_signed:
                    tls_issues.append("self-signed")
                if r.tls_cert_expired:
                    tls_issues.append("EXPIRED")
                if r.tls_weak_cipher:
                    tls_issues.append("weak-cipher")
                rows.append(
                    {
                        "IP": r.ip, "Port": r.port, "Service": r.service,
                        "Reachable": "✅" if r.reachable else "❌",
                        "TLS Ver": r.tls_version, "TLS Issues": ", ".join(tls_issues),
                        "Cert CN": r.tls_cert_cn, "FortiOS (leak)": r.fortios_version,
                        "SSH Banner": r.ssh_version[:60] if r.ssh_version else "",
                        "HTTP Server": r.http_server_header, "Error": r.error,
                    }
                )
            st.dataframe(pd.DataFrame(rows), width='stretch', hide_index=True, height=380)


# ═══════════════════════════════════════════════════════════════════════════
# TAB: CVE CORRELATION
# ═══════════════════════════════════════════════════════════════════════════
with tab_cve:
    st.subheader("CVE Correlation")

    if live_versions and live_versions[0] != device.get("fortios_version"):
        st.info(f"Using live scan-detected version **{live_versions[0]}** (config header said {device.get('fortios_version', 'unknown')}).")
    elif effective_version:
        st.caption(f"Using config-detected FortiOS version **{effective_version}**.")
    else:
        st.warning("FortiOS version could not be determined from this config. Showing all CVEs as unconfirmed/assume-affected.")

    configured_services = sorted({t.service for t in targets})
    reachable_services = sorted({r.service for r in (st.session_state.scan_results or []) if r.reachable})

    cves = correlate_cves(effective_version, configured_services)

    col_f1, col_f2 = st.columns(2)
    with col_f1:
        sev_filter = st.multiselect("Severity", SEVERITY_ORDER, default=["CRITICAL", "HIGH", "MEDIUM"], key="cve_sev")
    with col_f2:
        only_reachable = st.toggle(
            "Only show CVEs on scan-confirmed reachable services",
            value=False,
            disabled=not st.session_state.scan_results,
        )

    shown = [c for c in cves if c["severity"] in sev_filter]
    if only_reachable and st.session_state.scan_results:
        shown = [c for c in shown if set(c["service_tags"]) & set(reachable_services)]

    if not shown:
        st.success("No matching CVEs under current filters.", icon="✅")
    else:
        kc1, kc2, kc3 = st.columns(3)
        kc1.metric("Shown", len(shown))
        kc2.metric("KEV-listed (actively exploited)", sum(1 for c in shown if c["kev"]))
        kc3.metric("Reachable & vulnerable", sum(1 for c in shown if set(c["service_tags"]) & set(reachable_services)))

        if st.button("🔎 Confirm against live NVD data"):
            with st.spinner("Querying NVD..."):
                for c in shown:
                    if c["cve_id"] not in st.session_state.nvd_cache:
                        st.session_state.nvd_cache[c["cve_id"]] = fetch_nvd_cve(c["cve_id"])

        for c in shown:
            exposed = bool(set(c["service_tags"]) & set(reachable_services))
            badge = " 🌐 CONFIRMED REACHABLE" if exposed else ""
            kev_badge = " 🔥 KEV" if c["kev"] else ""
            with st.expander(f"[{c['severity']}] {c['cve_id']} — CVSS {c['cvss']}{kev_badge}{badge}", expanded=(c["severity"] == "CRITICAL" and exposed)):
                st.markdown(f"**{c['title']}**")
                st.write(c["description"])
                st.write(f"**Match reasoning:** {c['explanation']}")
                st.write(f"**Affected service tag(s):** {', '.join(c['service_tags']) or 'n/a'}")
                if c["workaround"]:
                    st.markdown(f"**Workaround:** {c['workaround']}")
                if c["advisory"]:
                    st.caption(f"Advisory: {c['advisory']}")
                for ref in c["references"]:
                    st.markdown(f"- [{ref}]({ref})")

                if c["cve_id"] in st.session_state.nvd_cache:
                    nvd_entry = st.session_state.nvd_cache.get(c["cve_id"])
                    if nvd_entry:
                        published = nvd_entry.get("published", "unknown date")
                        st.success(f"NVD confirms this CVE (published {published}).")
                    else:
                        st.caption("Live NVD lookup unavailable (network error, rate limit, or not found).")


# ═══════════════════════════════════════════════════════════════════════════
# TAB: CONFIG DETAILS
# ═══════════════════════════════════════════════════════════════════════════
with tab_config:
    st.subheader("Parsed Configuration Details")
    sub_tabs = st.tabs(["Interfaces", "Admin Ports", "SSL-VPN", "IPsec", "SNMP", "DNS/NTP/Syslog", "VIPs", "Raw Targets"])

    with sub_tabs[0]:
        df = pd.DataFrame(parsed.get("interfaces", []))
        if not df.empty:
            st.dataframe(df, width='stretch', hide_index=True)

    with sub_tabs[1]:
        ap = parsed.get("admin_ports", {})
        for svc, port in ap.items():
            st.write(f"**{svc}**: port `{port}`")
        if not ap:
            st.write("No explicit admin port overrides found (defaults apply).")

    with sub_tabs[2]:
        st.json(parsed.get("ssl_vpn", {}))

    with sub_tabs[3]:
        peers = parsed.get("ipsec_vpn", [])
        if peers:
            st.dataframe(pd.DataFrame(peers), width='stretch', hide_index=True)
        else:
            st.write("No IPsec peers with a remote gateway found.")

    with sub_tabs[4]:
        st.json(parsed.get("snmp", {}))

    with sub_tabs[5]:
        st.markdown("**DNS**")
        st.json(parsed.get("dns", {}))
        st.markdown("**NTP**")
        st.json(parsed.get("ntp", {}))
        st.markdown("**Syslog destinations**")
        for srv in parsed.get("syslog", []):
            st.code(srv)

    with sub_tabs[6]:
        vips = parsed.get("vips", [])
        if vips:
            st.dataframe(pd.DataFrame(vips), width='stretch', hide_index=True)
        else:
            st.write("No VIP port-forwards found.")

    with sub_tabs[7]:
        rows = [{"IP": t.ip, "Port": t.port, "Service": t.service, "Protocol": t.protocol, "Notes": t.notes} for t in targets]
        st.dataframe(pd.DataFrame(rows), width='stretch', hide_index=True)


# ═══════════════════════════════════════════════════════════════════════════
# TAB: AI ASSISTANT (local Ollama -- optional, nothing leaves your machine)
# ═══════════════════════════════════════════════════════════════════════════
with tab_ai:
    st.subheader("AI Assistant")
    st.caption(
        "Uses a locally-running Ollama instance to summarize and answer questions "
        "about the findings already computed above. Nothing is sent anywhere except "
        "your own Ollama server."
    )

    col_host, col_check = st.columns([3, 1])
    with col_host:
        ollama_host = st.text_input("Ollama host", value=st.session_state.ollama_host)
    with col_check:
        st.write("")
        if st.button("🔌 Check connection", width='stretch'):
            st.session_state.ollama_host = ollama_host
            st.session_state.ollama_models = ollama_list_models(ollama_host)
            if not st.session_state.ollama_models:
                st.toast("No models found -- is 'ollama serve' running and a model pulled?", icon="⚠️")

    if st.session_state.ollama_models:
        model = st.selectbox("Model", st.session_state.ollama_models)
    else:
        model = st.text_input("Model name", value=OLLAMA_DEFAULT_MODEL)
        st.caption(
            "No models detected yet -- click 'Check connection' above. First time using "
            "Ollama? Install it from https://ollama.com, run `ollama serve`, then "
            "`ollama pull llama3.1` in a terminal."
        )

    cve_for_ai = correlate_cves(effective_version, sorted({t.service for t in targets}))
    ai_context = build_findings_context(static_findings, cve_for_ai, device)

    st.divider()
    st.markdown("**Executive summary**")
    if st.button("📝 Generate executive summary", disabled=not static_findings):
        with st.spinner(f"Asking {model}..."):
            resp = ollama_chat(
                messages=[
                    {"role": "system", "content": OLLAMA_SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": f"{ai_context}\n\nWrite a prioritized executive summary of this "
                        "audit for a CISO: overall risk posture, then the 3-5 most urgent issues "
                        "and why they matter, in plain language.",
                    },
                ],
                model=model,
                host=ollama_host,
            )
        if resp.error:
            st.error(resp.error)
        else:
            st.session_state.ai_summary = resp.text

    if st.session_state.ai_summary:
        st.markdown(st.session_state.ai_summary)

    st.divider()
    st.markdown("**Ask about these findings**")

    for turn in st.session_state.ai_chat_history:
        with st.chat_message(turn["role"]):
            st.write(turn["content"])

    question = st.chat_input("e.g. 'Which finding should I fix first?'")
    if question:
        st.session_state.ai_chat_history.append({"role": "user", "content": question})
        messages = [{"role": "system", "content": f"{OLLAMA_SYSTEM_PROMPT}\n\n{ai_context}"}]
        messages.extend(st.session_state.ai_chat_history)
        with st.spinner(f"Asking {model}..."):
            resp = ollama_chat(messages=messages, model=model, host=ollama_host)
        answer = resp.text if not resp.error else f"⚠️ {resp.error}"
        st.session_state.ai_chat_history.append({"role": "assistant", "content": answer})
        st.rerun()


# ═══════════════════════════════════════════════════════════════════════════
# TAB: EXPORT
# ═══════════════════════════════════════════════════════════════════════════
with tab_export:
    st.subheader("Export Results")

    bundle = {
        "device": device,
        "static_findings": static_findings,
        "cve_matches": correlate_cves(effective_version, sorted({t.service for t in targets})),
        "scan_results": [r.__dict__ for r in (st.session_state.scan_results or [])],
        "targets": [t.__dict__ for t in targets],
    }

    st.download_button(
        "⬇️ Download full report (JSON)",
        data=json.dumps(bundle, indent=2, default=str),
        file_name=f"fortigate_report_{device.get('hostname', 'device')}.json",
        mime="application/json",
        width='stretch',
    )

    st.download_button(
        "⬇️ Download static findings only (JSON)",
        data=json.dumps(static_findings, indent=2),
        file_name="static_findings.json",
        mime="application/json",
        width='stretch',
        disabled=not static_findings,
    )

    if st.session_state.scan_results:
        scan_csv = pd.DataFrame([r.__dict__ for r in st.session_state.scan_results]).to_csv(index=False)
        st.download_button(
            "⬇️ Download scan results (CSV)",
            data=scan_csv,
            file_name="scan_results.csv",
            mime="text/csv",
            width='stretch',
        )

    st.divider()
    st.subheader("JSON Preview")
    st.json(bundle)