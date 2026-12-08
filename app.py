import os
import sqlite3
import tempfile
from datetime import datetime, timedelta
import pandas as pd
import plotly.express as px
import streamlit as st
from detection_engine import analyze_payload, decode_qr_from_image
from database.db import init_db, log_scan, DB_PATH

st.set_page_config(
    page_title="PhishGuard AI — Multi-Platform Phishing & Scam Detection",
    page_icon="🛡️",
    layout="wide"
)

init_db()

# --- Custom Cyber Dashboard Styling ---
st.markdown("""
<style>
    .block-container { padding-top: 1.4rem; padding-bottom: 2rem; }
    div[data-testid="stMetric"] {
        background-color: #111827;
        border: 1px solid #1f2937;
        padding: 14px 18px;
        border-radius: 10px;
    }
</style>
""", unsafe_allow_html=True)

def load_database_records():
    if not os.path.exists(DB_PATH):
        return pd.DataFrame(), pd.DataFrame()
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    try:
        cols = [c[1] for c in conn.execute("PRAGMA table_info(scan_logs)").fetchall()]
        if not cols:
            scans_df = pd.DataFrame()
        else:
            sel = [c for c in ["timestamp", "platform", "username", "source_type", "payload", "risk_score", "verdict"] if c in cols]
            scans_df = pd.read_sql_query(f"SELECT {', '.join(sel)} FROM scan_logs ORDER BY id DESC", conn)
            if "payload" not in scans_df.columns:
                scans_df["payload"] = "N/A"
    except Exception:
        scans_df = pd.DataFrame()

    try:
        bl_df = pd.read_sql_query("SELECT domain, added_on, source_platform FROM threat_blacklist ORDER BY id DESC", conn)
    except Exception:
        bl_df = pd.DataFrame()
    finally:
        conn.close()
    return scans_df, bl_df

def seed_multi_channel_demo_data():
    samples = [
        ("Telegram", "Apputy_10", "Text / SMS", 0.0, "Safe", "Hey, are we meeting at college today?"),
        ("Telegram", "Apputy_10", "URL / Link", 23.6, "Safe", "https://github.com/AK-2006-AK"),
        ("WhatsApp", "Student_User", "URL / Link", 88.5, "Malicious", "http://sbi-kyc-update-alert.xyz/verify"),
        ("Instagram", "Insta_Monitor", "Text / SMS", 54.0, "Suspicious", "DM: Congrats! You won an iPhone 16 Pro, click link in bio to claim"),
        ("Email", "Mail_Gateway", "Email", 92.0, "Malicious", "From: security@paypal-verify-support.xyz | Urgent: Account suspended"),
        ("SMS", "Mobile_Shield", "Text / SMS", 78.4, "Malicious", "HDFC Bank: Your account will be blocked today. Update PAN: http://bit.ly/3xFake"),
        ("Telegram", "Apputy_10", "QR Code (Quishing)", 84.2, "Malicious", "upi://pay?pa=scammer@okicici&pn=PrizeClaim&am=5000")
    ]
    for plat, user, src, score, verd, pay in samples:
        log_scan(plat, user, src, score, verd, pay)

# --- Top Header Bar ---
h1, h2, h3 = st.columns([4, 1, 1])
with h1:
    st.title("🛡️ PhishGuard AI — Multi-Platform Phishing & Scam Detection")
    st.caption(f"6-Channel Threat Engine (Telegram • WhatsApp • Instagram • SMS • Email • QR) | Bot: `@ak_cypher_bot`")
with h2:
    st.write("")
    if st.button("🔄 Refresh Live Data", use_container_width=True):
        st.rerun()
with h3:
    st.write("")
    if st.button("⚡ Load Demo Scans", use_container_width=True):
        seed_multi_channel_demo_data()
        st.rerun()

# --- Main Navigation Tabs ---
tab_overview, tab_scanner, tab_analytics, tab_arch = st.tabs([
    "🏠 Overview & Live Feed",
    "🔍 Multi-Platform Live Scanner",
    "📊 Deep Threat Analytics & Forensics",
    "🧠 System Architecture & 4-Layer Engine"
])

scans_df, bl_df = load_database_records()

# =========================================================
# TAB 1: OVERVIEW & LIVE FEED (Your Original Charts + KPIs)
# =========================================================
with tab_overview:
    if scans_df.empty:
        st.info("No scans logged yet! Send a message/link/QR to `@ak_cypher_bot` on Telegram, use the **Live Scanner** tab, or click **⚡ Load Demo Scans** above.")
    else:
        scans_df["risk_score"] = pd.to_numeric(scans_df["risk_score"], errors="coerce").fillna(0.0)

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Total Scans", len(scans_df))
        m2.metric("🔴 Malicious (>70%)", int((scans_df["verdict"] == "Malicious").sum()))
        m3.metric("🟡 Suspicious (30–70%)", int((scans_df["verdict"] == "Suspicious").sum()))
        m4.metric("🟢 Safe (<30%)", int((scans_df["verdict"] == "Safe").sum()))
        m5.metric("⚡ Avg Risk Score", f"{round(scans_df['risk_score'].mean(), 2)}%")

        st.divider()

        c1, c2 = st.columns(2)
        with c1:
            fig_verdict = px.pie(
                scans_df,
                names="verdict",
                title="Overall Threat Verdict Distribution",
                hole=0.55,
                color="verdict",
                color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
            )
            st.plotly_chart(fig_verdict, use_container_width=True)

        with c2:
            plat_df = scans_df.groupby(["platform", "verdict"]).size().reset_index(name="count")
            fig_plat = px.bar(
                plat_df,
                x="platform",
                y="count",
                color="verdict",
                title="Detections by Platform (Telegram, WhatsApp, Instagram, SMS, Email)",
                barmode="group",
                color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
            )
            st.plotly_chart(fig_plat, use_container_width=True)

        st.subheader("Recent Scan History")
        show_cols = [c for c in ["timestamp", "platform", "username", "source_type", "payload", "risk_score", "verdict"] if c in scans_df.columns]
        st.dataframe(scans_df[show_cols].head(25), use_container_width=True)

# =========================================================
# TAB 2: MULTI-PLATFORM LIVE SCANNER (All 6 Channels)
# =========================================================
with tab_scanner:
    st.subheader("Scan Any Message, URL, Email, or QR Code Across 6 Channels")
    s_qr, s_msg, s_email = st.tabs([
        "📷 QR Code (Quishing) & Image",
        "💬 WhatsApp / Instagram / SMS / Telegram / URL",
        "📧 Email Phishing Analyzer"
    ])

    with s_qr:
        qr_plat = st.selectbox("Select Source Channel", ["Telegram", "WhatsApp", "Instagram", "Web Dashboard"], key="qr_channel")
        up_img = st.file_uploader("Upload QR Code or Suspicious Screenshot", type=["png", "jpg", "jpeg", "webp"])
        qr_cap = st.text_input("Optional Caption / Accompanying Text")
        if st.button("Scan QR / Image Payload", type="primary"):
            if up_img is not None:
                with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tmp:
                    tmp.write(up_img.read())
                    tmp_path = tmp.name
                try:
                    decoded_qr = decode_qr_from_image(tmp_path)
                    if decoded_qr:
                        res = analyze_payload(f"{decoded_qr} {qr_cap}".strip(), platform=qr_plat, is_qr=True, is_image=True)
                        log_scan(qr_plat, "Dashboard_Admin", "QR Code (Quishing)", res["risk_score"], res["verdict"], decoded_qr)
                        st.success(f"Decoded QR Payload: `{decoded_qr}`")
                    else:
                        res = analyze_payload(qr_cap, platform=qr_plat, is_qr=False, is_image=True)
                        log_scan(qr_plat, "Dashboard_Admin", "Image / Media", res["risk_score"], res["verdict"], qr_cap or "[Image Media]")
                        st.info("No QR code found — analyzed as Image / Media.")
                    st.metric("Verdict", f"{res['source_type']} — {res['verdict']}", f"Risk: {res['risk_score']}%")
                    st.json(res)
                finally:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
            else:
                st.warning("Please upload an image first.")

    with s_msg:
        mc1, mc2 = st.columns(2)
        with mc1:
            ch_select = st.selectbox("Channel", ["WhatsApp", "Instagram", "SMS", "Telegram", "Web Dashboard"])
        with mc2:
            mode_select = st.selectbox("Input Classification", ["Auto-Detect (URL / Text)", "URL / Link", "Text / SMS"])
        msg_input = st.text_area("Paste Message, DM, SMS, or URL", placeholder="e.g., http://verify-login-bonus.xyz/claim")
        if st.button("Analyze Message / Link", type="primary"):
            if msg_input.strip():
                exp_type = None if mode_select.startswith("Auto") else mode_select
                res = analyze_payload(msg_input, platform=ch_select, explicit_type=exp_type)
                log_scan(ch_select, "Dashboard_Admin", res["source_type"], res["risk_score"], res["verdict"], msg_input)
                st.metric("Classification & Verdict", f"{res['source_type']} — {res['verdict']}", f"Risk: {res['risk_score']}%")
                st.json(res)
            else:
                st.warning("Enter text or a URL first.")

    with s_email:
        email_input = st.text_area(
            "Paste Email Headers & Body",
            height=150,
            placeholder="From: PayPal Security <alert@paypal-verify-support.xyz>\nSubject: Urgent Account Verification\n\nClick http://verify-login-bonus.xyz/claim"
        )
        if st.button("Scan Email", type="primary"):
            if email_input.strip():
                res = analyze_payload(email_input, platform="Email", explicit_type="Email")
                log_scan("Email", "Dashboard_Admin", "Email", res["risk_score"], res["verdict"], email_input)
                st.metric("Email Verdict", f"{res['source_type']} — {res['verdict']}", f"Risk: {res['risk_score']}%")
                st.json(res)
            else:
                st.warning("Paste email text first.")

# =========================================================
# TAB 3: DEEP THREAT ANALYTICS & FORENSICS
# =========================================================
with tab_analytics:
    if scans_df.empty:
        st.warning("No records available for deep analytics yet.")
    else:
        scans_df["risk_score"] = pd.to_numeric(scans_df["risk_score"], errors="coerce").fillna(0.0)
        scans_df["timestamp_dt"] = pd.to_datetime(scans_df["timestamp"], errors="coerce")

        f1, f2, f3 = st.columns(3)
        f_plat = f1.selectbox("Filter by Platform", ["All"] + sorted(scans_df["platform"].dropna().unique().tolist()))
        f_src = f2.selectbox("Filter by Input Vector", ["All"] + sorted(scans_df["source_type"].dropna().unique().tolist()))
        f_verd = f3.selectbox("Filter by Verdict", ["All"] + sorted(scans_df["verdict"].dropna().unique().tolist()))

        filt = scans_df.copy()
        if f_plat != "All":
            filt = filt[filt["platform"] == f_plat]
        if f_src != "All":
            filt = filt[filt["source_type"] == f_src]
        if f_verd != "All":
            filt = filt[filt["verdict"] == f_verd]

        ac1, ac2 = st.columns(2)
        with ac1:
            src_grp = filt.groupby(["source_type", "verdict"]).size().reset_index(name="count")
            fig_src = px.bar(
                src_grp, x="source_type", y="count", color="verdict", barmode="stack",
                title="Attack Vectors (QR Quishing, URL, Email, Image, Text/SMS)",
                color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
            )
            st.plotly_chart(fig_src, use_container_width=True)

        with ac2:
            t_df = filt.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")
            if not t_df.empty:
                fig_time = px.scatter(
                    t_df, x="timestamp_dt", y="risk_score", color="verdict",
                    hover_data=["platform", "source_type", "username"],
                    title="Threat Risk Score Timeline",
                    color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
                )
                fig_time.add_hline(y=70, line_dash="dash", line_color="#ef4444")
                st.plotly_chart(fig_time, use_container_width=True)

        st.subheader("🕵️ Forensic Payload Log & CSV Export")
        st.download_button(
            "⬇️ Export Forensic Report (CSV)",
            data=filt.to_csv(index=False).encode("utf-8"),
            file_name="phishguard_forensic_report.csv",
            mime="text/csv"
        )
        show_cols = [c for c in ["timestamp", "platform", "username", "source_type", "payload", "risk_score", "verdict"] if c in filt.columns]
        st.dataframe(filt[show_cols], use_container_width=True)

        if not bl_df.empty:
            st.subheader("🚫 Threat Intelligence Auto-Blacklist (> 70% Malicious Domains)")
            st.dataframe(bl_df, use_container_width=True)

# =========================================================
# TAB 4: PROJECT ARCHITECTURE & SCORING FORMULA
# =========================================================
with tab_arch:
    st.subheader("PhishGuard AI — Multi-Layer Hybrid Detection Architecture")
    st.latex(r"\text{Risk Score} = 0.35\,\text{NLP} + 0.35\,\text{URL} + 0.15\,\text{QR} + 0.15\,\text{Threat Intel}")

    arch_col1, arch_col2 = st.columns(2)
    with arch_col1:
        st.markdown("""
        * **Layer 1 — NLP & Social Engineering Engine (35%):** Detects urgency triggers, credential harvesting patterns, OTP/KYC scam lures, and brand impersonation.
        * **Layer 2 — URL & Domain Heuristics (35%):** Inspects suspicious TLDs (`.xyz`, `.top`, `.tk`), IP-based URLs, typosquatting, and shortened links.
        * **Layer 3 — QR / Quishing Decoder (15%):** Extracts hidden URLs and malicious UPI payment strings embedded inside QR images.
        * **Layer 4 — Threat Intelligence Blacklist (15%):** Cross-checks domains against `threat_blacklist` in SQLite and auto-bans domains scoring `> 70%`.
        """)
    with arch_col2:
        weights_df = pd.DataFrame({
            "Detection Layer": ["NLP Classifier (35%)", "URL Heuristics (35%)", "QR Quishing (15%)", "Threat Intel (15%)"],
            "Weight": [35, 35, 15, 15]
        })
        st.plotly_chart(px.pie(weights_df, names="Detection Layer", values="Weight", hole=0.45, title="Hybrid Scoring Weight Allocation"), use_container_width=True)