import os
import sqlite3
import tempfile
import pandas as pd
import plotly.express as px
import streamlit as st
from detection_engine import analyze_payload, decode_qr_from_image
from database.db import log_scan, DB_PATH

st.set_page_config(page_title="PhishGuard AI — Threat Detection & Analytics", page_icon="🛡️", layout="wide")

def load_all_data():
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

col_title, col_refresh = st.columns([4, 1])
with col_title:
    st.title("🛡️ PhishGuard AI — Multi-Platform Phishing & Scam Detection")
    st.caption(f"Live Sync with `@ak_cypher_bot` | DB: `{DB_PATH}`")
with col_refresh:
    st.write("")
    if st.button("🔄 Refresh Data", use_container_width=True):
        st.rerun()

main_scanner_tab, main_analytics_tab = st.tabs([
    "🔍 Live Multi-Platform Scanner",
    "📊 Deep Threat Intelligence & Analytics"
])

# ==========================================
# TAB 1: LIVE SCANNER
# ==========================================
with main_scanner_tab:
    tab_qr, tab_msg, tab_email = st.tabs([
        "📷 QR Code (Quishing) & Image",
        "💬 WhatsApp / Instagram / SMS / URL",
        "📧 Email Header & Body Analyzer"
    ])

    with tab_qr:
        qr_platform = st.selectbox("Source Platform", ["Telegram", "WhatsApp", "Instagram", "Web Dashboard"], key="qr_plat")
        uploaded_img = st.file_uploader("Upload QR Code or Image", type=["png", "jpg", "jpeg", "webp"])
        qr_caption = st.text_input("Optional Message / Caption")
        if st.button("Scan QR / Image", type="primary"):
            if uploaded_img is not None:
                with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tmp:
                    tmp.write(uploaded_img.read())
                    tmp_path = tmp.name
                try:
                    qr_data = decode_qr_from_image(tmp_path)
                    if qr_data:
                        res = analyze_payload(payload=f"{qr_data} {qr_caption}".strip(), platform=qr_platform, is_qr=True, is_image=True)
                        log_scan(qr_platform, "Dashboard_Admin", "QR Code (Quishing)", res["risk_score"], res["verdict"], qr_data)
                        st.success(f"Decoded QR Payload: `{qr_data}`")
                    else:
                        res = analyze_payload(payload=qr_caption, platform=qr_platform, is_qr=False, is_image=True)
                        log_scan(qr_platform, "Dashboard_Admin", "Image / Media", res["risk_score"], res["verdict"], qr_caption or "[Image]")
                        st.info("No QR code detected — classified as Image / Media.")
                    st.json(res)
                finally:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
            else:
                st.warning("Upload an image first.")

    with tab_msg:
        c1, c2 = st.columns(2)
        with c1:
            msg_platform = st.selectbox("Select Channel", ["WhatsApp", "Instagram", "SMS", "Telegram", "Web Dashboard"])
        with c2:
            override_type = st.selectbox("Classification Mode", ["Auto-Detect (URL / Text)", "URL / Link", "Text / SMS"])
        msg_text = st.text_area("Paste Message, DM, SMS, or URL", placeholder="e.g., http://verify-login-bonus.xyz/claim")
        if st.button("Analyze Message / URL", type="primary"):
            if msg_text.strip():
                explicit = None if override_type.startswith("Auto") else override_type
                res = analyze_payload(payload=msg_text, platform=msg_platform, explicit_type=explicit)
                log_scan(msg_platform, "Dashboard_Admin", res["source_type"], res["risk_score"], res["verdict"], msg_text)
                st.metric("Classification & Verdict", f"{res['source_type']} — {res['verdict']}", f"Risk Score: {res['risk_score']}%")
                st.json(res)
            else:
                st.warning("Enter a message or URL first.")

    with tab_email:
        raw_email = st.text_area(
            "Paste Raw Email Headers + Body",
            height=150,
            placeholder="From: PayPal Security <alert@paypal-verify-support.xyz>\nSubject: Urgent Account Verification\n\nClick http://verify-login-bonus.xyz/claim"
        )
        if st.button("Scan Email Payload", type="primary"):
            if raw_email.strip():
                res = analyze_payload(payload=raw_email, platform="Email", explicit_type="Email")
                log_scan("Email", "Dashboard_Admin", "Email", res["risk_score"], res["verdict"], raw_email)
                st.metric("Email Verdict", f"{res['source_type']} — {res['verdict']}", f"Risk Score: {res['risk_score']}%")
                st.json(res)
            else:
                st.warning("Paste email content first.")

# ==========================================
# TAB 2: DEEP THREAT INTELLIGENCE & ANALYTICS
# ==========================================
with main_analytics_tab:
    scans_df, bl_df = load_all_data()
    if scans_df.empty:
        st.info("No scan logs yet. Send a QR code, URL, email, or message via Telegram or the Live Scanner tab!")
    else:
        scans_df["risk_score"] = pd.to_numeric(scans_df["risk_score"], errors="coerce").fillna(0.0)
        scans_df["timestamp_dt"] = pd.to_datetime(scans_df["timestamp"], errors="coerce")

        # Filters Row
        f1, f2, f3 = st.columns(3)
        sel_plat = f1.selectbox("Filter Platform", ["All"] + sorted(scans_df["platform"].dropna().unique().tolist()))
        sel_src = f2.selectbox("Filter Source Type", ["All"] + sorted(scans_df["source_type"].dropna().unique().tolist()))
        sel_verd = f3.selectbox("Filter Verdict", ["All"] + sorted(scans_df["verdict"].dropna().unique().tolist()))

        filtered = scans_df.copy()
        if sel_plat != "All":
            filtered = filtered[filtered["platform"] == sel_plat]
        if sel_src != "All":
            filtered = filtered[filtered["source_type"] == sel_src]
        if sel_verd != "All":
            filtered = filtered[filtered["verdict"] == sel_verd]

        # KPI Row
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Total Scans", len(filtered))
        k2.metric("🔴 Malicious (>70%)", int((filtered["verdict"] == "Malicious").sum()))
        k3.metric("🟡 Suspicious (30-70%)", int((filtered["verdict"] == "Suspicious").sum()))
        k4.metric("🟢 Safe (<30%)", int((filtered["verdict"] == "Safe").sum()))
        k5.metric("⚡ Avg Risk Score", f"{round(filtered['risk_score'].mean(), 2) if len(filtered) else 0.0}%")

        st.divider()

        # Charts Row 1
        ch1, ch2, ch3 = st.columns(3)
        with ch1:
            fig_v = px.pie(
                filtered, names="verdict", title="Verdict Ratio", hole=0.5,
                color="verdict", color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
            )
            st.plotly_chart(fig_v, use_container_width=True)
        with ch2:
            src_grp = filtered.groupby(["source_type", "verdict"]).size().reset_index(name="count")
            fig_s = px.bar(
                src_grp, x="source_type", y="count", color="verdict", barmode="stack",
                title="Scans by Input Classification",
                color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
            )
            st.plotly_chart(fig_s, use_container_width=True)
        with ch3:
            plat_grp = filtered.groupby(["platform", "verdict"]).size().reset_index(name="count")
            fig_p = px.bar(
                plat_grp, x="platform", y="count", color="verdict", barmode="group",
                title="Scans by Platform",
                color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
            )
            st.plotly_chart(fig_p, use_container_width=True)

        # Charts Row 2: Timeline + Hybrid Weights
        t1, t2 = st.columns([2, 1])
        with t1:
            t_df = filtered.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")
            if not t_df.empty:
                fig_t = px.scatter(
                    t_df, x="timestamp_dt", y="risk_score", color="verdict",
                    hover_data=["platform", "source_type", "username"],
                    title="Real-Time Risk Timeline",
                    color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"}
                )
                fig_t.add_hline(y=70, line_dash="dash", line_color="#ef4444")
                st.plotly_chart(fig_t, use_container_width=True)
        with t2:
            weights = pd.DataFrame({
                "Layer": ["NLP Model", "URL Heuristics", "QR Quishing", "Threat Intel"],
                "Weight (%)": [35, 35, 15, 15]
            })
            st.plotly_chart(px.bar(weights, x="Layer", y="Weight (%)", title="4-Layer Scoring Formula", color="Layer"), use_container_width=True)

        # Forensic Table + CSV Export
        st.subheader("🕵️ Full Forensic Scan Log")
        st.download_button(
            "⬇️ Download Forensic CSV Report",
            data=filtered.to_csv(index=False).encode("utf-8"),
            file_name="phishguard_report.csv",
            mime="text/csv"
        )
        show_cols = [c for c in ["timestamp", "platform", "username", "source_type", "payload", "risk_score", "verdict"] if c in filtered.columns]
        st.dataframe(filtered[show_cols], use_container_width=True)

        if not bl_df.empty:
            st.subheader("🚫 Auto-Blacklisted Malicious Domains (> 70% Risk)")
            st.dataframe(bl_df, use_container_width=True)