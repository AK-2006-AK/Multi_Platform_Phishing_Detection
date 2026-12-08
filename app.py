import os
import tempfile
import pandas as pd
import plotly.express as px
import streamlit as st
from detection_engine import analyze_payload, decode_qr_from_image
from database.db import log_scan, fetch_recent_scans, fetch_blacklist, DB_PATH

st.set_page_config(page_title="PhishGuard AI — Scam & Phishing Detection", page_icon="🛡️", layout="wide")

col_title, col_refresh = st.columns([4, 1])
with col_title:
    st.title("🛡️ PhishGuard AI — Multi-Platform Phishing & Scam Detection System")
    st.caption(f"Connected DB: `{os.path.abspath(DB_PATH)}` | Live Sync with `@ak_cypher_bot`")
with col_refresh:
    st.write("")
    if st.button("🔄 Refresh Logs", use_container_width=True):
        st.rerun()

st.subheader("🔍 Multi-Platform Live Threat Scanner")
tab_qr, tab_msg, tab_email = st.tabs([
    "📷 QR Code (Quishing) & Image Scanner",
    "💬 WhatsApp / Instagram / SMS / URL Scanner",
    "📧 Email Phishing & Header Analyzer"
])

with tab_qr:
    qr_platform = st.selectbox("Source Platform", ["Telegram", "WhatsApp", "Instagram", "Web Dashboard"], key="qr_plat")
    uploaded_img = st.file_uploader("Upload QR Code or Suspicious Image", type=["png", "jpg", "jpeg", "webp"])
    qr_caption = st.text_input("Optional Message / Caption with Image")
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
            st.warning("Please upload an image first.")

with tab_msg:
    col1, col2 = st.columns(2)
    with col1:
        msg_platform = st.selectbox("Select Channel", ["WhatsApp", "Instagram", "SMS", "Telegram", "Web Dashboard"])
    with col2:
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
            st.warning("Enter a message or URL to scan.")

with tab_email:
    raw_email = st.text_area(
        "Paste Raw Email Headers + Body (or .eml content)",
        height=160,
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

st.divider()

scans = fetch_recent_scans(100)
if scans:
    df = pd.DataFrame(scans)
    c1, c2, c3 = st.columns(3)
    with c1:
        fig_verdict = px.pie(df, names="verdict", title="Verdict Distribution", hole=0.5,
                             color="verdict", color_discrete_map={"Safe": "#10b981", "Suspicious": "#f59e0b", "Malicious": "#ef4444"})
        st.plotly_chart(fig_verdict, use_container_width=True)
    with c2:
        src_counts = df["source_type"].value_counts().reset_index()
        src_counts.columns = ["source_type", "count"]
        fig_source = px.bar(src_counts, x="source_type", y="count", title="Classification by Source Type", color="source_type")
        st.plotly_chart(fig_source, use_container_width=True)
    with c3:
        plat_counts = df["platform"].value_counts().reset_index()
        plat_counts.columns = ["platform", "count"]
        fig_plat = px.bar(plat_counts, x="platform", y="count", title="Scans by Platform", color="platform")
        st.plotly_chart(fig_plat, use_container_width=True)

    st.subheader("📋 Recent Scan History")
    st.dataframe(df[["timestamp", "platform", "username", "source_type", "payload", "risk_score", "verdict"]], use_container_width=True)
else:
    st.info("No scans logged yet. Send a QR code, link, email, or message via Telegram or the scanner above!")

bl = fetch_blacklist()
if bl:
    st.subheader("🚫 Auto-Blacklisted Malicious Domains (> 70% Risk)")
    st.dataframe(pd.DataFrame(bl), use_container_width=True)
    