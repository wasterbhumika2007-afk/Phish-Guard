import streamlit as st
import requests
import socket
from urllib.parse import urlparse
import tldextract
import validators
import re

# --- SECURITY ENGINE LOGIC ---
def check_link_safety(url):
    if not validators.url(url):
        return "INVALID", "Kripya ek valid URL enter karein (e.g., https://example.com)"

    try:
        response = requests.head(url, allow_redirects=True, timeout=5)
        asli_url = response.url
    except Exception:
        asli_url = url

    parsed_url = urlparse(asli_url)
    domain_info = tldextract.extract(asli_url)
    domain = f"{domain_info.domain}.{domain_info.suffix}"

    suspicious_keywords = ['login', 'verify', 'kyc', 'free-gift', 'update-password', 'paytm', 'sbi-net']
    for keyword in suspicious_keywords:
        if keyword in domain.lower():
            if domain_info.domain not in ['amazon', 'google', 'microsoft', 'netflix']:
                return "DANGER", f"Suspicious Fraud Patterns detected in domain name: '{domain}'"

    scam_blacklist = [
        "secure-banking-login.com",
        "bluedart-tracking-verification.in",
        "electricity-bill-pay.net",
        "free-netflix-premium.xyz"
    ]
    if domain in scam_blacklist:
        return "CRITICAL", f"This domain is flagged in our active phishing database!"

    try:
        socket.gethostbyname(domain)
    except socket.gaierror:
        return "SUSPICIOUS", "This website has no registered server (Ghost/Fake Domain)."

    return "SAFE", f"No immediate threat found. Safe redirect to: {asli_url}"


# --- STREAMLIT UI CODE ---
st.set_page_config(page_title="Phish-Guard SMS Link Analyzer", page_icon="🛡️", layout="centered")

st.title("🛡️ Phish-Guard: AI & Link Safety Analyzer")
st.write("Cyber frauds aur phishing links se bachein. Apna SMS ya Suspect Link niche paste karein:")

tab1, tab2 = st.tabs(["🔗 Analyze Direct Link", "💬 Scan Full SMS Text"])

with tab1:
    user_url = st.text_input("Yahan URL paste karein:", placeholder="https://example-scam-link.com")
    if st.button("Check Link Safety"):
        if user_url:
            with st.spinner('Analyzing link structure...'):
                status, message = check_link_safety(user_url)
                if status == "SAFE":
                    st.success(f"✅ {message}")
                elif status in ["DANGER", "CRITICAL"]:
                    st.error(f"🚨 {status}: {message}")
                else:
                    st.warning(f"⚠️ {status}: {message}")
        else:
            st.info("Kripya pehle ek link enter karein.")

with tab2:
    user_sms = st.text_area("Pura SMS content yahan paste karein:", placeholder="Dear Customer, click here to pay: http://bit.ly")
    if st.button("Scan SMS for Threat"):
        if user_sms:
            urls = re.findall(r'(https?://[^\s]+)', user_sms)
            if not urls:
                st.info("Is SMS me koi hyperlink/web link nahi mila. Yeh normal text lag raha hai.")
            else:
                st.write(f"🔍 SMS me **{len(urls)} link(s)** mile hain. Unka scan result:")
                for url in urls:
                    st.markdown(f"**Scanning Link:** `{url}`")
                    status, message = check_link_safety(url)
                    if status == "SAFE":
                        st.success(f"✅ {message}")
                    elif status in ["DANGER", "CRITICAL"]:
                        st.error(f"🚨 {status}: {message}")
                    else:
                        st.warning(f"⚠️ {status}: {message}")
        else:
            st.info("Kripya scan karne ke liye text enter karein.")

st.markdown("---")
st.caption("Phish-Guard Mini-Project v1.0 • Built for Cybersecurity Awareness")
