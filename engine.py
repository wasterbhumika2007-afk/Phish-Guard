import requests
import socket
from urllib.parse import urlparse
import tldextract
import validators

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
