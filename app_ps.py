import streamlit as st
import re
from urllib.parse import urlparse

st.set_page_config(page_title="Phishing Scanner", layout="centered")

st.title("🛡️ Phishing URL Scanner")
st.write("Enter a URL below to check if it's suspicious.")

# Popular domains
popular_sites = [
    "amazon.com", "google.com", "facebook.com",
    "paypal.com", "microsoft.com", "apple.com"
]

def normalize_domain(domain):
    domain = domain.lower()
    domain = domain.replace("0", "o").replace("1", "l").replace("@", "a")
    return domain

def check_phishing(url):
    score = 0
    reasons = []

    if not url.startswith("https"):
        score += 1
        reasons.append("Not using HTTPS")

    if re.search(r"\d+\.\d+\.\d+\.\d+", url):
        score += 2
        reasons.append("Contains IP address")

    if "@" in url or "-" in url:
        score += 1
        reasons.append("Suspicious characters")

    if len(url) > 75:
        score += 1
        reasons.append("Very long URL")

    parsed = urlparse(url if "://" in url else "http://" + url)
    domain = parsed.netloc
    norm_domain = normalize_domain(domain)

    for site in popular_sites:
        if normalize_domain(site) == norm_domain and site != domain.lower():
            score += 3
            reasons.append(f"Looks like fake version of {site}")

    if score >= 4:
        risk = "🚨 High Risk"
    elif score >= 2:
        risk = "⚠️ Suspicious"
    else:
        risk = "✅ Likely Safe"

    return risk, reasons, score


# 🔗 URL input
url = st.text_input("🔗 Website URL", placeholder="https://example.com")

# 🔍 Scan button
if st.button("Scan URL"):
    if url.strip() == "":
        st.warning("Please enter a URL.")
    else:
        risk, reasons, score = check_phishing(url)

        st.subheader("Result")
        st.write(risk)
        st.progress(min(score, 5) / 5)

        if reasons:
            st.markdown("**Reasons:**")
            for r in reasons:
                st.write("•", r)
