import re
from urllib.parse import urlparse
import cv2
from database.db import is_blacklisted, add_to_blacklist

URL_REGEX = re.compile(r"(https?://[^\s]+|www\.[^\s]+|upi://[^\s]+)", re.IGNORECASE)

SCAM_KEYWORDS = [
    "urgent", "verify", "account suspended", "kyc", "pan update", "blocked",
    "click here", "claim", "lottery", "winner", "prize", "free iphone",
    "otp", "password", "bank alert", "login now", "limited time", "refund",
    "customs", "parcel", "upi", "pin", "collect request", "crypto", "airdrop",
    "suspended", "deactivate", "unauthorized", "confirm", "reward", "offer"
]

HIGH_RISK_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".loan", ".work", ".zip")
GREY_AREA_TLDS = (".online", ".site", ".info", ".live", ".store", ".space", ".tech", ".icu", ".buzz")
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "cutt.ly")
TRUSTED_DOMAINS = ("google.com", "github.com", "microsoft.com", "apple.com", "amazon.in", "sbi.co.in", "hdfcbank.com")


def decode_qr_from_image(image_path: str) -> str:
    img = cv2.imread(image_path)
    if img is None:
        return ""
    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    return data.strip() if data else ""


def extract_urls(text: str):
    if not text:
        return []
    return URL_REGEX.findall(text)


def get_domain(url: str) -> str:
    if not url:
        return ""
    if url.lower().startswith("upi://"):
        return "upi-payment-link"
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return parsed.netloc.lower().split(":")[0]


def analyze_payload(
    payload: str,
    platform: str = "Telegram",
    is_qr: bool = False,
    is_image: bool = False,
    explicit_type: str = None
) -> dict:
    text = (payload or "").strip()
    lower_text = text.lower()
    urls = extract_urls(text)

    # 1. Input Classification
    if explicit_type:
        source_type = explicit_type
    elif is_qr:
        source_type = "QR Code (Quishing)"
    elif is_image:
        source_type = "Image / Media"
    elif "subject:" in lower_text and ("from:" in lower_text or "@" in lower_text):
        source_type = "Email"
    elif urls:
        source_type = "URL / Link"
    else:
        source_type = "Text / SMS"

    # 2. Layer 1: NLP & Social Engineering Classifier (0 - 100)
    matched_keywords = [kw for kw in SCAM_KEYWORDS if kw in lower_text]
    nlp_score = min(100.0, len(matched_keywords) * 24.0)
    if "!" in text and len(matched_keywords) >= 1:
        nlp_score = min(100.0, nlp_score + 12.0)

    # 3. Layer 2: URL & Domain Heuristics (0 - 100)
    url_score = 0.0
    flagged_domains = []
    reasons = []

    if matched_keywords:
        reasons.append(f"Social engineering keywords: {', '.join(matched_keywords[:5])}")

    for u in urls:
        dom = get_domain(u)
        flagged_domains.append(dom)

        if any(dom == td or dom.endswith("." + td) for td in TRUSTED_DOMAINS):
            url_score = max(url_score, 10.0)
            continue

        u_risk = 25.0
        if u.lower().startswith("http://"):
            u_risk += 30.0
            reasons.append(f"Unencrypted HTTP link ({dom})")
        if any(dom.endswith(tld) for tld in HIGH_RISK_TLDS):
            u_risk += 45.0
            reasons.append(f"High-risk TLD detected ({dom})")
        elif any(dom.endswith(tld) for tld in GREY_AREA_TLDS):
            u_risk += 20.0
            reasons.append(f"Unverified/low-reputation TLD ({dom})")
        if any(sh in dom for sh in SHORTENERS):
            u_risk += 35.0
            reasons.append(f"URL shortener obscures destination ({dom})")
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", dom):
            u_risk += 45.0
            reasons.append(f"Raw IP address URL ({dom})")
        if "-" in dom and any(b in dom for b in ["paypal", "sbi", "hdfc", "icici", "amazon", "bank", "verify", "login"]):
            u_risk += 35.0
            reasons.append(f"Brand impersonation / typosquatting ({dom})")
        if u.lower().startswith("upi://"):
            u_risk = max(u_risk, 75.0)
            reasons.append("Direct UPI payment QR/link trigger")

        url_score = max(url_score, min(100.0, u_risk))

    # 4. Layer 3: QR / Quishing Decoder Score (0 - 100)
    qr_score = 0.0
    if is_qr:
        qr_score = 45.0 + (45.0 if urls else 0.0)
        qr_score = min(100.0, qr_score)
        reasons.append("QR code payload analyzed for quishing")

    # 5. Layer 4: Threat Intelligence Blacklist Score (0 - 100)
    intel_score = 0.0
    for dom in flagged_domains:
        if is_blacklisted(dom):
            intel_score = 100.0
            reasons.append(f"Domain '{dom}' is in Threat Intelligence Blacklist")

    # Weighted Hybrid Risk Formula
    risk_score = round(
        (0.35 * nlp_score) +
        (0.35 * url_score) +
        (0.15 * qr_score) +
        (0.15 * intel_score),
        2
    )

    # Calibrate single-vector medium threats (like unencrypted HTTP / .online or moderate NLP) into Suspicious (30% - 70%)
    if nlp_score >= 44.0 or url_score >= 45.0 or (is_qr and not urls):
        single_signal_risk = round(max(nlp_score, url_score, qr_score) * 0.62, 2)
        risk_score = max(risk_score, single_signal_risk)

    # Escalate critical high-confidence threats into Malicious (> 70%)
    if intel_score == 100.0 or (url_score >= 85.0 and nlp_score >= 40.0) or nlp_score >= 92.0:
        risk_score = max(risk_score, 78.5)

    # 6. Final Verdict & Auto-Blacklisting
    if risk_score > 70.0:
        verdict = "Malicious"
        for dom in flagged_domains:
            if dom and not any(dom.endswith(td) for td in TRUSTED_DOMAINS):
                add_to_blacklist(dom, platform)
    elif risk_score >= 30.0:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    if not reasons:
        reasons.append("No malicious indicators detected")

    return {
        "platform": platform,
        "source_type": source_type,
        "risk_score": risk_score,
        "verdict": verdict,
        "breakdown": {
            "nlp_score": round(nlp_score, 2),
            "url_score": round(url_score, 2),
            "qr_score": round(qr_score, 2),
            "threat_intel_score": round(intel_score, 2)
        },
        "reasons": reasons
    }