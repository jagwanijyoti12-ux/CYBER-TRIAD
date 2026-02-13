from flask import Flask, request, jsonify
from flask_cors import CORS
import re
from urllib.parse import urlparse

app = Flask(__name__)
CORS(app)

# Official Bank Senders (India Example)
official_senders = [
    "SBIINB", "HDFCBK", "ICICIB", "AXISBK", "PNBSMS", "BOBSMS", "CANBNK",
    "UNIONB", "KOTAKB", "IDFCFB",
]

official_domains = [
    "sbi.co.in", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "pnbindia.in", "bankofbaroda.in",
    "canarabank.com", "unionbankofindia.co.in",
    "kotak.com", "idfcfirstbank.com",
    "indusind.com", "yesbank.in",
    "federalbank.co.in", "rblbank.com"
]

def banking_scam_detector(message, sender):

    score = 0
    reasons = []
    msg = message.lower()

    # 1️⃣ Sender Check
    if sender.upper() not in official_senders:
        score += 3
        reasons.append("Message not from official bank sender ID")

    # 2️⃣ Banking Keywords
    banking_words = [
        "account suspended", "update kyc",
        "unauthorized transaction",
        "verify account", "reset password",
        "atm blocked"
    ]

    for word in banking_words:
        if word in msg:
            score += 2
            reasons.append(f"Suspicious keyword: '{word}'")

    # 3️⃣ Link Check
    links = re.findall(r'https?://[^\s]+|www\.[^\s]+', msg)

    if links:
        for link in links:
            if not link.startswith("http"):
                link = "http://" + link

            parsed = urlparse(link)
            domain = parsed.netloc.lower()

            if not any(real in domain for real in official_domains):
                score += 1
                reasons.append("Link not from official bank domain")

    # 4️⃣ OTP Detection
    otp_match = re.search(r"\b\d{4,6}\b", msg)

    if otp_match:
        if sender.upper() not in official_senders:
            score += 1
            reasons.append("OTP received from unknown sender")

    # 5️⃣ Urgency Words
    urgency_words = ["urgent", "immediately", "within 24 hours", "legal action"]
    for word in urgency_words:
        if word in msg:
            score += 1
            reasons.append(f"Urgency word: '{word}'")

    # Final Decision
    if score >= 8:
        result = "🚨 Highly Likely BANKING SCAM"
    elif score >= 4:
        result = "⚠ Suspicious Banking Message"
    else:
        result = "✅ Probably Genuine"

    return result, score, reasons


# 🔥 API Route
@app.route("/check", methods=["POST"])
def check_message():
    data = request.json
    message = data.get("message", "")
    sender = data.get("sender", "")

    result, score, reasons = banking_scam_detector(message, sender)

    return jsonify({
        "result": result,
        "score": score,
        "reasons": reasons
    })


if __name__ == "__main__":
    app.run(debug=True)
