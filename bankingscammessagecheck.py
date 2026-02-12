import re
from urllib.parse import urlparse

# Official Bank Senders (Example – India)
official_senders = [
    "SBIINB", "HDFCBK", "ICICIB", "AXISBK", "PNBSMS", "BOBSMS", "CANBNK",
    "UNIONB", "KOTAKB", "IDFCFB"
]

official_domains = [
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "pnbindia.in",
    "bankofbaroda.in",
    "canarabank.com",
    "unionbankofindia.co.in",
    "kotak.com",
    "idfcfirstbank.com",
    "indusind.com",
    "yesbank.in",
    "federalbank.co.in",
    "rblbank.com"
]

def banking_scam_detector(message, sender):

    score = 0
    reasons = []
    msg = message.lower()

    print("\n--- Source Analysis ---")

    # 📱 1️⃣ Check Sender ID
    if sender.upper() not in official_senders:
        score += 3
        reasons.append("Message not from official bank sender ID")
        print("⚠ Sender not recognized as official bank:", sender)
    else:
        print("✅ Official Bank Sender:", sender)

    # 🏦 Banking Keywords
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

    # 🔗 2️⃣ Extract & Check Link Source
    links = re.findall(r'https?://[^\s]+|www\.[^\s]+', msg)

    if links:
        for link in links:
            if not link.startswith("http"):
                link = "http://" + link

            parsed = urlparse(link)
            domain = parsed.netloc.lower()

            print("\n🌐 Link Found:", link)
            print("Domain Source:", domain)

            if not any(real in domain for real in official_domains):
                score += 3
                reasons.append("Link not from official bank domain")
                print("⚠ Link domain not official bank")
            else:
                print("✅ Official Bank Domain")

    # 🔢 3️⃣ OTP Detection
    otp_match = re.search(r"\b\d{4,6}\b", msg)

    if otp_match:
        otp = otp_match.group()
        print("\n🔢 OTP Found:", otp)

        if sender.upper() not in official_senders:
            score += 3
            reasons.append("OTP received from unknown sender")
            print("⚠ OTP source suspicious")
        else:
            print("✅ OTP from official sender")

    # ⚠ Urgency Words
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


# 🔍 Run Program
sender = input("Enter Sender ID (e.g., SBIINB): ")
message = input("Enter Message: ")

result, score, reasons = banking_scam_detector(message, sender)

print("\n--- Final Result ---")
print("Result:", result)
print("Risk Score:", score)
print("Reasons:")
for r in reasons:
    print("-", r)
