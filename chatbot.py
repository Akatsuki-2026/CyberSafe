"""Small retrieval chatbot over a vetted cybersecurity knowledge base.
Answers are curated, so the bot cannot invent advice."""
import re

KB = [
    ("phishing", {"phishing", "phish", "scam", "fake", "email", "sms", "link"},
     "Phishing tricks you into sharing secrets. Check the sender address, hover over links, distrust urgency, and open your bank or account site yourself instead of using the message's link."),
    ("passwords", {"password", "passwords", "passphrase", "manager", "strong"},
     "Use a unique passphrase of 14+ characters for every account and store them in a password manager. Never reuse your email password anywhere else."),
    ("2fa", {"2fa", "two", "factor", "authenticator", "otp", "mfa"},
     "Two-factor authentication adds a second proof beyond your password. Prefer an authenticator app or security key over SMS, and never tell anyone your OTP."),
    ("browsing", {"browsing", "wifi", "wi-fi", "public", "https", "browser", "download"},
     "Keep your browser and OS updated, avoid banking on public Wi-Fi, download only from official stores, and treat certificate warnings as a stop sign."),
    ("fake_sites", {"website", "websites", "url", "domain", "shopping", "shop", "lookalike"},
     "Fake sites copy real ones. Check the exact domain spelling, be wary of deals that are too good, and type the address yourself or use a bookmark."),
    ("data_theft", {"hacked", "breach", "stolen", "theft", "compromised", "leak"},
     "If an account is compromised: change its password, sign out other devices, enable 2FA, change reused passwords elsewhere, and tell your bank if money is involved."),
    ("fraud", {"fraud", "upi", "payment", "bank", "cybercrime", "report"},
     "For online financial fraud, contact your bank immediately and report it at cybercrime.gov.in or by calling 1930 in India. Keep screenshots as evidence."),
    ("privacy", {"privacy", "social", "media", "personal", "information", "permissions"},
     "Share less: set social profiles to private, avoid posting ID or tickets, and give apps only the permissions they truly need."),
]
FALLBACK = ("I can help with phishing, passwords, 2FA, safe browsing, fake websites, "
            "account hacks, online fraud and privacy. Try asking one of those.")


def answer(message):
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Type a question first.")
    if len(message) > 500:
        raise ValueError("Question is too long. Limit is 500 characters.")
    words = set(re.findall(r"[a-z0-9\-]+", message.lower()))
    best, best_hits = None, 0
    for _, keys, text in KB:
        hits = len(words & keys)
        if hits > best_hits:
            best, best_hits = text, hits
    return {"answer": best or FALLBACK, "matched": best is not None}
