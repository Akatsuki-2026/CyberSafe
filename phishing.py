"""Explainable phishing indicator scoring.

This is a transparent logistic model with hand-set weights, not a trained
classifier. Every signal that fires is returned to the user with a plain
explanation, so the result teaches rather than just labels. URLs are only
parsed as text and are never fetched (no SSRF, no malware contact).
"""
import math
import re
from urllib.parse import urlparse

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
SUSPICIOUS_TLDS = {"zip", "xyz", "top", "click", "tk", "ml", "gq", "cf", "work", "support"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
BRANDS = {
    "paypal": ["paypal.com"], "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"], "icici": ["icicibank.com"],
    "amazon": ["amazon.in", "amazon.com"], "google": ["google.com"],
    "microsoft": ["microsoft.com"], "apple": ["apple.com"],
    "netflix": ["netflix.com"], "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
}
URGENCY = re.compile(r"\b(urgent|immediately|within 24 hours|act now|last warning|final notice|expires? today)\b", re.I)
CREDENTIALS = re.compile(r"\b(password|otp|pin|cvv|card number|verify your account|login details|aadhaar)\b", re.I)
THREAT = re.compile(r"\b(suspended|blocked|locked|closed|unauthori[sz]ed|legal action)\b", re.I)
LURE = re.compile(r"\b(lottery|prize|winner|refund|reward|free gift|claim now)\b", re.I)
GENERIC = re.compile(r"\b(dear (customer|user|member)|valued customer)\b", re.I)

# name: (weight, explanation)
SIGNALS = {
    "ip_host": (3.0, "The link uses a raw IP address instead of a website name."),
    "at_symbol": (2.0, "The link contains '@', which can hide the real destination."),
    "punycode": (2.0, "The link uses look-alike (punycode) characters."),
    "no_https": (0.8, "The link does not use HTTPS."),
    "suspicious_tld": (1.5, "The link ends in a domain extension often abused in scams."),
    "shortener": (1.2, "A link shortener hides where the link really goes."),
    "brand_impersonation": (3.0, "The link names a well-known brand but is not that brand's real domain."),
    "many_subdomains": (1.2, "The link has an unusually long chain of subdomains."),
    "long_url": (0.5, "The link is unusually long."),
    "hyphens": (1.0, "The domain has many hyphens, common in fake lookalike sites."),
    "urgency": (1.5, "The message pressures you to act immediately."),
    "credential_request": (2.0, "The message asks for passwords, OTPs, PINs or card details."),
    "threat": (1.5, "The message threatens account suspension or loss."),
    "lure": (1.5, "The message offers a prize, refund or reward."),
    "generic_greeting": (0.6, "The greeting is generic instead of using your name."),
}
BIAS = -3.0
DISCLAIMER = ("This result is an indication, not a guarantee. A low score does not prove "
              "content is safe, and a high score does not prove it is malicious. "
              "When unsure, contact the sender through an official channel.")


def clean_text(text):
    """Validate and normalise untrusted input."""
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text).strip()
    if not text:
        raise ValueError("Paste a message, email or link to analyse.")
    if len(text) > 5000:
        raise ValueError("Text is too long. Limit is 5000 characters.")
    return text


def _url_signals(url):
    found = set()
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    if not host:
        return found
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        found.add("ip_host")
    if "@" in parsed.netloc:
        found.add("at_symbol")
    if "xn--" in host:
        found.add("punycode")
    if parsed.scheme == "http" and url.lower().startswith("http://"):
        found.add("no_https")
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        found.add("suspicious_tld")
    if host in SHORTENERS:
        found.add("shortener")
    if host.count(".") >= 4:
        found.add("many_subdomains")
    if len(url) > 100:
        found.add("long_url")
    if host.count("-") >= 2:
        found.add("hyphens")
    tokens = re.split(r"[^a-z0-9]+", host)
    for brand, legit in BRANDS.items():
        named = brand in tokens or (len(brand) >= 5 and brand in host)
        official = any(host == d or host.endswith("." + d) for d in legit)
        if named and not official:
            found.add("brand_impersonation")
    return found


def analyze(text):
    text = clean_text(text)
    urls = URL_RE.findall(text)[:10]
    fired = set()
    for u in urls:
        fired |= _url_signals(u.rstrip(".,);"))
    for name, rx in (("urgency", URGENCY), ("credential_request", CREDENTIALS),
                     ("threat", THREAT), ("lure", LURE), ("generic_greeting", GENERIC)):
        if rx.search(text):
            fired.add(name)
    raw = BIAS + sum(SIGNALS[s][0] for s in fired)
    prob = 1 / (1 + math.exp(-raw))
    level = "low" if prob < 0.35 else "medium" if prob < 0.7 else "high"
    return {
        "score": round(prob * 100),
        "level": level,
        "urls_found": urls,
        "signals": [{"id": s, "weight": SIGNALS[s][0], "why": SIGNALS[s][1]}
                    for s in sorted(fired, key=lambda s: -SIGNALS[s][0])],
        "disclaimer": DISCLAIMER,
    }
