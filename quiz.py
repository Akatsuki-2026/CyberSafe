"""Awareness quiz and scoring. Correct answers stay on the server."""

CATEGORIES = {
    "Phishing": "Pause before clicking. Check the sender and hover over links; never share OTPs or passwords on request.",
    "Passwords": "Use a password manager and a unique passphrase of 14+ characters for every account.",
    "Accounts": "Turn on two-factor authentication (an authenticator app is better than SMS) for email and banking first.",
    "Browsing": "Install updates promptly, avoid sensitive logins on public Wi-Fi, and download apps only from official stores.",
    "Privacy": "Share less online: tighten social media privacy settings and never post ID, OTP or card images.",
}

# (category, question, [(option, points 0-3)])
_Q = [
    ("Phishing", "You get an SMS: 'Your bank account is blocked, click this link to unblock.' What do you do?",
     [("Click quickly so the account is not lost", 0), ("Reply asking who they are", 1),
      ("Ignore it and open the bank's official app or website myself", 3), ("Forward it to friends as a warning", 1)]),
    ("Phishing", "How do you check whether a link in an email is safe?",
     [("I trust it if the email looks professional", 0), ("I hover to see the real address and check the domain", 3),
      ("I check only whether it starts with https", 1), ("I never check", 0)]),
    ("Passwords", "How do you manage your passwords?",
     [("One easy password everywhere", 0), ("A few passwords reused with small changes", 1),
      ("Unique passwords stored in a password manager", 3), ("Unique passwords written in a notes app", 2)]),
    ("Passwords", "Someone asks for your OTP 'to confirm your identity'. What is true?",
     [("Share it if they sound official", 0), ("Share it only with bank staff on a call", 0),
      ("Never share an OTP with anyone", 3), ("Share half of it", 0)]),
    ("Accounts", "Is two-factor authentication (2FA) enabled on your email account?",
     [("No, I do not know what it is", 0), ("No, it feels inconvenient", 1),
      ("Yes, with SMS codes", 2), ("Yes, with an authenticator app or security key", 3)]),
    ("Accounts", "You see a login alert from a city you have never visited. What do you do?",
     [("Nothing, it is probably a glitch", 0), ("Change the password and sign out all devices", 3),
      ("Wait to see if it happens again", 1), ("Delete the email", 0)]),
    ("Browsing", "You are on free public Wi-Fi and need to check your bank balance.",
     [("Go ahead, it is quick", 0), ("Use mobile data or wait until I am on a trusted network", 3),
      ("Use incognito mode", 1), ("Accept any certificate warning", 0)]),
    ("Browsing", "A site offers a free paid-app download from an unknown link. What do you do?",
     [("Download it, it is free", 0), ("Download it but run antivirus after", 1),
      ("Skip it and use the official app store", 3), ("Ask in a forum and follow the first answer", 0)]),
    ("Privacy", "Which of these do you post publicly on social media?",
     [("Photos of my ID, tickets or cards", 0), ("My birthday, school and location in real time", 1),
      ("Only general content with strict privacy settings", 3), ("I do not use privacy settings", 0)]),
    ("Privacy", "An app asks for contacts, location and camera access it does not need. What do you do?",
     [("Allow all to get it working", 0), ("Allow only what the app really needs, or uninstall it", 3),
      ("Allow once and forget", 1), ("Never read permission prompts", 0)]),
]
QUESTIONS = [{"id": i, "category": c, "text": t, "options": [o for o, _ in opts]}
             for i, (c, t, opts) in enumerate(_Q)]


def public_questions():
    return QUESTIONS


def score(answers):
    """answers: {question_id(str|int): option_index}. Raises ValueError if invalid."""
    if not isinstance(answers, dict):
        raise ValueError("Answers must be an object.")
    chosen = {}
    for k, v in answers.items():
        try:
            qid = int(k)
        except (TypeError, ValueError):
            raise ValueError("Invalid question id.")
        if not (0 <= qid < len(_Q)) or isinstance(v, bool) or not isinstance(v, int) \
                or not (0 <= v < len(_Q[qid][2])):
            raise ValueError("Invalid answer.")
        chosen[qid] = v
    if len(chosen) != len(_Q):
        raise ValueError("Please answer every question.")
    got = {c: 0 for c in CATEGORIES}
    best = {c: 0 for c in CATEGORIES}
    for qid, (cat, _, opts) in enumerate(_Q):
        got[cat] += opts[chosen[qid]][1]
        best[cat] += 3
    cats = {c: round(100 * got[c] / best[c]) for c in CATEGORIES}
    overall = round(100 * sum(got.values()) / sum(best.values()))
    level = "Needs attention" if overall < 45 else "Getting there" if overall < 75 else "Strong"
    weak = sorted((c for c in cats if cats[c] < 75), key=lambda c: cats[c])
    return {"overall": overall, "level": level, "categories": cats,
            "risk_areas": weak, "recommendations": [{"area": c, "tip": CATEGORIES[c]} for c in weak]}
