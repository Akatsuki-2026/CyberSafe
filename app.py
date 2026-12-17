"""Flask application factory with CSRF, rate limiting, secure sessions and headers."""
import hmac
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta

from flask import Flask, jsonify, request, send_from_directory, session

from . import chatbot, phishing, quiz

log = logging.getLogger("cybersafe")


def create_app(config=None):
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    secret = os.environ.get("SECRET_KEY")
    if not secret:
        secret = secrets.token_hex(32)
        log.warning("SECRET_KEY not set; using a random key (sessions reset on restart).")
    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=16 * 1024,
        RATE_LIMIT=int(os.environ.get("RATE_LIMIT", "30")),
        RATE_WINDOW=int(os.environ.get("RATE_WINDOW", "60")),
    )
    if config:
        app.config.update(config)
    hits = defaultdict(deque)  # client ip -> request timestamps (sliding window)

    @app.before_request
    def guard():
        if not request.path.startswith("/api/"):
            return None
        # Rate limit: sliding window per client address.
        now, q = time.monotonic(), hits[request.remote_addr]
        while q and now - q[0] > app.config["RATE_WINDOW"]:
            q.popleft()
        if len(q) >= app.config["RATE_LIMIT"]:
            resp = jsonify(error="Too many requests. Please wait a moment and try again.")
            resp.status_code = 429
            resp.headers["Retry-After"] = str(app.config["RATE_WINDOW"])
            return resp
        q.append(now)
        # CSRF: state-changing requests need JSON plus a token matching the session.
        if request.method == "POST":
            sent = request.headers.get("X-CSRF-Token", "")
            real = session.get("csrf", "")
            if not real or not hmac.compare_digest(sent, real):
                return jsonify(error="Invalid or missing CSRF token. Reload the page."), 403
            if not request.is_json:
                return jsonify(error="Content-Type must be application/json."), 415
        return None

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("Request body must be a JSON object.")
        return data

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    @app.get("/api/csrf")
    def csrf():
        session.permanent = True
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return jsonify(token=session["csrf"])

    @app.get("/api/quiz/questions")
    def questions():
        return jsonify(questions=quiz.public_questions())

    @app.post("/api/quiz/submit")
    def submit():
        result = quiz.score(body().get("answers"))
        session["quiz"] = result
        return jsonify(result)

    @app.post("/api/phishing/analyze")
    def analyze():
        result = phishing.analyze(body().get("text"))
        scans = session.get("scans", [])
        scans.append({"score": result["score"], "level": result["level"]})
        session["scans"] = scans[-5:]
        return jsonify(result)

    @app.post("/api/chat")
    def chat():
        return jsonify(chatbot.answer(body().get("message")))

    @app.get("/api/dashboard")
    def dashboard():
        return jsonify(quiz=session.get("quiz"), scans=session.get("scans", []))

    @app.post("/api/reset")
    def reset():
        csrf_token = session.get("csrf")
        session.clear()
        session["csrf"] = csrf_token
        return jsonify(ok=True)

    @app.errorhandler(ValueError)
    def bad_input(e):
        return jsonify(error=str(e)), 400

    @app.errorhandler(404)
    def not_found(e):
        return jsonify(error="Not found."), 404

    @app.errorhandler(413)
    def too_big(e):
        return jsonify(error="Request is too large."), 413

    @app.errorhandler(Exception)
    def internal(e):
        if hasattr(e, "code") and isinstance(e.code, int):
            return jsonify(error=getattr(e, "description", "Error")), e.code
        log.exception("Unhandled error")
        return jsonify(error="Something went wrong on our side."), 500

    return app
