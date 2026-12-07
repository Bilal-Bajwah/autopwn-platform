"""
security_config.py - Security settings for the AutoPwn Flask application.

  * load_secret_key()        secret key from the environment or a private file
  * configure_session()      hardened session cookie settings
  * configure_cors()         CORS is off unless origins are configured explicitly
  * install_request_guards() cross-origin write blocking, idle timeout, security headers
"""

import os
import secrets
import time
from datetime import timedelta
from urllib.parse import urlparse

from flask import jsonify, request, session

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRET_KEY_FILE = os.path.join(BASE_DIR, "instance", "secret_key")
MIN_SECRET_LENGTH = 32
STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")
DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)


def load_secret_key():
    """Returns the session signing key. Never stored in source code."""
    configured = os.environ.get("AUTOPWN_SECRET_KEY", "").strip()
    if configured:
        if len(configured) < MIN_SECRET_LENGTH:
            raise RuntimeError("AUTOPWN_SECRET_KEY must be at least 32 characters long.")
        return configured

    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
        if len(stored) >= MIN_SECRET_LENGTH:
            os.chmod(SECRET_KEY_FILE, 0o600)
            return stored

    os.makedirs(os.path.dirname(SECRET_KEY_FILE), exist_ok=True)
    generated = secrets.token_hex(32)
    fd = os.open(SECRET_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(generated)
    os.chmod(SECRET_KEY_FILE, 0o600)
    return generated


def configure_session(app):
    """Hardened cookie settings. Set AUTOPWN_COOKIE_SECURE=1 once the site is served over HTTPS."""
    app.config.update(
        SESSION_COOKIE_NAME="autopwn_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("AUTOPWN_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )


def configure_cors(app):
    """CORS stays disabled unless AUTOPWN_CORS_ORIGINS lists trusted origins (comma separated)."""
    origins = [item.strip() for item in os.environ.get("AUTOPWN_CORS_ORIGINS", "").split(",") if item.strip()]
    if not origins:
        return
    from flask_cors import CORS
    CORS(app, resources={r"/api/*": {"origins": origins}})


def install_request_guards(app):
    """Registers the request hooks that protect every route."""
    idle_timeout = int(os.environ.get("AUTOPWN_IDLE_TIMEOUT", "1800"))

    @app.before_request
    def block_cross_origin_writes():
        if request.method in STATE_CHANGING_METHODS:
            origin = request.headers.get("Origin")
            if origin and urlparse(origin).netloc != request.host:
                return jsonify({"error": "Cross-origin request blocked."}), 403
        return None

    @app.before_request
    def enforce_idle_timeout():
        if "user_id" not in session:
            return None
        now = int(time.time())
        last_seen = session.get("last_seen")
        if isinstance(last_seen, int) and now - last_seen > idle_timeout:
            session.clear()
        else:
            session["last_seen"] = now
        return None

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if request.path == "/dashboard":
            response.headers["Content-Security-Policy"] = DASHBOARD_CSP
        return response
