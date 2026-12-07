"""Backend for the public contact / complaint form on the AutoPwn landing page.

Every message is stored locally first, so nothing is lost, and is then e-mailed
to the owner in a background thread. SMTP credentials are read from environment
variables or from an optional contact.env file and are never hard-coded.

Run `python3 contact_mail.py --test` to send a test e-mail.
"""
import logging
import os
import re
import smtplib
import sqlite3
import ssl
import threading
import time
from email.message import EmailMessage

from flask import Blueprint, jsonify, request

log = logging.getLogger("autopwn.contact")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BASE_DIR, "contact.env")
DB_PATH = os.path.join(BASE_DIR, "database", "contact_inbox.db")

CATEGORIES = ("Complaint", "Security Issue Report", "Feedback", "Business Inquiry")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
RATE_LIMIT = 5          # messages per IP
RATE_WINDOW = 3600      # seconds

_hits = {}
_hits_lock = threading.Lock()

contact_bp = Blueprint("contact", __name__)


# ---------------------------------------------------------------- settings
def _load_env_file():
    """Parse KEY=VALUE lines from contact.env (re-read on every send)."""
    cfg = {}
    try:
        with open(ENV_FILE, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                cfg[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return cfg


def _setting(name, default="", aliases=()):
    file_cfg = _load_env_file()
    for key in (name,) + tuple(aliases):
        value = os.environ.get(key) or file_cfg.get(key)
        if value:
            return value
    return default


def smtp_config():
    try:
        port = int(_setting("CONTACT_SMTP_PORT", "587", ("AUTOPWN_SMTP_PORT", "SMTP_PORT")))
    except ValueError:
        port = 587
    return {
        "host": _setting("CONTACT_SMTP_HOST", "smtp.gmail.com", ("AUTOPWN_SMTP_HOST", "SMTP_HOST")),
        "port": port,
        "user": _setting("CONTACT_SMTP_USER", "", ("AUTOPWN_SMTP_USER", "SMTP_USER")),
        "password": _setting("CONTACT_SMTP_PASS", "",
                             ("AUTOPWN_SMTP_PASS", "AUTOPWN_SMTP_PASSWORD", "SMTP_PASS")),
        "to": _setting("CONTACT_TO", "talhabajwah9@gmail.com"),
    }


def smtp_configured():
    cfg = smtp_config()
    return bool(cfg["user"] and cfg["password"])


# ---------------------------------------------------------------- helpers
def _clean_line(value):
    """Single-line text: no control characters, no line breaks (blocks header injection)."""
    value = CTRL_RE.sub("", value)
    return re.sub(r"[\r\n]+", " ", value).strip()


def _clean_text(value):
    value = CTRL_RE.sub("", value)
    return value.replace("\r\n", "\n").replace("\r", "\n")


def _db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS contact_messages (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               created_at TEXT NOT NULL,
               ip TEXT,
               name TEXT,
               email TEXT,
               category TEXT,
               message TEXT,
               mail_status TEXT DEFAULT 'pending'
           )"""
    )
    return conn


def _rate_limited(ip):
    now = time.time()
    with _hits_lock:
        recent = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW]
        if len(recent) >= RATE_LIMIT:
            _hits[ip] = recent
            return True
        recent.append(now)
        _hits[ip] = recent
    return False


# ---------------------------------------------------------------- mail
def send_mail(subject, body, reply_to=None):
    """Send one e-mail to the owner. Returns (ok, info)."""
    cfg = smtp_config()
    if not (cfg["user"] and cfg["password"]):
        return False, "SMTP not configured"
    msg = EmailMessage()
    msg["Subject"] = _clean_line(subject)[:200]
    msg["From"] = cfg["user"]
    msg["To"] = cfg["to"]
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(body)
    try:
        context = ssl.create_default_context()
        if cfg["port"] == 465:
            with smtplib.SMTP_SSL(cfg["host"], 465, timeout=20, context=context) as smtp:
                smtp.login(cfg["user"], cfg["password"])
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(cfg["host"], cfg["port"], timeout=20) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(cfg["user"], cfg["password"])
                smtp.send_message(msg)
        return True, "sent"
    except Exception as exc:  # network, auth, TLS: report, never crash the request
        return False, "%s: %s" % (type(exc).__name__, exc)


def _deliver(msg_id, subject, body, reply_to):
    ok, info = send_mail(subject, body, reply_to)
    status = "sent" if ok else ("failed: " + info[:200])
    if not ok:
        print("[contact] mail delivery failed: " + info, flush=True)
    try:
        conn = _db()
        conn.execute("UPDATE contact_messages SET mail_status=? WHERE id=?", (status, msg_id))
        conn.commit()
        conn.close()
    except sqlite3.Error as exc:
        print("[contact] could not update status: %s" % exc, flush=True)


# ---------------------------------------------------------------- route
@contact_bp.route("/contact/submit", methods=["POST"])
def submit():
    if request.content_length and request.content_length > 20000:
        return jsonify(ok=False, error="Message is too large."), 413

    data = request.get_json(silent=True) or request.form or {}

    # Honeypot: real visitors never see or fill this field.
    if str(data.get("website", "")).strip():
        return jsonify(ok=True, message="Thank you. Your message has been received.")

    name = _clean_line(str(data.get("name", "")))
    email = _clean_line(str(data.get("email", "")))
    category = _clean_line(str(data.get("category", "Complaint")))
    message = _clean_text(str(data.get("message", ""))).strip()
    if category not in CATEGORIES:
        category = "Complaint"

    if not 2 <= len(name) <= 80:
        return jsonify(ok=False, error="Please enter your name (2 to 80 characters)."), 400
    if len(email) > 254 or not EMAIL_RE.match(email):
        return jsonify(ok=False, error="Please enter a valid email address."), 400
    if not 10 <= len(message) <= 3000:
        return jsonify(ok=False, error="Please write a message of 10 to 3000 characters."), 400

    ip = request.remote_addr or "unknown"
    if _rate_limited(ip):
        return jsonify(ok=False, error="Too many messages from your address. Please try again later."), 429

    created = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    conn = _db()
    cur = conn.execute(
        "INSERT INTO contact_messages (created_at, ip, name, email, category, message) VALUES (?,?,?,?,?,?)",
        (created, ip, name, email, category, message),
    )
    msg_id = cur.lastrowid
    conn.commit()
    conn.close()

    subject = "[AutoPwn] %s from %s" % (category, name)
    body = (
        "New message from the AutoPwn Platform contact form\n\n"
        "Type:     %s\nName:     %s\nEmail:    %s\nReceived: %s UTC\nSource IP: %s\n\n"
        "Message:\n%s\n" % (category, name, email, created, ip, message)
    )
    threading.Thread(target=_deliver, args=(msg_id, subject, body, email), daemon=True).start()

    if smtp_configured():
        text = "Thank you. Your message has been delivered to our team."
    else:
        text = "Thank you. Your message has been received."
    return jsonify(ok=True, message=text)


if __name__ == "__main__":
    import sys

    if "--test" in sys.argv:
        cfg = smtp_config()
        print("host=%s port=%s user=%s to=%s password_set=%s" % (
            cfg["host"], cfg["port"], cfg["user"] or "-", cfg["to"], bool(cfg["password"])))
        ok, info = send_mail("[AutoPwn] SMTP test", "This is a test message from contact_mail.py.")
        print(("OK - " if ok else "FAILED - ") + info)
    else:
        print("Usage: python3 contact_mail.py --test")
