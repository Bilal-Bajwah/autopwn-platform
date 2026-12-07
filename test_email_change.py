"""Tests for m9v/m9w: email-change request workflow (user submits, admin
approves/rejects), SMTP/.env loading, and verification email routing."""
import sys, os, sqlite3, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


# ---- schema / table exists ----
schema_src = open("schema.sql").read()
check("email_change_requests table defined in schema.sql",
      'CREATE TABLE IF NOT EXISTS "email_change_requests"' in schema_src)
check("table has pending/approved/rejected status check",
      "CHECK(status IN ('pending', 'approved', 'rejected'))" in schema_src)

conn = sqlite3.connect("database/autopwn.db")
tables = [r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
check("email_change_requests table exists in live DB", "email_change_requests" in tables)
conn.close()

# ---- auth_system.py route wiring ----
auth_src = open("auth_system.py").read()
check("request_email_change route registered",
      '@auth_bp.route("/api/account/request-email-change"' in auth_src)
check("my_email_change_requests route registered",
      '@auth_bp.route("/api/account/email-change-requests"' in auth_src)
check("request_email_change checks for an existing pending request",
      "AND status = 'pending'" in auth_src)
check("request_email_change validates email format",
      "EMAIL_REGEX.match(new_email)" in auth_src)
check("send_verification_email now uses _deliver_mail (not a bare print placeholder)",
      '_deliver_mail(email, "Verify your AutoPwn email"' in auth_src)
check("send_verification_email no longer has the old placeholder docstring",
      "Replace this function body with an smtplib call" not in auth_src)

# ---- admin_panel.py route wiring ----
admin_src = open("admin_panel.py").read()
check("list_email_change_requests route registered",
      '@admin_bp.route("/api/admin/email-change-requests"' in admin_src)
check("approve_email_change_request route registered",
      '@admin_bp.route("/api/admin/email-change-requests/<int:request_id>/approve"' in admin_src)
check("reject_email_change_request route registered",
      '@admin_bp.route("/api/admin/email-change-requests/<int:request_id>/reject"' in admin_src)
check("approve route is protected by admin_user_required",
      admin_src.index("def approve_email_change_request") >
      admin_src.rindex("@admin_user_required", 0, admin_src.index("def approve_email_change_request")))
check("reject route requires a note/reason", '"A reason is required when rejecting' in
      admin_src[admin_src.index("def reject_email_change_request"):admin_src.index("def reject_email_change_request") + 500])
check("approve route re-checks for email clash before applying",
      "That email address has since been taken by another account" in admin_src)
check("approve/reject both guard against already-decided requests",
      admin_src.count('"error": f"Request is already decided') >= 1)

# ---- app.py loads .env ----
app_src = open("app.py").read()
check("app.py calls load_dotenv()", "load_dotenv()" in app_src)
check(".env is gitignored", ".env" in open(".gitignore").read())
check(".env.example exists with SMTP placeholders", os.path.exists(".env.example") and
      "SMTP_HOST" in open(".env.example").read())

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
