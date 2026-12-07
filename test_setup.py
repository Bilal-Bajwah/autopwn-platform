"""test_setup.py - checks the first-run setup (schema.sql and setup.py) against temporary databases."""
import os
import pathlib
import sqlite3
import stat
import subprocess
import sys
import tempfile

from werkzeug.security import check_password_hash

ROOT = pathlib.Path(__file__).resolve().parent
passed = 0
failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS " + name)
    else:
        failed += 1
        print("FAIL " + name)


def run_setup(db_path, extra_env):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AUTOPWN_ADMIN_")}
    env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(ROOT / "setup.py"), "--db", str(db_path), "--non-interactive"],
        env=env, capture_output=True, text=True, timeout=120,
    )


GOOD = {
    "AUTOPWN_ADMIN_NAME": "Test Admin",
    "AUTOPWN_ADMIN_EMAIL": "admin@autopwn-test.invalid",
    "AUTOPWN_ADMIN_PASSWORD": "Str0ngTestPass12",
}
REQUIRED_TABLES = {
    "users", "scans", "services", "vulnerabilities", "whitelisted_targets",
    "authorization_requests", "remediation_log", "platform_settings", "audit_log",
    "soc_alerts", "target_blocklist", "two_factor", "verification_tokens",
}

schema_path = ROOT / "schema.sql"
check("schema.sql exists", schema_path.exists())
schema_sql = schema_path.read_text(encoding="utf-8") if schema_path.exists() else ""
memory = sqlite3.connect(":memory:")
try:
    memory.executescript(schema_sql)
    memory.executescript(schema_sql)
    applied = True
except sqlite3.Error as exc:
    print("schema error: %s" % exc)
    applied = False
check("schema.sql applies twice without errors", applied)
tables = {row[0] for row in memory.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
memory.close()
check("schema.sql defines the core tables", REQUIRED_TABLES <= tables)
check("schema.sql statements are idempotent", "CREATE TABLE users" not in schema_sql)

with tempfile.TemporaryDirectory() as tmp:
    db = os.path.join(tmp, "nested", "autopwn.db")
    first = run_setup(db, GOOD)
    check("setup exits cleanly on a new database", first.returncode == 0)
    check("setup creates the database file", os.path.exists(db))

    conn = sqlite3.connect(db)
    rows = conn.execute(
        "SELECT role, is_admin, account_status, email_verified, must_change_password, password_hash FROM users"
    ).fetchall()
    check("exactly one user was created", len(rows) == 1)
    role, is_admin, status, verified, must_change, pw_hash = rows[0] if rows else (None,) * 6
    check("the user is an active administrator", (role, is_admin, status) == ("admin", 1, "active"))
    check("the administrator is verified and not forced to change the password", (verified, must_change) == (1, 0))
    check("the password hash verifies", bool(pw_hash) and check_password_hash(pw_hash, GOOD["AUTOPWN_ADMIN_PASSWORD"]))
    seed = conn.execute("SELECT kill_switch_active FROM platform_settings WHERE id = 1").fetchone()
    check("the kill switch row is seeded and off", seed == (0,))
    conn.close()

    with open(db, "rb") as handle:
        raw = handle.read()
    check("the plain password is not stored in the database file", GOOD["AUTOPWN_ADMIN_PASSWORD"].encode() not in raw)
    check("the database file is private (mode 600)", stat.S_IMODE(os.stat(db).st_mode) == 0o600)

    second = run_setup(db, dict(GOOD, AUTOPWN_ADMIN_PASSWORD="Another0therPass99"))
    conn = sqlite3.connect(db)
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    same_hash = conn.execute("SELECT password_hash FROM users").fetchone()[0] == pw_hash
    conn.close()
    check("a second run exits cleanly", second.returncode == 0)
    check("a second run changes nothing", count == 1 and same_hash)

    weak_db = os.path.join(tmp, "weak.db")
    weak = run_setup(weak_db, dict(GOOD, AUTOPWN_ADMIN_PASSWORD="short1"))
    check("a weak password is rejected and no database is created", weak.returncode != 0 and not os.path.exists(weak_db))

    mail_db = os.path.join(tmp, "mail.db")
    bad_mail = run_setup(mail_db, dict(GOOD, AUTOPWN_ADMIN_EMAIL="not-an-email"))
    check("an invalid e-mail address is rejected", bad_mail.returncode != 0 and not os.path.exists(mail_db))

    missing_db = os.path.join(tmp, "missing.db")
    missing = run_setup(missing_db, {})
    check("missing details are rejected in non-interactive mode", missing.returncode != 0 and not os.path.exists(missing_db))

print("RESULT: %d passed, %d failed" % (passed, failed))
raise SystemExit(1 if failed else 0)
