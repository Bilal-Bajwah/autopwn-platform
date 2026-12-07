import contextlib
import io
import os
import smtplib
import sqlite3
import sys
import traceback

import notifier

ENV_KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "AUTOPWN_MAIL_FROM", "AUTOPWN_SMTP_STARTTLS")
SAVED_ENV = {key: os.environ.get(key) for key in ENV_KEYS}
REAL_SMTP = smtplib.SMTP
REAL_SMTP_SSL = smtplib.SMTP_SSL

passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name)


def guarded(fn):
    global failed
    try:
        fn()
    except Exception:
        failed += 1
        print("  [FAIL] section crashed: " + fn.__name__)
        traceback.print_exc()


def no_real_db():
    raise AssertionError("the real database must not be used by this test")


notifier._connect = no_real_db


def set_env(**values):
    for key in ENV_KEYS:
        os.environ.pop(key, None)
    for key, value in values.items():
        os.environ[key] = value


class FakeSMTP:
    instances = []
    fail_connect = False
    fail_login = False

    def __init__(self, host, port, timeout=None, context=None):
        if FakeSMTP.fail_connect:
            raise ConnectionRefusedError("connection refused")
        self.host = host
        self.port = port
        self.calls = []
        self.messages = []
        self.ssl = False
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, password):
        if FakeSMTP.fail_login:
            raise smtplib.SMTPAuthenticationError(535, b"bad credentials")
        self.calls.append("login")

    def send_message(self, message):
        self.messages.append(message)


class FakeSMTPSSL(FakeSMTP):
    def __init__(self, host, port, timeout=None, context=None):
        super().__init__(host, port, timeout, context)
        self.ssl = True


def reset_fake():
    FakeSMTP.instances = []
    FakeSMTP.fail_connect = False
    FakeSMTP.fail_login = False


def install_fake():
    smtplib.SMTP = FakeSMTP
    smtplib.SMTP_SSL = FakeSMTPSSL
    reset_fake()


def make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, is_admin INTEGER NOT NULL DEFAULT 0, "
        "role TEXT, account_status TEXT NOT NULL DEFAULT 'active', email_verified INTEGER NOT NULL DEFAULT 1)")
    notifier.ensure_schema(conn)
    return conn


def log_rows(conn):
    return conn.execute("SELECT * FROM notification_log ORDER BY id").fetchall()


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def last_message():
    if FakeSMTP.instances and FakeSMTP.instances[-1].messages:
        return FakeSMTP.instances[-1].messages[0]
    return None


def section_validation():
    set_env()
    conn = make_conn()
    marker = "SECRET-BODY-MARKER"
    first = quiet(notifier.send_email, "person@example.test", "Hello", marker, "test", conn=conn)
    check("validation: without SMTP settings the message goes to the console", first["status"] == "console")
    check("validation: a bad recipient is refused",
          quiet(notifier.send_email, "not-an-email", "Hello", "x", conn=conn)["status"] == "invalid")
    check("validation: a recipient with a line break is refused",
          quiet(notifier.send_email, "a@example.test\nBcc: b@example.test", "Hello", "x", conn=conn)["status"] == "invalid")
    check("validation: an empty subject is refused",
          quiet(notifier.send_email, "person@example.test", "  \r\n ", "x", conn=conn)["status"] == "invalid")
    check("validation: the reserved test domain is suppressed",
          quiet(notifier.send_email, "rbac.x@autopwn-test.invalid", "Hello", "x", conn=conn)["status"] == "suppressed")
    rows = log_rows(conn)
    check("validation: every attempt is recorded in notification_log", len(rows) == 5)
    check("validation: the message body is never stored", marker not in str([tuple(r) for r in rows]))
    set_env(SMTP_HOST="smtp.example.test")
    check("validation: a host without a sender address counts as not configured", notifier.is_configured() is False)
    set_env()


def section_smtp():
    conn = make_conn()
    install_fake()
    try:
        base = dict(SMTP_HOST="smtp.example.test", SMTP_USER="mailer", SMTP_PASS="S3cretPass!",
                    AUTOPWN_MAIL_FROM="alerts@example.test")
        set_env(SMTP_PORT="587", **base)
        check("smtp: the configuration is detected", notifier.is_configured())
        result = notifier.send_email("person@example.test", "Hello\r\nBcc: evil@example.test", "Body text", "test", conn=conn)
        msg = last_message()
        check("smtp: the message is sent", result["status"] == "sent" and msg is not None)
        check("smtp: STARTTLS is used before the login",
              FakeSMTP.instances[-1].calls == ["ehlo", "starttls", "ehlo", "login"])
        check("smtp: sender and recipient headers are correct",
              msg is not None and msg["From"] == "alerts@example.test" and msg["To"] == "person@example.test")
        check("smtp: a line break in the subject cannot inject a header",
              msg is not None and msg["Bcc"] is None and "\n" not in str(msg["Subject"]) and "\r" not in str(msg["Subject"]))
        check("smtp: the body is delivered", msg is not None and "Body text" in msg.get_content())
        check("smtp: the SMTP password is never written to the log",
              "S3cretPass!" not in str([tuple(r) for r in log_rows(conn)]) and "S3cretPass!" not in str(result))

        reset_fake()
        set_env(SMTP_PORT="465", **base)
        notifier.send_email("person@example.test", "Hello", "Body", "test", conn=conn)
        check("smtp: port 465 uses an implicit TLS connection and no STARTTLS",
              bool(FakeSMTP.instances) and FakeSMTP.instances[-1].ssl and "starttls" not in FakeSMTP.instances[-1].calls)

        reset_fake()
        set_env(SMTP_PORT="587", AUTOPWN_SMTP_STARTTLS="0", **base)
        notifier.send_email("person@example.test", "Hello", "Body", "test", conn=conn)
        check("smtp: STARTTLS can be switched off",
              bool(FakeSMTP.instances) and FakeSMTP.instances[-1].calls == ["login"])

        reset_fake()
        set_env(SMTP_HOST="smtp.example.test", AUTOPWN_MAIL_FROM="alerts@example.test")
        notifier.send_email("person@example.test", "Hello", "Body", "test", conn=conn)
        check("smtp: without a user name no login is attempted",
              bool(FakeSMTP.instances) and FakeSMTP.instances[-1].calls == ["ehlo", "starttls", "ehlo"])

        reset_fake()
        FakeSMTP.fail_login = True
        set_env(SMTP_PORT="587", **base)
        failed_login = notifier.send_email("person@example.test", "Hello", "Body", "test", conn=conn)
        check("smtp: a rejected login is reported as failed without raising",
              failed_login["status"] == "failed" and "SMTPAuthenticationError" in failed_login["detail"])
        check("smtp: the failed delivery is recorded", log_rows(conn)[-1]["status"] == "failed")

        reset_fake()
        FakeSMTP.fail_connect = True
        refused = notifier.send_email("person@example.test", "Hello", "Body", "test", conn=conn)
        check("smtp: an unreachable server is reported as failed without raising",
              refused["status"] == "failed" and "ConnectionRefusedError" in refused["detail"])
    finally:
        smtplib.SMTP = REAL_SMTP
        smtplib.SMTP_SSL = REAL_SMTP_SSL
        reset_fake()
        set_env()


def section_dedupe():
    set_env()
    conn = make_conn()

    def send(key, addr):
        return quiet(notifier.send_once, key, addr, "Subject", "Body", "alert", conn=conn)

    check("dedupe: the first notification goes out", send("k1", "a@example.test")["status"] == "console")
    check("dedupe: the same notification inside the cooldown is skipped", send("k1", "a@example.test")["status"] == "skipped")
    check("dedupe: another recipient is still notified", send("k1", "b@example.test")["status"] == "console")
    check("dedupe: another key is still notified", send("k2", "a@example.test")["status"] == "console")
    conn.execute("UPDATE notification_log SET created_at = datetime('now', '-2 hours')")
    conn.commit()
    check("dedupe: after the cooldown the notification is sent again", send("k1", "a@example.test")["status"] == "console")
    check("dedupe: skipped attempts are not logged", len(log_rows(conn)) == 4)
    smtplib.SMTP = FakeSMTP
    try:
        reset_fake()
        FakeSMTP.fail_connect = True
        set_env(SMTP_HOST="smtp.example.test", AUTOPWN_MAIL_FROM="alerts@example.test")
        first = notifier.send_once("k3", "a@example.test", "Subject", "Body", "alert", conn=conn)
        second = notifier.send_once("k3", "a@example.test", "Subject", "Body", "alert", conn=conn)
        check("dedupe: a failed delivery is not retried inside the cooldown",
              first["status"] == "failed" and second["status"] == "skipped")
    finally:
        smtplib.SMTP = REAL_SMTP
        reset_fake()
        set_env()


def section_recipients():
    conn = make_conn()
    rows = [
        (1, "admin@example.test", 1, "admin", "active", 1),
        (2, "suspended.admin@example.test", 1, "admin", "suspended", 1),
        (3, "unverified.admin@example.test", 1, "admin", "active", 0),
        (4, "rbac.adm@autopwn-test.invalid", 1, "admin", "active", 1),
        (5, "blue@example.test", 0, "senior_defensive", "active", 1),
        (6, "role.admin@example.test", 0, "admin", "active", 1),
    ]
    for row in rows:
        conn.execute("INSERT INTO users (id, email, is_admin, role, account_status, email_verified) "
                     "VALUES (?, ?, ?, ?, ?, ?)", row)
    conn.commit()
    check("recipients: only active, verified, real administrators are returned",
          sorted(notifier.admin_recipients(conn)) == ["admin@example.test", "role.admin@example.test"])


def section_alert_email():
    set_env()
    conn = make_conn()
    conn.execute("INSERT INTO users (id, email, is_admin, role) VALUES (1, 'admin@example.test', 1, 'admin')")
    conn.commit()
    alert = {"id": 5, "severity": "critical", "title": "New vulnerability CVE-2011-0001 on 10.0.0.5",
             "target": "10.0.0.5", "rule_id": "new_vulnerability", "occurrences": 3,
             "mitre": "T1190 Exploit Public-Facing Application",
             "detail": "CVE-2011-0001 was not present in the approved baseline."}
    subject, body = notifier.format_alert_email(alert)
    check("alert email: the subject carries severity and title",
          subject == "[AutoPwn SOC] CRITICAL: New vulnerability CVE-2011-0001 on 10.0.0.5")
    check("alert email: the body names target, rule and MITRE tag",
          all(token in body for token in ("10.0.0.5", "new_vulnerability", "T1190")))
    subject2, _ = notifier.format_alert_email({"id": 1, "severity": "high", "title": "Bad\r\ntitle"})
    check("alert email: line breaks in the title cannot reach the subject", "\n" not in subject2 and "\r" not in subject2)
    subject3, body3 = notifier.format_alert_email({"id": 2})
    check("alert email: missing fields are tolerated",
          subject3 == "[AutoPwn SOC] UNKNOWN: Security alert" and "Target     : -" in body3)
    check("alert email: a medium alert is below the default notification level",
          notifier.notify_admins_of_alert({"id": 6, "severity": "medium", "title": "x"}, conn=conn) == [])
    sent = quiet(notifier.notify_admins_of_alert, alert, conn=conn)
    check("alert email: a critical alert is sent to the administrator",
          len(sent) == 1 and sent[0]["status"] == "console")
    again = quiet(notifier.notify_admins_of_alert, alert, conn=conn)
    check("alert email: the same alert is not mailed twice inside the cooldown",
          len(again) == 1 and again[0]["status"] == "skipped")
    conn.execute("INSERT INTO users (id, email, is_admin, role) VALUES (2, 'second@example.test', 1, 'admin')")
    conn.commit()
    other = dict(alert)
    other["id"] = 7
    both = quiet(notifier.notify_admins_of_alert, other, conn=conn)
    check("alert email: every active administrator is notified", len(both) == 2)


try:
    for section in (section_validation, section_smtp, section_dedupe, section_recipients, section_alert_email):
        guarded(section)
finally:
    smtplib.SMTP = REAL_SMTP
    smtplib.SMTP_SSL = REAL_SMTP_SSL
    for key, value in SAVED_ENV.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
