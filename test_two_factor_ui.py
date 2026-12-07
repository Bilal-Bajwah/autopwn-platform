import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(ROOT, "templates", "index.html")
passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name)


with open(INDEX, encoding="utf-8") as f:
    html = f.read()

start = html.find("/* ---- Two-factor UI: start ---- */")
end = html.find("/* ---- Two-factor UI: end ---- */")
block = html[start:end] if 0 <= start < end else ""


def has_id(i):
    return 'id="%s"' % i in html


check("block: the two-factor script block exists", bool(block))

for i in ("viewTwoFactor", "tfLoginForm", "tfLoginCode", "tfLoginRecovery", "tfLoginBtn", "tfLoginSwitch", "tfLoginBack", "tfLoginErr"):
    check("login: element %s exists" % i, has_id(i))
check("login: only() knows the second-step view", "['viewLogin', 'viewTwoFactor', 'viewChange', 'viewApp']" in html)
check("login: the second step starts hidden", '<section id="viewTwoFactor" class="center hidden">' in html)
check("login: the code field asks for a one-time code", 'autocomplete="one-time-code"' in html)
check("login: the password step checks two_factor_required", "r.data.two_factor_required" in html)
check("login: the password is cleared before the second step", "if (r.data.two_factor_required) { $('loginPass').value = '';" in html)
check("login: the second step calls /api/login/2fa", "'/api/login/2fa'" in block)
check("login: the second step can send a code", "body.code" in block)
check("login: the second step can send a recovery code", "body.recovery_code" in block)
check("login: an expired or locked sign-in returns to the first step", "expired" in block and "r.status === 429" in block)
check("login: the session is created only from the server reply", "me = r.data.user;" in block)

for i in ("tfBtn", "dlgTf", "tfForm", "tfPanelOff", "tfPanelSetup", "tfPanelCodes", "tfPanelOn", "tfSecret", "tfAccount",
          "tfSetupCode", "tfCodes", "tfCopy", "tfPrimary", "tfRenew", "tfOff", "tfClose", "tfErr", "tfOffPass", "tfOnPass", "tfOnCode"):
    check("admin: element %s exists" % i, has_id(i))
check("admin: the header button is hidden by default", 'class="btn ghost small hidden" id="tfBtn"' in html)
check("admin: the header button is shown only to administrators", "$('tfBtn').classList.toggle('hidden', !isAdmin());" in html)
check("admin: the setup key field is read only", re.search(r'id="tfSecret"[^>]*readonly', html) is not None)

for url in ("setup", "enable", "disable", "recovery-codes"):
    lines = [l for l in block.splitlines() if "/api/admin/2fa/" + url + "'" in l]
    check("admin: %s is called" % url, len(lines) == 1)
    check("admin: %s keeps the session on a wrong password or code" % url, bool(lines) and all("keepSession: true" in l for l in lines))
check("admin: the status is loaded", "'/api/admin/2fa/status'" in block)

check("safety: the secret is cleared after turning on", "$('tfSecret').value = '';" in block)
check("safety: everything is cleared when the dialog closes", "$('dlgTf').addEventListener('close'" in block and "tfClear();" in block)
check("safety: Escape cannot close the dialog while recovery codes are shown", "$('dlgTf').addEventListener('cancel'" in block and "e.preventDefault()" in block)
check("safety: the Close button is blocked while recovery codes are shown", "tfState === 'codes') return showErr" in block)
check("safety: nothing is kept in browser storage", "localStorage" not in block and "sessionStorage" not in block)
check("safety: nothing is written to the console", "console." not in block)
check("safety: the six digit code is validated before sending", "/^\\d{6}$/" in block)

node = shutil.which("node")
if node:
    scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)
    ok = bool(scripts)
    for s in scripts:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(s)
            path = t.name
        res = subprocess.run([node, "--check", path], capture_output=True, text=True)
        os.unlink(path)
        if res.returncode != 0:
            ok = False
            print(res.stderr)
    check("syntax: the page script has no JavaScript syntax error", ok)
else:
    print("  [SKIP] syntax: node is not installed, JavaScript syntax was not checked")

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(0 if failed == 0 else 1)
