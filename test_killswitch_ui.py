import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import os

HTML_FILE = "templates/index.html"
ADMIN_FILE = "admin_panel.py"
PART_START = "/* ---- Kill switch: start ---- */"
PART_END = "/* ---- Kill switch: end ---- */"
IDS = ("ksCard", "ksNote", "ksState", "ksToggle", "ksDetail")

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


def read(path):
    with open(path) as handle:
        return handle.read()


def part(html):
    start = html.find(PART_START)
    end = html.find(PART_END)
    if start < 0 or end < start:
        return ""
    return html[start:end]


def section_markup():
    html = read(HTML_FILE)
    for name in IDS:
        check("markup: element " + name + " exists once", html.count('id="' + name + '"') == 1)
    check("markup: the card sits in the users pane before the employee list",
          0 < html.find('id="v-users"') < html.find('id="ksCard"') < html.find("<h2>Employees</h2>"))


def section_wiring():
    html = read(HTML_FILE)
    p = part(html)
    check("wiring: the kill switch code block exists once",
          html.count(PART_START) == 1 and html.count(PART_END) == 1 and len(p) > 800)
    check("wiring: loadKillSwitch is defined once", html.count("async function loadKillSwitch()") == 1)
    check("wiring: renderKillSwitch is defined once", html.count("function renderKillSwitch(") == 1)
    check("wiring: opening the users tab refreshes the kill switch",
          "async function loadUsers() {\n  loadKillSwitch();" in html)
    check("wiring: logout clears the card",
          "$('ksState').replaceChildren(); $('ksDetail').replaceChildren();" in html)
    check("wiring: the click listener is registered once",
          html.count("$('ksToggle').addEventListener('click'") == 1)
    check("wiring: the status route is read", "/api/admin/killswitch/status" in p)
    check("wiring: the activate route is called", "/api/admin/killswitch/activate" in p)
    check("wiring: the deactivate route is called", "/api/admin/killswitch/deactivate" in p)
    check("wiring: the button is shown to administrators only",
          "$('ksToggle').classList.toggle('hidden', !isAdmin());" in p)
    check("wiring: activating asks for confirmation", "askDialog({ title: 'Activate the kill switch'" in p)
    check("wiring: deactivating asks for confirmation", "askDialog({ title: 'Deactivate the kill switch'" in p)
    check("wiring: activating collects a reason", "input: true" in p)


def section_safety():
    p = part(read(HTML_FILE))
    check("safety: the code never uses innerHTML", "innerHTML" not in p)
    check("safety: the code writes text with textContent", "textContent" in p)


def section_backend():
    source = read(ADMIN_FILE)
    for route in ("activate", "deactivate", "status"):
        pattern = re.compile(r'@admin_bp\.route\("/api/admin/killswitch/' + route + r'"[^\n]*\n@admin_user_required\n')
        check("backend: the " + route + " route is for administrators only", bool(pattern.search(source)))


def section_syntax():
    p = part(read(HTML_FILE))
    node = shutil.which("node")
    if not node:
        check("syntax: node is not installed, check skipped", True)
        return
    handle = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
    try:
        handle.write(p)
        handle.close()
        result = subprocess.run([node, "--check", handle.name], capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stderr)
        check("syntax: the kill switch code is valid JavaScript", result.returncode == 0)
    finally:
        os.unlink(handle.name)


def main():
    for fn in (section_markup, section_wiring, section_safety, section_backend, section_syntax):
        guarded(fn)
    print("RESULT: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


main()
