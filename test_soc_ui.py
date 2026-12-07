import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import os

HTML_FILE = "templates/index.html"
API_FILE = "soc_api.py"
START = "/* ---------------- SOC ---------------- */"
END = "/* ---------------- Target requests and whitelist ---------------- */"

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


def soc_block(html):
    start = html.find(START)
    end = html.find(END)
    if 0 <= start < end:
        return html[start:end]
    return ""


def section_markup():
    html = read(HTML_FILE)
    check("markup: SOC nav button exists once", html.count('data-view="soc"') == 1)
    check("markup: SOC pane exists once", html.count('id="v-soc"') == 1)
    check("markup: SOC detail dialog exists once", html.count('id="dlgSoc"') == 1)
    check("markup: sections are balanced", html.count("<section") == html.count("</section>"))
    check("markup: dialogs are balanced", html.count("<dialog") == html.count("</dialog>"))
    check("markup: tables are balanced", html.count("<table") == html.count("</table>"))


def section_wiring():
    html = read(HTML_FILE)
    block = soc_block(html)
    check("wiring: SOC code block is present between its markers", len(block) > 500)
    check("wiring: the SOC view is guarded by the role check", "(view === 'soc' && !canSoc())" in html)
    check("wiring: the SOC loader is registered", "soc: loadSoc" in html)
    check("wiring: the SOC tab is shown by role", "$('navSoc').classList.toggle('hidden', !canSoc());" in html)
    check("wiring: logout clears the SOC tables", "'socBody', 'socBaseBody'" in html)
    check("wiring: Red Team roles are excluded", "const canSoc = () => isAdmin() || roleEnds('_defensive');" in html)


def section_safety():
    block = soc_block(read(HTML_FILE))
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "localStorage", "sessionStorage"):
        check("safety: no %s in the SOC code" % token, token not in block)
    check("safety: SOC data is rendered with textContent", "textContent" in block)


def section_consistency():
    html = read(HTML_FILE)
    block = soc_block(html)
    ids = set(re.findall(r"\$\('([A-Za-z0-9_]+)'\)", block))
    dynamic = set(re.findall(r"\.id\s*=\s*'([A-Za-z0-9_]+)'", block))
    missing = sorted(i for i in ids if ('id="%s"' % i) not in html and i not in dynamic)
    if missing:
        print("         missing element ids: " + ", ".join(missing))
    check("consistency: every element id used by the SOC code exists in the page", len(ids) > 10 and not missing)
    paths = set(re.findall(r"'(/api/soc/[a-z]+)", block))
    api_src = read(API_FILE)
    unknown = sorted(p for p in paths if ('"' + p) not in api_src)
    if unknown:
        print("         unknown API paths: " + ", ".join(unknown))
    check("consistency: every SOC API path used by the page exists in soc_api.py", len(paths) >= 4 and not unknown)
    check("consistency: braces are balanced in the SOC code", block.count("{") == block.count("}"))
    check("consistency: parentheses are balanced in the SOC code", block.count("(") == block.count(")"))
    check("consistency: brackets are balanced in the SOC code", block.count("[") == block.count("]"))


def section_syntax():
    node = shutil.which("node")
    if not node:
        print("  [SKIP] node is not installed, so the page JavaScript syntax was not checked")
        return
    html = read(HTML_FILE)
    scripts = [s for s in re.findall(r"<script[^>]*>(.*?)</script>", html, re.S) if s.strip()]
    check("syntax: the page has an inline script", len(scripts) >= 1)
    tmp = tempfile.mkdtemp(prefix="soc_ui_test_")
    try:
        path = os.path.join(tmp, "page.js")
        with open(path, "w") as handle:
            handle.write("\n".join(scripts))
        result = subprocess.run([node, "--check", path], capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            print(result.stderr[:1500])
        check("syntax: the page JavaScript parses without errors", result.returncode == 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


for section in (section_markup, section_wiring, section_safety, section_consistency, section_syntax):
    guarded(section)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
