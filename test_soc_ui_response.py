import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import os

HTML_FILE = "templates/index.html"
API_FILE = "soc_api.py"
PART_START = "let respMode = 'monitor';"
PART_END = "$('socFilter').addEventListener('input', renderSoc);"
IDS = ("socRespMode", "socRespNote", "socRespToggle", "socPlayBody", "socRespBody")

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
    if 0 <= start < end:
        return html[start:end]
    return ""


def section_markup():
    html = read(HTML_FILE)
    check("markup: the automatic response card exists once", html.count("<h2>Automatic response</h2>") == 1)
    check("markup: its five elements exist once each", all(html.count('id="%s"' % i) == 1 for i in IDS))
    check("markup: tables are balanced", html.count("<table") == html.count("</table>"))
    match = re.search(r'<button[^>]*id="socRespToggle"[^>]*>', html)
    check("markup: the mode switch is hidden until the role check shows it",
          match is not None and "hidden" in match.group(0))
    check("markup: the SOC pane still exists once", html.count('id="v-soc"') == 1)


def section_wiring():
    html = read(HTML_FILE)
    check("wiring: loadResponse is defined once and the code block is present",
          html.count("async function loadResponse()") == 1 and len(part(html)) > 800)
    check("wiring: loading the SOC tab also loads the response card",
          "renderSoc();\n  loadResponse();\n  loadSocReport();\n}" in html)
    check("wiring: the mode switch is shown to administrators only",
          "toggle.classList.toggle('hidden', !isAdmin());" in html)
    check("wiring: switching the mode asks for confirmation", "askDialog({ title: 'Switch to '" in html)
    check("wiring: logout clears the new tables", "'socBody', 'socBaseBody', 'socRespBody', 'socPlayBody'" in html)
    check("wiring: the switch listener is registered once",
          html.count("$('socRespToggle').addEventListener('click'") == 1)


def section_safety():
    block = part(read(HTML_FILE))
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "localStorage", "sessionStorage"):
        check("safety: no %s in the response code" % token, token not in block)
    check("safety: response data is rendered with textContent", "textContent" in block)


def section_consistency():
    html = read(HTML_FILE)
    block = part(html)
    ids = set(re.findall(r"\$\('([A-Za-z0-9_]+)'\)", block))
    missing = sorted(i for i in ids if ('id="%s"' % i) not in html)
    if missing:
        print("         missing element ids: " + ", ".join(missing))
    check("consistency: every element id used by the response code exists in the page",
          len(ids) >= 5 and not missing)
    paths = set(re.findall(r"'(/api/soc/[a-z]+)", block))
    api_src = read(API_FILE)
    unknown = sorted(p for p in paths if ('"' + p) not in api_src)
    if unknown:
        print("         unknown API paths: " + ", ".join(unknown))
    check("consistency: the API path used by the response code exists in soc_api.py",
          len(paths) >= 1 and not unknown)
    check("consistency: braces are balanced in the response code", block.count("{") == block.count("}"))
    check("consistency: parentheses are balanced in the response code", block.count("(") == block.count(")"))
    check("consistency: brackets are balanced in the response code", block.count("[") == block.count("]"))


def section_syntax():
    node = shutil.which("node")
    if not node:
        print("  [SKIP] node is not installed, so the page JavaScript syntax was not checked")
        return
    html = read(HTML_FILE)
    scripts = [s for s in re.findall(r"<script[^>]*>(.*?)</script>", html, re.S) if s.strip()]
    check("syntax: the page has an inline script", len(scripts) >= 1)
    tmp = tempfile.mkdtemp(prefix="soc_ui_response_test_")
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
