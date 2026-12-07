#!/usr/bin/env python3
"""Checks that the Red Team tab is separate from SOC and role-gated."""
import os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
html = open(os.path.join(ROOT, 'templates', 'index.html'), encoding='utf-8').read()
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print('FAIL:', name)


i_soc = html.find('id="v-soc"')
i_rt = html.find('id="v-redteam"')
i_audit = html.find('id="v-audit"')
check('v-redteam section exists', i_rt > 0)
check('section order soc < redteam < audit', 0 < i_soc < i_rt < i_audit)
soc = html[i_soc:i_rt] if i_rt > i_soc else ''
rt = html[i_rt:i_audit] if i_audit > i_rt else ''
for ident in ('rtCard', 'rtBody', 'rtDetail', 'rtBuild', 'rtState', 'rtRefresh', 'rtScanId', 'rtTarget'):
    check('%s is inside the Red Team section' % ident, 'id="%s"' % ident in rt)
    check('%s is not inside the SOC section' % ident, 'id="%s"' % ident not in soc)
    check('%s id is unique' % ident, html.count('id="%s"' % ident) == 1)
check('nav button for redteam', 'data-view="redteam" id="navRedteam"' in html)
m = re.search(r'^const canRedteam = .*$', html, re.M)
check('canRedteam defined', bool(m))
line = m.group(0) if m else ''
check('canRedteam allows admin', 'isAdmin()' in line)
check('canRedteam allows senior_offensive', 'senior_offensive' in line)
check('canRedteam does not use roleEnds (no junior)', 'roleEnds' not in line)
check('view gate uses canRedteam', "view === 'redteam' && !canRedteam()" in html)
check('nav toggled by canRedteam', "$('navRedteam').classList.toggle('hidden', !canRedteam())" in html)
a = html.find('async function loadSoc()')
b = html.find('async function socAction')
check('loadSoc found', 0 < a < b)
check('loadSoc no longer calls loadRedteam', 'loadRedteam' not in html[a:b])
check('tab click loads the plans', "$('navRedteam').addEventListener('click'" in html)

node = shutil.which('node')
if node:
    scripts = re.findall(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', html, re.S)
    ok = True
    for n, js in enumerate(scripts):
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as f:
            f.write(js)
        r = subprocess.run([node, '--check', f.name], capture_output=True, text=True)
        os.unlink(f.name)
        if r.returncode != 0:
            ok = False
            print(r.stderr[:400])
    check('inline JavaScript passes node --check', ok)

try:
    import redteam_api
    roles = [str(x) for x in redteam_api.BUILD_RUN_ROLES]
    check('backend BUILD_RUN_ROLES has no junior_offensive', 'junior_offensive' not in roles)
    check('backend BUILD_RUN_ROLES keeps admin and senior_offensive', 'admin' in roles and 'senior_offensive' in roles)
except Exception as exc:
    check('redteam_api importable (%s)' % exc, False)

print('RESULT: %d passed, %d failed' % (passed, failed))
sys.exit(1 if failed else 0)
