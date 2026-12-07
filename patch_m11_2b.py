#!/usr/bin/env python3
"""m11_2b: move the Redteam card out of the SOC tab into its own Red Team tab
(visible only to admin and senior_offensive) and tighten the backend roles."""
import os, re, shutil, sys, time

ROOT = os.path.expanduser('~/autopwn-platform')
IDX = os.path.join(ROOT, 'templates', 'index.html')
API = os.path.join(ROOT, 'redteam_api.py')
RUN = os.path.join(ROOT, 'run_tests.sh')
BK = os.path.join(ROOT, 'backups', 'm11_2b-' + time.strftime('%Y%m%d-%H%M%S'))
os.makedirs(BK, exist_ok=True)
for p in (IDX, API, RUN):
    if os.path.exists(p):
        shutil.copy2(p, BK)
print('Backups in', BK)


def fail(msg):
    print('FAILED:', msg)
    print('index.html was NOT modified.')
    sys.exit(1)


html = open(IDX, encoding='utf-8').read()
if 'id="v-redteam"' in html:
    fail('patch already applied (v-redteam exists)')


def once(text, anchor, label):
    n = text.count(anchor)
    if n != 1:
        fail('anchor "%s" found %d times (expected 1)' % (label, n))


# 1. role helper
a1 = "const canScan = () => isAdmin() || roleEnds('_offensive');"
once(html, a1, 'canScan')
html = html.replace(a1, a1 + "\nconst canRedteam = () => isAdmin() || (!!me && me.role === 'senior_offensive');", 1)

# 2. nav button
a2 = '    <button data-view="soc" id="navSoc">SOC</button>'
once(html, a2, 'navSoc button')
html = html.replace(a2, a2 + '\n    <button data-view="redteam" id="navRedteam" class="hidden">Red Team</button>', 1)

# 3. view gate
a3 = "|| (view === 'soc' && !canSoc())) view = 'overview';"
once(html, a3, 'view gate')
html = html.replace(a3, "|| (view === 'soc' && !canSoc()) || (view === 'redteam' && !canRedteam())) view = 'overview';", 1)

# 4. nav visibility toggle
a4 = "  $('navSoc').classList.toggle('hidden', !canSoc());"
once(html, a4, 'navSoc toggle')
html = html.replace(a4, a4 + "\n  $('navRedteam').classList.toggle('hidden', !canRedteam());", 1)

# 5. cut the card out of the SOC section
card_start_marker = '      <div class="card" id="rtCard">'
card_end_marker = '        <div id="rtDetail"></div>\n      </div>\n'
once(html, card_start_marker, 'rtCard start')
s = html.find(card_start_marker)
e = html.find(card_end_marker, s)
if e < 0:
    fail('rtCard end marker not found')
e += len(card_end_marker)
soc_s = html.find('id="v-soc"')
audit_s = html.find('<section class="pane hidden" id="v-audit">')
if not (soc_s < s < e < audit_s):
    fail('rtCard is not inside the SOC section as expected')
card = html[s:e]
html = html[:s] + html[e:]

# 6. new section before the audit section
a6 = '    <section class="pane hidden" id="v-audit">'
once(html, a6, 'audit section')
section = '    <section class="pane hidden" id="v-redteam">\n' + card + '    </section>\n\n'
html = html.replace(a6, section + a6, 1)

# 7. stop loading the card from loadSoc
a7 = '  loadAi();\n  loadRedteam();\n  renderSoc();'
once(html, a7, 'loadSoc redteam call')
html = html.replace(a7, '  loadAi();\n  renderSoc();', 1)

# 8. load when the tab is opened
a8 = '/* end autopwn-redteam-card */'
once(html, a8, 'redteam block end')
html = html.replace(a8, a8 + "\n$('navRedteam').addEventListener('click', function () { if (canRedteam()) loadRedteam(); });", 1)

open(IDX, 'w', encoding='utf-8').write(html)
print('index.html patched: Red Team tab created, card moved out of SOC.')

# 9. backend: only admin and senior_offensive may build/run plans
if os.path.exists(API):
    src = open(API, encoding='utf-8').read()
    m = re.search(r'^BUILD_RUN_ROLES\s*=.*$', src, re.M)
    if not m:
        print('NOTE: BUILD_RUN_ROLES line not found in redteam_api.py - check it manually.')
    else:
        line = m.group(0)
        if line.rstrip().endswith(('(', '[', '{')):
            print('NOTE: BUILD_RUN_ROLES is multi-line - remove junior_offensive from it manually.')
        else:
            new = re.sub(r'''\s*["']junior_offensive["']\s*,''', '', line)
            if new == line:
                new = re.sub(r'''\s*,\s*["']junior_offensive["']''', '', line)
            if new == line:
                print('NOTE: junior_offensive not in BUILD_RUN_ROLES line (already tight?):', line)
            else:
                open(API, 'w', encoding='utf-8').write(src.replace(line, new, 1))
                print('redteam_api.py:', line, '->', new)

# 10. register the new suite
if os.path.exists(RUN):
    lines = open(RUN, encoding='utf-8').read().split('\n')
    done = False
    for i, l in enumerate(lines):
        if l.startswith('for suite in'):
            if 'test_redteam_tab' in l:
                done = True
            elif l.rstrip().endswith('; do'):
                lines[i] = l.rstrip()[:-4].rstrip() + ' test_redteam_tab; do'
                done = True
            break
    if done:
        open(RUN, 'w', encoding='utf-8').write('\n'.join(lines))
        print('run_tests.sh: test_redteam_tab registered.')
    else:
        print('NOTE: could not register test_redteam_tab in run_tests.sh automatically.')
print('DONE')
