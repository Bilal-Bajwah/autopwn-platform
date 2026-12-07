#!/usr/bin/env python3
"""Upgrade the Core Team card (Usman) in static/landing.html. Founder and other tabs stay untouched."""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.expanduser("~/autopwn-platform")
HTML = os.path.join(ROOT, "static", "landing.html")
TEAM_DIR = os.path.join(ROOT, "static", "team")
OUT_PHOTO = os.path.join(TEAM_DIR, "usman.jpg")

failures = 0


def ok(msg):
    print("PASS  " + msg)


def bad(msg):
    global failures
    failures += 1
    print("FAIL  " + msg)


def die(msg):
    print("FAIL  " + msg)
    print("ABORTED: nothing was changed.")
    sys.exit(1)


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def seg(text, a, b):
    i = text.index(a)
    j = text.index(b, i)
    return text[i:j]


def fingerprints(t):
    return {
        "Home/About/Features/Workflow tabs": sha(seg(t, '<section class="page" id="home">', '<section class="page" id="team">')),
        "Founder block": sha(seg(t, '<div class="founder">', '<div class="xp rv">')),
        "Experience + Certifications block": sha(seg(t, '<div class="xp rv">', '<div class="crew rv">')),
        "Contact tab (form)": sha(seg(t, '<section class="page" id="contact">', '</section>')),
        "JavaScript block": sha(t[t.index("<script>"):]),
    }


# ---------------------------------------------------------------- new content
NEW_CSS = '''/* team members (core team cards) */
.mgrid{display:grid;gap:22px}
.mcard{display:grid;grid-template-columns:230px 1fr;gap:34px;align-items:center;background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:28px;transition:.3s}
.mcard:hover{border-color:var(--cy);box-shadow:0 10px 40px rgba(0,229,255,.15)}
.mphoto{position:relative;padding:5px;border-radius:14px;background:linear-gradient(135deg,var(--cy),rgba(0,229,255,.05) 45%,var(--cy2));box-shadow:0 0 36px rgba(0,229,255,.25)}
.mphoto img{display:block;width:100%;height:auto;border-radius:10px}
.mphoto .ph{display:none;min-height:280px;align-items:center;justify-content:center;font-size:56px;font-weight:900;color:var(--cy);background:#07101c;border-radius:10px}
.mcard .role{font-size:11px;letter-spacing:3px;margin-bottom:12px}
.mcard h3{font-size:26px;margin:0 0 12px}
.mcard h3 span{color:var(--cy)}
.mcard p{color:var(--mut);font-size:14.5px;line-height:1.75}
.mcard .mailline{margin:18px 0}
.mcard .mailline a{overflow-wrap:anywhere}
.mcard .btns{margin-top:0}
.mcard .btn{padding:12px 20px;font-size:12px}
@media(max-width:900px){.mcard{grid-template-columns:1fr;gap:22px;padding:22px;text-align:center}.mphoto{max-width:260px;margin:0 auto}.mcard .mailline{justify-content:center;flex-wrap:wrap}.mcard .btns{justify-content:center}}
'''

NEW_CREW = '''<div class="crew rv">
   <h4 class="mono">CORE TEAM</h4>
   <div class="mgrid">
    <div class="mcard" id="member-usman">
     <div class="mphoto">
      <img src="/static/team/usman.jpg" alt="Mohammad Usman Allam" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'">
      <div class="ph">MU</div>
     </div>
     <div>
      <span class="role mono">DEVELOPER &amp; PROJECT ASSISTANT</span>
      <h3>Mohammad Usman <span>Allam</span></h3>
      <p>Mohammad Usman Allam is a developer and project assistant on the AutoPwn Platform team. He contributes to the development of platform features, supports the testing of the scanning and reporting workflow, and helps validate scan results so that the findings presented to users are accurate and dependable. He also maintains the project documentation, keeping the platform well organized and straightforward for the team to build upon. Combining careful attention to detail with a steady commitment to quality, he helps the core team deliver a reliable and professional security product.</p>
      <div class="mailline"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00e5ff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg><a href="https://mail.google.com/mail/?view=cm&amp;fs=1&amp;to=usmanallam76@gmail.com" target="_blank" rel="noopener noreferrer">usmanallam76@gmail.com</a></div>
      <div class="btns">
       <a class="btn p" href="https://www.linkedin.com/in/usman-mian-935a84453" target="_blank" rel="noopener noreferrer">LINKEDIN</a>
       <a class="btn" href="https://github.com/mianallam" target="_blank" rel="noopener noreferrer">GITHUB</a>
      </div>
     </div>
    </div>
   </div>
  </div>'''

CSS_ANCHOR = "/* experience + certifications */"
CREW_RE = re.compile(
    r'<div class="crew rv">(?:(?!<div class="crew rv">).)*?</p>\s*</div>\s*</div>\s*</div>',
    re.S,
)

# ---------------------------------------------------------------- step 1: locate the source photo
print("=== STEP 1: locate Usman's photo ===")
src = sys.argv[1] if len(sys.argv) > 1 else None
if not src:
    exts = (".jpg", ".jpeg", ".png", ".webp")
    cands = [p for p in glob.glob(os.path.expanduser("~/Downloads/*2026-12-05*")) if p.lower().endswith(exts)]
    if len(cands) > 1:
        narrowed = [p for p in cands if "10.54.16" in p]
        if narrowed:
            cands = narrowed
    if len(cands) != 1:
        print("Candidates found: %d" % len(cands))
        for c in cands:
            print("   " + c)
        die('Could not pick exactly one photo. Re-run with: python3 patch_team.py "/full/path/to/photo.jpeg"')
    src = cands[0]
if not os.path.isfile(src):
    die("Photo not found: " + src)
ok("source photo: " + src)

# ---------------------------------------------------------------- step 2: read-only checks on the HTML
print("=== STEP 2: pre-checks on landing.html (read-only) ===")
with open(HTML, encoding="utf-8") as fh:
    html = fh.read()

if 'class="mcard"' in html:
    die("Patch already applied (class mcard exists).")
if html.count('<div class="crew rv">') != 1:
    die("crew marker count is %d, expected 1" % html.count('<div class="crew rv">'))
ok("crew marker found exactly once")

found = list(CREW_RE.finditer(html))
if len(found) != 1:
    die("old crew block matched %d times, expected 1" % len(found))
m = found[0]
old_block = m.group(0)
if "Usman Allam" not in old_block or 'class="av mono">MU' not in old_block or len(old_block) > 1500 or 'id="contact"' in old_block:
    die("old crew block does not look like the expected Usman card")
ok("old Usman card matched exactly once (%d chars)" % len(old_block))

if html.count(CSS_ANCHOR) != 1:
    die("CSS anchor count is %d, expected 1" % html.count(CSS_ANCHOR))
ok("CSS insertion point found exactly once")

if NEW_CREW.count("<div") != NEW_CREW.count("</div"):
    die("new card HTML has unbalanced div tags")
ok("new card HTML is balanced")

before = fingerprints(html)
opens_before = html.count("<div")
closes_before = html.count("</div")

# ---------------------------------------------------------------- step 3: process the photo
print("=== STEP 3: prepare photo ===")
os.makedirs(TEAM_DIR, exist_ok=True)
if os.path.exists(OUT_PHOTO):
    os.chmod(OUT_PHOTO, 0o644)
done = False
for q in ("82", "72", "62"):
    r = subprocess.run(
        ["convert", src, "-auto-orient", "-strip", "-resize", "600x>", "-quality", q, "-interlace", "Plane", OUT_PHOTO],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        die("ImageMagick failed: " + r.stderr.strip())
    if os.path.getsize(OUT_PHOTO) <= 150000:
        done = True
        break
os.chmod(OUT_PHOTO, 0o644)
size = os.path.getsize(OUT_PHOTO)
dims = subprocess.run(["identify", "-format", "%wx%h", OUT_PHOTO], capture_output=True, text=True).stdout.strip()
if size <= 200000:
    ok("photo saved: static/team/usman.jpg  %s  %d KB  (quality %s)" % (dims, size // 1024, q))
else:
    bad("photo is large: %d KB" % (size // 1024))

# ---------------------------------------------------------------- step 4: backup
print("=== STEP 4: backup ===")
n = 4
while os.path.exists(HTML + ".bak" + str(n)):
    n += 1
BAK = HTML + ".bak" + str(n)
shutil.copy2(HTML, BAK)
with open(BAK, encoding="utf-8") as fh:
    if sha(fh.read()) == sha(html):
        ok("backup created: " + os.path.relpath(BAK, ROOT))
    else:
        die("backup does not match the original")

# ---------------------------------------------------------------- step 5: apply the patch
print("=== STEP 5: apply patch ===")
new = html[:m.start()] + NEW_CREW + html[m.end():]
new = new.replace(CSS_ANCHOR, NEW_CSS + CSS_ANCHOR, 1)
tmp = HTML + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(new)
os.replace(tmp, HTML)
ok("landing.html written")

# ---------------------------------------------------------------- step 6: verify
print("=== STEP 6: verify ===")
with open(HTML, encoding="utf-8") as fh:
    after_html = fh.read()
after = fingerprints(after_html)
for k in before:
    if before[k] == after[k]:
        ok("unchanged: " + k)
    else:
        bad("CHANGED (must not): " + k)

checks = [
    ("new card present once", after_html.count('id="member-usman"') == 1),
    ("old MU circle removed", 'class="av mono">MU' not in after_html),
    ("photo path referenced once", after_html.count("/static/team/usman.jpg") == 1),
    ("CSS block present once", after_html.count("/* team members (core team cards) */") == 1),
    ("LinkedIn link present", "https://www.linkedin.com/in/usman-mian-935a84453" in after_html),
    ("GitHub link present", "https://github.com/mianallam" in after_html),
    ("Email link present", "to=usmanallam76@gmail.com" in after_html),
    ("div tags still balanced (whole file)",
     (after_html.count("<div") - after_html.count("</div")) == (opens_before - closes_before)),
]
for label, cond in checks:
    if cond:
        ok(label)
    else:
        bad(label)

if failures:
    shutil.copy2(BAK, HTML)
    print("")
    print("RESULT: %d check(s) FAILED. landing.html was restored from %s" % (failures, os.path.basename(BAK)))
    sys.exit(1)

print("")
print("RESULT: ALL CHECKS PASSED. Rollback command if ever needed: cp %s %s" % (BAK, HTML))
