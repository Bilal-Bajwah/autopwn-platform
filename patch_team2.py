#!/usr/bin/env python3
"""Rebuild the CORE TEAM block (Usman + Ali) in static/landing.html.
Works whether the old MU card or the new Usman card is currently in the file.
Founder, Experience, Contact and every other tab stay untouched."""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys

from PIL import Image

ROOT = os.path.expanduser("~/autopwn-platform")
HTML = os.path.join(ROOT, "static", "landing.html")
TEAM_DIR = os.path.join(ROOT, "static", "team")
USMAN_OUT = os.path.join(TEAM_DIR, "usman.jpg")
ALI_OUT = os.path.join(TEAM_DIR, "ali.jpg")
TMP_PNG = "/tmp/ali_clean.png"

failures = 0


def ok(msg):
    print("PASS  " + msg)


def bad(msg):
    global failures
    failures += 1
    print("FAIL  " + msg)


def die(msg):
    print("FAIL  " + msg)
    print("ABORTED: landing.html was not changed.")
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


MAIL_SVG = ('<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00e5ff" stroke-width="2" '
            'stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/>'
            '<path d="m3 7 9 6 9-6"/></svg>')

CARD = '''    <div class="mcard" id="##ID##">
     <div class="mphoto">
      <img src="##PHOTO##" alt="##FULL##" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'">
      <div class="ph">##INI##</div>
     </div>
     <div>
      <span class="role mono">DEVELOPER &amp; PROJECT ASSISTANT</span>
      <h3>##FIRST## <span>##LAST##</span></h3>
      <p>##BIO##</p>
      <div class="mailline">##SVG##<a href="https://mail.google.com/mail/?view=cm&amp;fs=1&amp;to=##EMAIL##" target="_blank" rel="noopener noreferrer">##EMAIL##</a></div>
      <div class="btns">
       <a class="btn p" href="##LI##" target="_blank" rel="noopener noreferrer">LINKEDIN</a>
       <a class="btn" href="##GH##" target="_blank" rel="noopener noreferrer">GITHUB</a>
      </div>
     </div>
    </div>
'''

MEMBERS = [
    {
        "id": "member-usman", "photo": "/static/team/usman.jpg", "full": "Mohammad Usman Allam", "ini": "MU",
        "first": "Mohammad Usman", "last": "Allam",
        "bio": ("Mohammad Usman Allam is a developer and project assistant on the AutoPwn Platform team, where his work "
                "centres on quality, accuracy and documentation. He contributes to the development of platform features and "
                "supports the testing of the scanning and reporting workflow, checking that each stage behaves as designed "
                "before it reaches users. A key part of his role is validating scan results, confirming that the findings, "
                "risk ratings and remediation guidance presented by the platform are accurate and dependable. He also "
                "prepares and maintains the project documentation, so that the architecture, procedures and decisions behind "
                "the platform remain clearly recorded and easy for the whole team to follow. Working closely with the founder "
                "and fellow developers, he gives constructive feedback on changes and helps resolve issues quickly, which "
                "keeps the team's work coordinated and consistent. Combining careful attention to detail with a steady "
                "commitment to quality, he helps the core team deliver a reliable, well organized and professional security product."),
        "email": "usmanallam76@gmail.com",
        "li": "https://www.linkedin.com/in/usman-mian-935a84453",
        "gh": "https://github.com/mianallam",
    },
    {
        "id": "member-ali", "photo": "/static/team/ali.jpg", "full": "Ali Ahmad", "ini": "AA",
        "first": "Ali", "last": "Ahmad",
        "bio": ("Ali Ahmad is a developer and project assistant on the AutoPwn Platform team, focused on turning the "
                "platform's design into dependable, working features. He contributes to the implementation of platform "
                "functionality, assists with the integration of its scanning, risk assessment and remediation components, and "
                "helps the team identify and resolve defects during development. He takes part in testing new changes to make "
                "sure that existing behaviour continues to work as intended, and he helps keep the codebase clean, consistent "
                "and maintainable. Alongside his development work he provides day-to-day project support, helping to "
                "coordinate tasks and keep delivery on schedule. Dependable and detail-oriented, he is a valued member of the "
                "core team."),
        "email": "malikaliahmad138@gmail.com",
        "li": "https://www.linkedin.com/in/malikaliahmad360/",
        "gh": "https://github.com/AliAhmad2005",
    },
]


def build_crew():
    cards = ""
    for m in MEMBERS:
        c = CARD
        for key, val in (("##ID##", m["id"]), ("##PHOTO##", m["photo"]), ("##FULL##", m["full"]), ("##INI##", m["ini"]),
                         ("##FIRST##", m["first"]), ("##LAST##", m["last"]), ("##BIO##", m["bio"]),
                         ("##EMAIL##", m["email"]), ("##LI##", m["li"]), ("##GH##", m["gh"]), ("##SVG##", MAIL_SVG)):
            c = c.replace(key, val)
        cards += c
    return ('<div class="crew rv">\n   <h4 class="mono">CORE TEAM</h4>\n   <div class="mgrid">\n'
            + cards + '   </div>\n  </div>')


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
CSS_MARK = "/* team members (core team cards) */"
CSS_ANCHOR = "/* experience + certifications */"
CREW_RE = re.compile(r'(<div class="crew rv">.*?)(\s*</div></section>\s*<section class="page" id="contact">)', re.S)


def find_photo(argv_val, pattern, label):
    if argv_val:
        if not os.path.isfile(argv_val):
            die(label + " photo not found: " + argv_val)
        return argv_val
    exts = (".jpg", ".jpeg", ".png", ".webp")
    cands = [p for p in glob.glob(os.path.expanduser("~/Downloads/*" + pattern + "*")) if p.lower().endswith(exts)]
    if len(cands) != 1:
        print("Candidates for %s: %d" % (label, len(cands)))
        for c in cands:
            print("   " + c)
        die("Could not pick exactly one %s photo. Pass the path as an argument." % label)
    return cands[0]


def px(img, fx, fy):
    w, h = img.size
    return img.convert("RGB").getpixel((int(w * fx), int(h * fy)))


# ---------------------------------------------------------------- STEP 1: photos
print("=== STEP 1: locate photos ===")
ali_src = find_photo(sys.argv[1] if len(sys.argv) > 1 else None, "11.17.30", "Ali")
ok("Ali photo: " + ali_src)
need_usman = not os.path.isfile(USMAN_OUT)
if need_usman:
    usman_src = find_photo(sys.argv[2] if len(sys.argv) > 2 else None, "10.54.16", "Usman")
    ok("Usman photo: " + usman_src)
else:
    usman_src = None
    ok("Usman photo already prepared: static/team/usman.jpg (reused)")

# ---------------------------------------------------------------- STEP 2: read-only checks
print("=== STEP 2: pre-checks on landing.html (read-only) ===")
with open(HTML, encoding="utf-8") as fh:
    html = fh.read()
if html.count('<div class="crew rv">') != 1:
    die("crew marker count is %d, expected 1" % html.count('<div class="crew rv">'))
ok("crew marker found exactly once")
found = list(CREW_RE.finditer(html))
if len(found) != 1:
    die("crew block matched %d times, expected 1" % len(found))
m = found[0]
old_block = m.group(1)
if not ('class="av mono">MU' in old_block or 'id="member-usman"' in old_block):
    die("crew block does not look like the expected Usman card")
if len(old_block) > 6000 or 'id="contact"' in old_block or "<section" in old_block:
    die("crew block is unexpectedly large")
state = "new Usman card" if 'id="member-usman"' in old_block else "old MU card"
ok("current CORE TEAM block matched exactly once (%s, %d chars)" % (state, len(old_block)))
has_css = CSS_MARK in html
if not has_css and html.count(CSS_ANCHOR) != 1:
    die("CSS anchor count is %d, expected 1" % html.count(CSS_ANCHOR))
ok("CSS: " + ("team card styles already present" if has_css else "insertion point found once"))
new_crew = build_crew()
if new_crew.count("<div") != new_crew.count("</div"):
    die("new CORE TEAM HTML has unbalanced div tags")
ok("new CORE TEAM HTML is balanced")
before = fingerprints(html)
net_before = html.count("<div") - html.count("</div")

# ---------------------------------------------------------------- STEP 3: process photos
print("=== STEP 3: prepare photos ===")
os.makedirs(TEAM_DIR, exist_ok=True)


def save_jpeg(src, out, label):
    if os.path.exists(out):
        os.chmod(out, 0o644)
    q = "82"
    for q in ("82", "72", "62"):
        r = subprocess.run(["convert", src, "-background", "white", "-flatten", "-auto-orient", "-strip",
                            "-resize", "600x>", "-quality", q, "-interlace", "Plane", out],
                           capture_output=True, text=True)
        if r.returncode != 0:
            die("ImageMagick failed for %s: %s" % (label, r.stderr.strip()))
        if os.path.getsize(out) <= 150000:
            break
    os.chmod(out, 0o644)
    dims = subprocess.run(["identify", "-format", "%wx%h", out], capture_output=True, text=True).stdout.strip()
    ok("%s saved: %s  %s  %d KB (quality %s)" % (label, os.path.relpath(out, ROOT), dims, os.path.getsize(out) // 1024, q))


if need_usman:
    save_jpeg(usman_src, USMAN_OUT, "Usman photo")

# Ali: the source JPEG has a checkerboard pattern baked into the background. Flood-fill it to white from the edges.
with Image.open(ali_src) as im:
    W, H = im.size
cmd = ["convert", ali_src, "-fuzz", "22%", "-fill", "white"]
for x in list(range(3, W - 1, max(W // 12, 1))) + [W - 4]:
    cmd += ["-draw", "color %d,3 floodfill" % x]
for y in range(int(H * 0.05), int(H * 0.5), max(H // 9, 1)):
    cmd += ["-draw", "color 3,%d floodfill" % y, "-draw", "color %d,%d floodfill" % (W - 4, y)]
cmd.append(TMP_PNG)
r = subprocess.run(cmd, capture_output=True, text=True)
if r.returncode != 0:
    die("background cleanup failed: " + r.stderr.strip())
save_jpeg(TMP_PNG, ALI_OUT, "Ali photo")

with Image.open(ALI_OUT) as chk:
    corners = [px(chk, 0.01, 0.01), px(chk, 0.99, 0.01), px(chk, 0.01, 0.30), px(chk, 0.99, 0.30)]
    suit = px(chk, 0.20, 0.92)
    skin = px(chk, 0.50, 0.40)
if all(min(c) >= 245 for c in corners):
    ok("Ali background is clean white at all 4 edge samples")
else:
    bad("Ali background still has non-white pixels at the edges: %s" % corners)
if max(suit) < 90:
    ok("Ali suit is still dark (not damaged by the cleanup): %s" % (suit,))
else:
    bad("Ali suit looks too bright, cleanup leaked into the suit: %s" % (suit,))
if min(skin) < 235:
    ok("Ali face area is intact: %s" % (skin,))
else:
    bad("Ali face area looks washed out: %s" % (skin,))
if failures:
    print("")
    print("RESULT: photo checks FAILED. landing.html was NOT changed.")
    sys.exit(1)

# ---------------------------------------------------------------- STEP 4: backup
print("=== STEP 4: backup ===")
n = 4
while os.path.exists(HTML + ".bak" + str(n)):
    n += 1
BAK = HTML + ".bak" + str(n)
shutil.copy2(HTML, BAK)
with open(BAK, encoding="utf-8") as fh:
    if sha(fh.read()) != sha(html):
        die("backup does not match the original")
ok("backup created: " + os.path.relpath(BAK, ROOT))

# ---------------------------------------------------------------- STEP 5: apply
print("=== STEP 5: apply patch ===")
new = html[:m.start()] + new_crew + html[m.end(1):]
if not has_css:
    new = new.replace(CSS_ANCHOR, NEW_CSS + CSS_ANCHOR, 1)
tmp = HTML + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(new)
os.replace(tmp, HTML)
ok("landing.html written")

# ---------------------------------------------------------------- STEP 6: verify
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
    ("Usman card present once", after_html.count('id="member-usman"') == 1),
    ("Ali card present once", after_html.count('id="member-ali"') == 1),
    ("old MU circle removed", 'class="av mono">MU' not in after_html),
    ("Usman photo path referenced once", after_html.count("/static/team/usman.jpg") == 1),
    ("Ali photo path referenced once", after_html.count("/static/team/ali.jpg") == 1),
    ("team CSS present once", after_html.count(CSS_MARK) == 1),
    ("Usman LinkedIn / GitHub / email present",
     all(s in after_html for s in ("https://www.linkedin.com/in/usman-mian-935a84453", "https://github.com/mianallam", "to=usmanallam76@gmail.com"))),
    ("Ali LinkedIn / GitHub / email present",
     all(s in after_html for s in ("https://www.linkedin.com/in/malikaliahmad360/", "https://github.com/AliAhmad2005", "to=malikaliahmad138@gmail.com"))),
    ("two member cards in total", after_html.count('class="mcard"') == 2),
    ("div tags still balanced (whole file)", (after_html.count("<div") - after_html.count("</div")) == net_before),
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
print("RESULT: ALL CHECKS PASSED. Rollback (only if you dislike the result): cp %s %s" % (BAK, HTML))
