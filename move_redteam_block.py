import re
import sys

HTML_FILE = "templates/index.html"

with open(HTML_FILE) as f:
    content = f.read()

RT_START_MARK = "/* autopwn-redteam-card */"
RT_END_MARK = "/* end autopwn-redteam-card */"
TARGET_END_MARK = "/* ---------------- Target requests and whitelist ---------------- */"

rt_start = content.find(RT_START_MARK)
rt_end = content.find(RT_END_MARK)

if rt_start == -1 or rt_end == -1:
    sys.exit("ERROR: redteam markers not found — aborting, no changes written.")

rt_end_full = rt_end + len(RT_END_MARK)
redteam_block = content[rt_start:rt_end_full]

before = content[:rt_start]
after = content[rt_end_full:]
content_without_rt = before + after

insert_pos = content_without_rt.find(TARGET_END_MARK)
if insert_pos == -1:
    sys.exit("ERROR: target-requests end marker not found — aborting, no changes written.")

line_end = content_without_rt.find("\n", insert_pos)
line_end = len(content_without_rt) if line_end == -1 else line_end + 1

new_content = (
    content_without_rt[:line_end]
    + "\n" + redteam_block + "\n"
    + content_without_rt[line_end:]
)

# cosmetic: zyada blank lines collapse kar do
new_content = re.sub(r"\n{4,}", "\n\n\n", new_content)

with open(HTML_FILE, "w") as f:
    f.write(new_content)

print("OK: redteam block moved.")
print("Old file length:", len(content), "New file length:", len(new_content))
