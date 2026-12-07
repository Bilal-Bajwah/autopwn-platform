import re

LOG_FILE = "/tmp/full_run_m11_2b_fixed.txt"
README_FILE = "README.md"

with open(LOG_FILE) as f:
    log = f.read()

pattern = re.compile(r"RESULT:\s*(\d+)\s*passed,\s*(\d+)\s*failed")
matches = pattern.findall(log)

if not matches:
    raise SystemExit("ERROR: no RESULT lines found in log — aborting, README not touched.")

suite_count = len(matches)
total_passed = sum(int(p) for p, f in matches)
total_failed = sum(int(f) for p, f in matches)

if total_failed != 0:
    raise SystemExit(f"ERROR: {total_failed} checks still failing in the log — fix first, README not touched.")

print(f"Verified clean run: {suite_count} suites, {total_passed} checks, 0 failed.")

with open(README_FILE) as f:
    readme = f.read()

original_readme = readme

# Common phrasing patterns jo pichli auto-update script ne likhe thay, dono try karo
readme = re.sub(r"\d+\s+suites,\s*\d+\s+checks", f"{suite_count} suites, {total_passed} checks", readme)
readme = re.sub(r"\d+\s+suites\s*/\s*\d+\s+checks", f"{suite_count} suites/{total_passed} checks", readme)
readme = re.sub(r"\d+\s+passing\s+suites", f"{suite_count} passing suites", readme)
readme = re.sub(r"\d+\s+passing\s+checks", f"{total_passed} passing checks", readme)

if readme == original_readme:
    print("WARNING: no matching pattern found in README.md — nothing changed automatically.")
    print(f"Manually update README.md with: {suite_count} suites, {total_passed} checks, 0 failed.")
else:
    with open(README_FILE, "w") as f:
        f.write(readme)
    print("README.md updated successfully.")
