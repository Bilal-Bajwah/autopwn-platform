"""Offline checks: Nikto command uses only options that Nikto 2.6.x understands."""
import scanner.nikto_scan as n

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

cmd = n._build_nikto_cmd("http://10.0.0.5:80", "123")
flat = " ".join(cmd)
check("no -UserAgent option", "-UserAgent" not in cmd)
check("no -addheader option", "-addheader" not in cmd)
check("no -cookies option", "-cookies" not in cmd)
check("user agent sent via -Add-header", any(c.startswith("User-Agent: ") for c in cmd) and "-Add-header" in cmd)
check("target and tuning present", "-h" in cmd and "http://10.0.0.5:80" in cmd and "-Tuning" in cmd)
check("non-interactive", "-nointeractive" in cmd)
check("every option that needs a value has one",
      all(not c.startswith("-") for c in cmd[cmd.index("-h") + 1:cmd.index("-h") + 2]))

old_h, old_a = n.CFG.get("custom_headers"), n.CFG.get("auth")
try:
    n.CFG["custom_headers"] = {"X-Test": "1"}
    n.CFG["auth"] = {"type": "cookie", "cookie": "sid=abc"}
    c2 = n._build_nikto_cmd("http://10.0.0.5:80", "123")
    check("custom header passed with -Add-header", "X-Test: 1" in c2)
    check("cookie passed as a Cookie header", "Cookie: sid=abc" in c2)
    check("no unknown options with auth", "-cookies" not in c2 and "-addheader" not in c2)
finally:
    n.CFG["custom_headers"], n.CFG["auth"] = old_h, old_a

print(f"RESULT: {passed} passed, {failed} failed")
