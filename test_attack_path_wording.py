"""Regression suite: attack path graph describes remediation and exposure, not exploitation."""
import sys

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("  ok   - " + name)
    else:
        failed += 1
        print("  FAIL - " + name)


with open("attack_path_engine.py", encoding="utf-8") as handle:
    src = handle.read()

check("shell access wording removed", "Shell Access Obtained" not in src)
check("exploit node type removed", '"type": "exploit"' not in src)
check("remediation nodes no longer carry T1210 tag", '"mitre": "T1210' not in src)
check("COMPROMISED status text removed", "'COMPROMISED'" not in src)
check("Successful Exploits label removed", "Successful Exploits:" not in src)
check("remediation node type present", '"type": "remediation"' in src)
check("exposure node type present", '"type": "exposure"' in src)
check("summary exposes the exposed flag", '"exposed": exposed' in src)
check("summary exposes remediation_applied", '"remediation_applied"' in src)

try:
    import attack_path_engine as ape
    kc = ape._kill_chain_mapping([{"type": "service"}, {"type": "service"},
                                  {"type": "vulnerability"}, {"type": "remediation"},
                                  {"type": "exposure"}])
    check("kill chain counts services as reconnaissance", kc.get("Reconnaissance") == 2)
    check("kill chain counts vulnerabilities", kc.get("Weaponization") == 1)
    check("kill chain has no exploitation stages", "Exploitation" not in kc and "Actions" not in kc)
    check("kill chain ignores remediation nodes", sum(kc.values()) == 3)
    edges = [{"source": "a", "target": "b"}, {"source": "b", "target": "exposure"}]
    check("critical path reaches the exposure node", ape._find_critical_path([], edges, "a", "exposure") == ["a", "b", "exposure"])
    check("critical path is empty without an end node", ape._find_critical_path([], [], "a", None) == [])
    mc = ape._monte_carlo_paths([], edges, "a", None)
    check("monte carlo without end node returns zero", mc.get("success_rate") == 0.0)
except Exception as exc:  # noqa: BLE001
    check("attack_path_engine behaviour checks (%s)" % exc, False)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
