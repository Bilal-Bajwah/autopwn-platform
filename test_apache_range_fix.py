"""Offline checks for fix_apache_range_dos: module enable, configtest, auto-rollback (no network)."""
import fix_library as fl

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

def ok_of(r):
    if isinstance(r, dict):
        for k in ("success", "ok", "status"):
            if isinstance(r.get(k), bool): return r[k]
        for v in r.values():
            if isinstance(v, bool): return v
    if isinstance(r, (tuple, list)):
        for v in r:
            if isinstance(v, bool): return v
    return None

class _C:
    def close(self): pass

def run(original, configtest_code=0, restart_codes=(0, 0)):
    cmds, writes = [], []
    restarts = list(restart_codes)
    def fake_exec(client, cmd, use_sudo=True):
        cmds.append(cmd)
        if cmd == "apache2ctl configtest": return "", "Syntax", configtest_code
        if cmd == "service apache2 restart": return "", "", restarts.pop(0) if restarts else 0
        return "", "", 0
    saved = (fl.ssh_connect, fl.read_remote_file, fl.write_remote_file, fl.ssh_exec)
    fl.ssh_connect = lambda ip: _C()
    fl.read_remote_file = lambda c, p: original
    fl.write_remote_file = lambda c, p, content: (writes.append(content) or True)
    fl.ssh_exec = fake_exec
    try:
        r = fl.fix_apache_range_dos("x")
    finally:
        fl.ssh_connect, fl.read_remote_file, fl.write_remote_file, fl.ssh_exec = saved
    return r, cmds, writes

ORIG = "ServerRoot /etc/apache2\\n"

r, cmds, writes = run(ORIG)
i = [cmds.index(c) if c in cmds else -1 for c in ("a2enmod headers", "apache2ctl configtest", "service apache2 restart")]
check("order: a2enmod -> configtest -> restart", -1 not in i and i == sorted(i))
check("final config has the mitigation", writes and "RequestHeader unset Range" in writes[-1])
check("success reported", ok_of(r) is True)

r, cmds, writes = run(ORIG, configtest_code=1)
check("configtest fail: original restored", writes and writes[-1] == ORIG)
check("configtest fail: no restart attempted", "service apache2 restart" not in cmds)
check("configtest fail: failure reported", ok_of(r) is False)

r, cmds, writes = run(ORIG, restart_codes=(1, 0))
check("restart fail: original restored", writes and writes[-1] == ORIG)
check("restart fail: apache restarted again", cmds.count("service apache2 restart") == 2)
check("restart fail: failure reported", ok_of(r) is False)

r, cmds, writes = run(ORIG + "# --- AutoPwn Range DoS Mitigation ---\\nRequestHeader unset Range\\n")
check("already applied: nothing written", writes == [])
check("already applied: success reported", ok_of(r) is True)

print(f"RESULT: {passed} passed, {failed} failed")
