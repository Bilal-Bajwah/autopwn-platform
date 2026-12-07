"""Offline checks for fix_library.ssh_exec (no network): command shape, quoting, shell syntax."""
import subprocess
import fix_library as fl

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

class _Ch:
    def recv_exit_status(self): return 0
class _Out:
    channel = _Ch()
    def read(self): return b""
class _Client:
    def __init__(self): self.cmd = None
    def exec_command(self, cmd, timeout=None):
        self.cmd = cmd
        return None, _Out(), _Out()

def sh_ok(cmd):
    return subprocess.run(["sh", "-n", "-c", cmd]).returncode == 0

c = _Client()
fl.ssh_exec(c, "service apache2 restart || true")
check("sudo path uses sh -c", "sudo -S sh -c" in c.cmd)
check("service() shim present", "service()" in c.cmd and "/etc/init.d/" in c.cmd)
check("smbd -> samba alias present", "smbd|nmbd" in c.cmd and "/etc/init.d/samba" in c.cmd)
check("original command preserved", "service apache2 restart || true" in c.cmd)
check("shell syntax valid (sh -n)", sh_ok(c.cmd))

fl.ssh_exec(c, "echo 'it works' && id -u")
check("quotes survive wrapping (sh -n)", sh_ok(c.cmd))
fl.ssh_exec(c, "cat /etc/x | grep y; service smbd restart")
check("pipe + smbd command syntax valid", sh_ok(c.cmd))
fl.ssh_exec(c, "uname -a", use_sudo=False)
check("use_sudo=False has no sudo", "sudo" not in c.cmd)

print(f"RESULT: {passed} passed, {failed} failed")
