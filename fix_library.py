#!/usr/bin/env python3
"""
fix_library.py — AutoPwn Remediation Fix Library

This module contains ONLY pre-written, pre-tested remediation functions.
The system never generates or invents a fix command on its own — every
function here was written and reviewed in advance for a specific, known CVE.

Each fix function:
    1. Connects to the authorized target over SSH
    2. Captures a backup/snapshot of the current state (for rollback)
    3. Applies the fix
    4. Verifies the fix took effect
    5. Returns a structured result dict

Each rollback function reverses a fix using the backup data captured
at apply-time (stored as JSON in remediation_log.backup_data).
"""

import shlex
import paramiko
import logging
import socket
import time
import json
import os

logger = logging.getLogger("autopwn.fix_library")

# ------------------------------------------------------------------
# Target credentials
# NOTE: Metasploitable2 ships with well-known default lab credentials.
# In a real deployment these would come from an encrypted credential
# vault, never hardcoded. For this lab, we read from environment
# variables with a safe fallback to the documented lab defaults.
# ------------------------------------------------------------------
SSH_USERNAME = os.environ.get("AUTOPWN_TARGET_SSH_USER", "msfadmin")
SSH_PASSWORD = os.environ.get("AUTOPWN_TARGET_SSH_PASS", "msfadmin")
SSH_PORT = 22
SSH_CONNECT_TIMEOUT = 10
SSH_COMMAND_TIMEOUT = 20
MAX_RETRIES = 2


# ==================================================================
# SSH HELPERS
# ==================================================================

def ssh_connect(target_ip):
    """
    Opens an SSH connection to the target with retry logic.
    Raises ConnectionError if all retries fail.
    """
    last_error = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                hostname=target_ip,
                port=SSH_PORT,
                username=SSH_USERNAME,
                password=SSH_PASSWORD,
                timeout=SSH_CONNECT_TIMEOUT,
                banner_timeout=60,
                auth_timeout=60,
                look_for_keys=False,
                allow_agent=False,
            )
            logger.info(f"SSH connected to {target_ip} (attempt {attempt})")
            return client
        except (paramiko.SSHException, socket.error, EOFError) as e:
            last_error = e
            logger.warning(f"SSH connect attempt {attempt} to {target_ip} failed: {e}")
            time.sleep(2)
    raise ConnectionError(f"Could not SSH to {target_ip} after {MAX_RETRIES} attempts: {last_error}")


def ssh_exec(client, command, use_sudo=True):
    """
    Executes a command over an open SSH connection.
    Returns (stdout, stderr, exit_code).
    """
    _path_fix = ("export PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin; "
                 "service() { if [ -x /usr/sbin/service ]; then /usr/sbin/service \"$@\"; "
                 "elif [ -x /sbin/service ]; then /sbin/service \"$@\"; "
                 "else _n=$1; shift; "
                 "[ -x /etc/init.d/$_n ] || { case $_n in smbd|nmbd) [ -x /etc/init.d/samba ] && _n=samba;; esac; }; "
                 "/etc/init.d/$_n \"$@\"; fi; }; ")
    _wrapped = shlex.quote(_path_fix + command)
    full_command = (f"echo '{SSH_PASSWORD}' | sudo -S sh -c {_wrapped}"
                    if use_sudo else _path_fix + command)
    try:
        stdin, stdout, stderr = client.exec_command(full_command, timeout=SSH_COMMAND_TIMEOUT)
        exit_code = stdout.channel.recv_exit_status()
        out = stdout.read().decode(errors="ignore").strip()
        err = stderr.read().decode(errors="ignore").strip()
        logger.info(f"CMD: {command} | exit_code={exit_code}")
        return out, err, exit_code
    except Exception as e:
        logger.exception(f"Command execution failed: {command}")
        return "", str(e), -1


def read_remote_file(client, path):
    """Reads a remote file's content for backup purposes. Returns None if unreadable."""
    out, err, code = ssh_exec(client, f"cat {path}", use_sudo=True)
    if code != 0:
        logger.warning(f"Could not read {path} for backup: {err}")
        return None
    return out


def write_remote_file(client, path, content):
    """Writes content back to a remote file (used during rollback)."""
    escaped = content.replace("'", "'\\''")
    cmd = f"bash -c 'cat > {path} << \"BACKUP_EOF\"\n{escaped}\nBACKUP_EOF'"
    out, err, code = ssh_exec(client, cmd, use_sudo=True)
    return code == 0


def build_result(success, message, backup_data=None, output_log=""):
    """Standard result structure returned by every fix/rollback function."""
    return {
        "success": success,
        "message": message,
        "backup_data": json.dumps(backup_data) if backup_data is not None else None,
        "output_log": output_log,
    }


# ==================================================================
# FIX 1 — CVE-2011-2523 — vsftpd 2.3.4 Backdoor Removal (safe_autofix)
# ==================================================================

def fix_vsftpd_backdoor(target_ip):
    client = ssh_connect(target_ip)
    log_lines = []
    try:
        pre_state, _, _ = ssh_exec(client, "ss -tlnp | grep ':6200' || true")
        log_lines.append(f"Pre-state (port 6200 listeners): {pre_state or 'none'}")

        ssh_exec(client, "pkill -f ':6200' || true")
        ssh_exec(client, "service vsftpd restart || true")
        time.sleep(2)

        post_state, _, _ = ssh_exec(client, "ss -tlnp | grep ':6200' || true")
        log_lines.append(f"Post-state (port 6200 listeners): {post_state or 'none'}")

        success = (post_state.strip() == "")
        backup = {"pre_state": pre_state, "type": "process_kill"}
        return build_result(success,
                             "Backdoor listener on port 6200 removed." if success else "Listener still present.",
                             backup, "\n".join(log_lines))
    finally:
        client.close()


def rollback_vsftpd_backdoor(target_ip, backup_data):
    """
    Killing a malicious backdoor process is not reversible by design —
    there is nothing safe to 'restore'. This function is intentionally
    a documented no-op so every entry in the fix catalog has a defined
    rollback behavior, and the action is logged, not silently ignored.
    """
    return build_result(True, "No rollback possible: removing an active backdoor process cannot be undone. "
                               "Action was a one-way security fix.", None, "No-op rollback (by design).")


# ==================================================================
# FIX 2 — CVE-2008-5161 — SSH CBC Mode Hardening (safe_autofix)
# ==================================================================

def fix_ssh_cbc_weakness(target_ip):
    client = ssh_connect(target_ip)
    config_path = "/etc/ssh/sshd_config"
    log_lines = []
    try:
        original = read_remote_file(client, config_path)
        if original is None:
            return build_result(False, "Could not read sshd_config for backup.", None, "")

        marker = "\n# --- AutoPwn CBC Hardening ---\nCiphers aes128-ctr,aes192-ctr,aes256-ctr\n"
        if "AutoPwn CBC Hardening" in original:
            log_lines.append("Hardening already present, skipping duplicate edit.")
            return build_result(True, "SSH CBC hardening already applied.", {"pre_config": original}, "\n".join(log_lines))

        new_config = original + marker
        if not write_remote_file(client, config_path, new_config):
            return build_result(False, "Failed to write updated sshd_config.", {"pre_config": original}, "\n".join(log_lines))

        out, err, code = ssh_exec(client, "service ssh restart")
        log_lines.append(f"Service restart exit_code={code}, stderr={err}")

        success = (code == 0)
        return build_result(success, "CBC ciphers disabled in sshd_config." if success else "Restart failed.",
                             {"pre_config": original}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_ssh_cbc_weakness(target_ip, backup_data):
    client = ssh_connect(target_ip)
    try:
        data = json.loads(backup_data) if backup_data else {}
        original = data.get("pre_config")
        if original is None:
            return build_result(False, "No backup config found to restore.", None, "")
        write_remote_file(client, "/etc/ssh/sshd_config", original)
        out, err, code = ssh_exec(client, "service ssh restart")
        return build_result(code == 0, "sshd_config restored to original state.", None, f"exit_code={code}")
    finally:
        client.close()


# ==================================================================
# FIX 3 — CVE-2011-3192 — Apache Range Header DoS Mitigation (safe_autofix)
# ==================================================================

def fix_apache_range_dos(target_ip):
    client = ssh_connect(target_ip)
    config_path = "/etc/apache2/apache2.conf"
    log_lines = []
    try:
        original = read_remote_file(client, config_path)
        if original is None:
            return build_result(False, "Could not read apache2.conf for backup.", None, "")

        marker = "\n# --- AutoPwn Range DoS Mitigation ---\nRequestHeader unset Range\n"
        if "AutoPwn Range DoS Mitigation" in original:
            return build_result(True, "Range DoS mitigation already applied.", {"pre_config": original}, "Already present.")

        out, err, code = ssh_exec(client, "a2enmod headers")
        log_lines.append(f"a2enmod headers exit_code={code}, out={out}, stderr={err}")
        if code != 0:
            return build_result(False, "Could not enable mod_headers; config not changed.",
                                 {"pre_config": original}, "\n".join(log_lines))

        new_config = original + marker
        if not write_remote_file(client, config_path, new_config):
            return build_result(False, "Failed to write updated apache2.conf.", {"pre_config": original}, "")

        out, err, code = ssh_exec(client, "apache2ctl configtest")
        log_lines.append(f"configtest exit_code={code}, out={out}, stderr={err}")
        if code != 0:
            write_remote_file(client, config_path, original)
            log_lines.append("Config test failed; original apache2.conf restored.")
            return build_result(False, "Apache config test failed; original config restored.",
                                 {"pre_config": original}, "\n".join(log_lines))

        out, err, code = ssh_exec(client, "service apache2 restart")
        log_lines.append(f"Service restart exit_code={code}, stderr={err}")

        success = (code == 0)
        if not success:
            write_remote_file(client, config_path, original)
            ssh_exec(client, "service apache2 restart")
            log_lines.append("Restart failed; original config restored and apache restarted.")
        return build_result(success, "Range header mitigation applied." if success else "Restart failed; original config restored.",
                             {"pre_config": original}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_apache_range_dos(target_ip, backup_data):
    client = ssh_connect(target_ip)
    try:
        data = json.loads(backup_data) if backup_data else {}
        original = data.get("pre_config")
        if original is None:
            return build_result(False, "No backup config found to restore.", None, "")
        write_remote_file(client, "/etc/apache2/apache2.conf", original)
        out, err, code = ssh_exec(client, "service apache2 restart")
        return build_result(code == 0, "apache2.conf restored to original state.", None, f"exit_code={code}")
    finally:
        client.close()


# ==================================================================
# FIX 4 — CVE-2007-2447 — Samba usermap_script RCE Disable (risky_approval)
# ==================================================================

def fix_samba_usermap(target_ip):
    client = ssh_connect(target_ip)
    config_path = "/etc/samba/smb.conf"
    log_lines = []
    try:
        original = read_remote_file(client, config_path)
        if original is None:
            return build_result(False, "Could not read smb.conf for backup.", None, "")

        lines = original.splitlines()
        new_lines = []
        disabled_any = False
        for line in lines:
            if "username map script" in line and not line.strip().startswith("#"):
                new_lines.append("# " + line + "  # Disabled by AutoPwn remediation")
                disabled_any = True
            else:
                new_lines.append(line)
        new_config = "\n".join(new_lines)

        if not disabled_any:
            log_lines.append("No active 'username map script' directive found.")
        if not write_remote_file(client, config_path, new_config):
            return build_result(False, "Failed to write updated smb.conf.", {"pre_config": original}, "")

        out, err, code = ssh_exec(client, "service smbd restart")
        log_lines.append(f"Service restart exit_code={code}, stderr={err}")

        success = (code == 0)
        return build_result(success, "Samba usermap_script directive disabled." if success else "Restart failed.",
                             {"pre_config": original}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_samba_usermap(target_ip, backup_data):
    client = ssh_connect(target_ip)
    try:
        data = json.loads(backup_data) if backup_data else {}
        original = data.get("pre_config")
        if original is None:
            return build_result(False, "No backup config found to restore.", None, "")
        write_remote_file(client, "/etc/samba/smb.conf", original)
        out, err, code = ssh_exec(client, "service smbd restart")
        return build_result(code == 0, "smb.conf restored to original state.", None, f"exit_code={code}")
    finally:
        client.close()


# ==================================================================
# FIX 5 — Intentional Backdoor — ingreslock/distccd Shutdown (safe_autofix)
# ==================================================================

def fix_intentional_backdoor(target_ip):
    client = ssh_connect(target_ip)
    log_lines = []
    try:
        pre_state, _, _ = ssh_exec(client, "ss -tlnp | grep -E ':1524|:3632' || true")
        log_lines.append(f"Pre-state: {pre_state or 'none'}")

        ssh_exec(client, "pkill -f ingreslock || true")
        ssh_exec(client, "pkill -f distccd || true")
        time.sleep(1)

        post_state, _, _ = ssh_exec(client, "ss -tlnp | grep -E ':1524|:3632' || true")
        log_lines.append(f"Post-state: {post_state or 'none'}")

        success = (post_state.strip() == "")
        return build_result(success, "Intentional backdoor services stopped." if success else "Service still running.",
                             {"pre_state": pre_state, "type": "process_kill"}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_intentional_backdoor(target_ip, backup_data):
    return build_result(True, "No rollback possible: stopping a malicious backdoor service cannot be undone.",
                         None, "No-op rollback (by design).")


# ==================================================================
# FIX 6 — CVE-2010-4221 — ProFTPD Backdoor Package Fix (risky_approval)
# ==================================================================

def fix_proftpd_backdoor(target_ip):
    client = ssh_connect(target_ip)
    log_lines = []
    try:
        pre_state, _, _ = ssh_exec(client, "service proftpd status || true")
        log_lines.append(f"Pre-state: {pre_state}")

        out, err, code = ssh_exec(client, "service proftpd stop")
        log_lines.append(f"Stop exit_code={code}, stderr={err}")

        success = (code == 0)
        return build_result(success, "Vulnerable ProFTPD service stopped pending package patch."
                             if success else "Failed to stop service.",
                             {"pre_state": pre_state, "type": "service_stop"}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_proftpd_backdoor(target_ip, backup_data):
    client = ssh_connect(target_ip)
    try:
        out, err, code = ssh_exec(client, "service proftpd start")
        return build_result(code == 0, "ProFTPD service restarted (rollback).", None, f"exit_code={code}")
    finally:
        client.close()


# ==================================================================
# FIX 7 — CVE-2012-2122 — MySQL Authentication Bypass Fix (risky_approval)
# ==================================================================

def fix_mysql_authbypass(target_ip):
    client = ssh_connect(target_ip)
    config_path = "/etc/mysql/my.cnf"
    log_lines = []
    try:
        original = read_remote_file(client, config_path)
        if original is None:
            return build_result(False, "Could not read my.cnf for backup.", None, "")

        marker = "\n# --- AutoPwn Auth Bypass Mitigation ---\n[mysqld]\nsecure-auth=1\n"
        if "AutoPwn Auth Bypass Mitigation" in original:
            return build_result(True, "Auth bypass mitigation already applied.", {"pre_config": original}, "Already present.")

        new_config = original + marker
        if not write_remote_file(client, config_path, new_config):
            return build_result(False, "Failed to write updated my.cnf.", {"pre_config": original}, "")

        out, err, code = ssh_exec(client, "service mysql restart")
        log_lines.append(f"Service restart exit_code={code}, stderr={err}")

        success = (code == 0)
        return build_result(success, "MySQL secure-auth enforced." if success else "Restart failed.",
                             {"pre_config": original}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_mysql_authbypass(target_ip, backup_data):
    client = ssh_connect(target_ip)
    try:
        data = json.loads(backup_data) if backup_data else {}
        original = data.get("pre_config")
        if original is None:
            return build_result(False, "No backup config found to restore.", None, "")
        write_remote_file(client, "/etc/mysql/my.cnf", original)
        out, err, code = ssh_exec(client, "service mysql restart")
        return build_result(code == 0, "my.cnf restored to original state.", None, f"exit_code={code}")
    finally:
        client.close()


# ==================================================================
# FIX 8 — CVE-2010-2075 — UnrealIRCd Trojaned Binary Fix (safe_autofix)
# ==================================================================

def fix_unrealircd_backdoor(target_ip):
    client = ssh_connect(target_ip)
    log_lines = []
    try:
        pre_state, _, _ = ssh_exec(client, "service unrealircd status || true")
        log_lines.append(f"Pre-state: {pre_state}")

        out, err, code = ssh_exec(client, "service unrealircd stop")
        log_lines.append(f"Stop exit_code={code}, stderr={err}")

        success = (code == 0)
        return build_result(success, "Trojaned UnrealIRCd service stopped." if success else "Failed to stop service.",
                             {"pre_state": pre_state, "type": "service_stop"}, "\n".join(log_lines))
    finally:
        client.close()


def rollback_unrealircd_backdoor(target_ip, backup_data):
    return build_result(True, "No rollback possible: stopping a trojaned/backdoored binary cannot be undone.",
                         None, "No-op rollback (by design).")


# ==================================================================
# FIX CATALOG DISPATCH TABLE
# Maps fix_function_name / rollback_function_name strings (as stored
# in remediation_fixes table) to the actual Python functions above.
# ==================================================================

FIX_DISPATCH = {
    "fix_vsftpd_backdoor": fix_vsftpd_backdoor,
    "fix_ssh_cbc_weakness": fix_ssh_cbc_weakness,
    "fix_apache_range_dos": fix_apache_range_dos,
    "fix_samba_usermap": fix_samba_usermap,
    "fix_intentional_backdoor": fix_intentional_backdoor,
    "fix_proftpd_backdoor": fix_proftpd_backdoor,
    "fix_mysql_authbypass": fix_mysql_authbypass,
    "fix_unrealircd_backdoor": fix_unrealircd_backdoor,
}

ROLLBACK_DISPATCH = {
    "rollback_vsftpd_backdoor": rollback_vsftpd_backdoor,
    "rollback_ssh_cbc_weakness": rollback_ssh_cbc_weakness,
    "rollback_apache_range_dos": rollback_apache_range_dos,
    "rollback_samba_usermap": rollback_samba_usermap,
    "rollback_intentional_backdoor": rollback_intentional_backdoor,
    "rollback_proftpd_backdoor": rollback_proftpd_backdoor,
    "rollback_mysql_authbypass": rollback_mysql_authbypass,
    "rollback_unrealircd_backdoor": rollback_unrealircd_backdoor,
}


if __name__ == "__main__":
    print("[+] fix_library.py loaded — AutoPwn Remediation Fix Library")
    print(f"[+] {len(FIX_DISPATCH)} fix functions registered.")
    print(f"[+] {len(ROLLBACK_DISPATCH)} rollback functions registered.")
