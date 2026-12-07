#!/usr/bin/env python3
"""
remediation_engine.py — AutoPwn Remediation Engine (Core Decision Logic)  [v2]
"""

import sqlite3
import logging
import json
import os
import time
import threading
import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeoutError
from typing import Optional, Dict, Any

import fix_library

logger = logging.getLogger("autopwn.remediation_engine")

DB_PATH = os.environ.get(
    "AUTOPWN_DB_PATH",
    os.path.expanduser("~/autopwn-platform/database/autopwn.db"),
)
FIX_TIMEOUT_SECONDS = int(os.environ.get("AUTOPWN_FIX_TIMEOUT", "300"))
MAX_RETRIES = int(os.environ.get("AUTOPWN_FIX_RETRIES", "2"))
DRY_RUN = os.environ.get("AUTOPWN_DRY_RUN", "0") == "1"


class RemediationError(Exception):
    """Base for all remediation errors."""


class InvalidInputError(RemediationError):
    """Bad inputs (empty CVE, bad IP, etc)."""


class FixNotFoundError(RemediationError):
    """Fix catalog / dispatch missing."""


class FixExecutionError(RemediationError):
    """Fix function raised or returned invalid schema."""


class StateConflictError(RemediationError):
    """Concurrent state change or idempotency violation."""


_METRICS_LOCK = threading.Lock()
_METRICS = {
    "advisory_only": 0,
    "applied": 0,
    "failed": 0,
    "pending_approval": 0,
    "rejected": 0,
    "rolled_back": 0,
    "dry_run": 0,
}


def _bump(key: str) -> None:
    with _METRICS_LOCK:
        _METRICS[key] = _METRICS.get(key, 0) + 1


def get_metrics() -> Dict[str, int]:
    with _METRICS_LOCK:
        return dict(_METRICS)


_LOCKS: Dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _target_lock(target: str) -> threading.Lock:
    with _LOCKS_GUARD:
        lock = _LOCKS.get(target)
        if lock is None:
            lock = threading.Lock()
            _LOCKS[target] = lock
        return lock


_UPDATABLE_COLUMNS = frozenset({
    "status", "category", "backup_data", "output_log",
    "applied_at", "approved_by", "approved_at",
    "rollback_output", "structured_events", "fix_version",
    "target_ip", "duration_ms",
})


@contextmanager
def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def _validate_inputs(scan_id, vulnerability_id, cve_id, target_ip):
    if not cve_id or not isinstance(cve_id, str) or not cve_id.strip():
        raise InvalidInputError(f"Invalid cve_id: {cve_id!r}")
    if not target_ip or not isinstance(target_ip, str) or not target_ip.strip():
        raise InvalidInputError(f"Invalid target_ip: {target_ip!r}")
    if scan_id is None or vulnerability_id is None:
        raise InvalidInputError("scan_id and vulnerability_id are required")


def get_fix_for_cve(cve_id: str) -> Optional[Dict[str, Any]]:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM remediation_fixes WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        return dict(row) if row else None


def insert_log_entry(scan_id, vuln_id, cve_id, category, status,
                     backup_data=None, output_log="", applied_at=None,
                     target_ip=None, structured_events=None, fix_version=None):
    with get_connection() as conn:
        cur = conn.execute("""
            INSERT INTO remediation_log
                (scan_id, vulnerability_id, cve_id, category, status,
                 backup_data, output_log, applied_at, target_ip,
                 structured_events, fix_version)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (scan_id, vuln_id, cve_id, category, status,
              backup_data, output_log, applied_at, target_ip,
              json.dumps(structured_events) if structured_events else None,
              fix_version))
        conn.commit()
        return cur.lastrowid


def update_log_entry(log_id: int, **fields) -> None:
    if not fields:
        return
    bad = set(fields.keys()) - _UPDATABLE_COLUMNS
    if bad:
        raise InvalidInputError(f"Non-updatable columns: {bad}")
    set_clause = ", ".join(f"{k} = ?" for k in fields.keys())
    values = list(fields.values()) + [log_id]
    with get_connection() as conn:
        conn.execute(f"UPDATE remediation_log SET {set_clause} WHERE id = ?", values)
        conn.commit()


def get_log_entry(log_id: int) -> Optional[Dict[str, Any]]:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM remediation_log WHERE id = ?", (log_id,)).fetchone()
        return dict(row) if row else None


def _find_existing_active(scan_id, vulnerability_id, cve_id, target_ip):
    with get_connection() as conn:
        row = conn.execute("""
            SELECT * FROM remediation_log
            WHERE scan_id = ? AND vulnerability_id = ? AND cve_id = ?
              AND status IN ('applied', 'pending_approval', 'in_progress')
            ORDER BY id DESC LIMIT 1
        """, (scan_id, vulnerability_id, cve_id)).fetchone()
        return dict(row) if row else None


def _idempotency_key(scan_id, vulnerability_id, cve_id, target_ip) -> str:
    raw = f"{scan_id}|{vulnerability_id}|{cve_id}|{target_ip}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


_REQUIRED_RESULT_KEYS = {"success", "message", "output_log", "backup_data"}


def _validate_fix_result(result: Any, fn_name: str) -> Dict[str, Any]:
    if not isinstance(result, dict):
        raise FixExecutionError(f"{fn_name} returned non-dict: {type(result).__name__}")
    missing = _REQUIRED_RESULT_KEYS - result.keys()
    if missing:
        raise FixExecutionError(f"{fn_name} result missing keys: {missing}")
    return result


def _call_with_timeout(fn, *args, timeout=FIX_TIMEOUT_SECONDS):
    with ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *args)
        try:
            return fut.result(timeout=timeout)
        except FutTimeoutError:
            raise FixExecutionError(f"Fix exceeded {timeout}s timeout")


def _call_with_retry(fn, *args, retries=MAX_RETRIES):
    last_exc = None
    for attempt in range(retries + 1):
        try:
            return _call_with_timeout(fn, *args)
        except FixExecutionError:
            raise
        except Exception as e:
            last_exc = e
            if attempt < retries:
                backoff = 2 ** attempt
                logger.warning(f"Fix attempt {attempt+1} failed ({e}); retrying in {backoff}s")
                time.sleep(backoff)
    raise FixExecutionError(f"All {retries+1} attempts failed: {last_exc}") from last_exc


def remediate_vulnerability(scan_id, vulnerability_id, cve_id, target_ip):
    _validate_inputs(scan_id, vulnerability_id, cve_id, target_ip)

    lock = _target_lock(target_ip)
    with lock:
        logger.info(f"Processing remediation for {cve_id} on {target_ip} (vuln={vulnerability_id})")

        existing = _find_existing_active(scan_id, vulnerability_id, cve_id, target_ip)
        if existing:
            logger.info(f"Idempotency hit: existing log_id={existing['id']} status={existing['status']}")
            return {
                "cve_id": cve_id,
                "category": existing["category"],
                "status": existing["status"],
                "log_id": existing["id"],
                "message": f"Already processed (status={existing['status']}). Idempotent no-op.",
            }

        fix_entry = get_fix_for_cve(cve_id)

        if fix_entry is None:
            log_id = insert_log_entry(
                scan_id, vulnerability_id, cve_id,
                category="safe_advisory", status="advisory_only",
                output_log="No fix entry exists for this CVE. Manual review recommended.",
                target_ip=target_ip,
            )
            _bump("advisory_only")
            return {"cve_id": cve_id, "category": "no_fix_available",
                    "status": "advisory_only", "log_id": log_id,
                    "message": "No automated fix exists. Flagged for manual review."}

        category = fix_entry["category"]

        if category == "safe_advisory":
            log_id = insert_log_entry(
                scan_id, vulnerability_id, cve_id, category=category,
                status="advisory_only", output_log=fix_entry["description"],
                target_ip=target_ip,
            )
            _bump("advisory_only")
            return {"cve_id": cve_id, "category": category,
                    "status": "advisory_only", "log_id": log_id,
                    "message": fix_entry["description"]}

        if category == "risky_approval":
            log_id = insert_log_entry(
                scan_id, vulnerability_id, cve_id, category=category,
                status="pending_approval",
                output_log=(f"Fix '{fix_entry['fix_name']}' requires Admin approval "
                            f"(requires_downtime={bool(fix_entry['requires_downtime'])})."),
                target_ip=target_ip,
            )
            _bump("pending_approval")
            _notify_pending_approval(log_id, cve_id, target_ip)
            return {"cve_id": cve_id, "category": category,
                    "status": "pending_approval", "log_id": log_id,
                    "message": f"Fix identified ({fix_entry['fix_name']}); awaiting approval."}

        if category == "safe_autofix":
            return _apply_fix_now(scan_id, vulnerability_id, cve_id,
                                  target_ip, fix_entry)

        log_id = insert_log_entry(
            scan_id, vulnerability_id, cve_id, category="safe_advisory",
            status="failed",
            output_log=f"Unrecognized category '{category}' in catalog.",
            target_ip=target_ip,
        )
        _bump("failed")
        return {"cve_id": cve_id, "category": category, "status": "failed",
                "log_id": log_id, "message": "Internal error: unknown fix category."}


def _notify_pending_approval(log_id, cve_id, target_ip):
    hook = os.environ.get("AUTOPWN_APPROVAL_WEBHOOK")
    if not hook:
        return
    try:
        import urllib.request
        payload = json.dumps({"log_id": log_id, "cve_id": cve_id,
                              "target_ip": target_ip}).encode()
        req = urllib.request.Request(hook, data=payload,
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        logger.warning(f"Approval webhook failed (non-fatal): {e}")


def _apply_fix_now(scan_id, vulnerability_id, cve_id, target_ip, fix_entry):
    fix_fn_name = fix_entry["fix_function_name"]
    fix_fn = fix_library.FIX_DISPATCH.get(fix_fn_name)
    fix_version = getattr(fix_library, "__version__", "unknown")

    if fix_fn is None:
        log_id = insert_log_entry(
            scan_id, vulnerability_id, cve_id, category="safe_autofix",
            status="failed",
            output_log=f"Fix function '{fix_fn_name}' not in dispatch.",
            target_ip=target_ip,
        )
        _bump("failed")
        return {"cve_id": cve_id, "category": "safe_autofix",
                "status": "failed", "log_id": log_id,
                "message": "Internal error: fix missing from library."}

    if DRY_RUN:
        log_id = insert_log_entry(
            scan_id, vulnerability_id, cve_id, category="safe_autofix",
            status="dry_run",
            output_log=f"[DRY-RUN] Would call {fix_fn_name}({target_ip})",
            target_ip=target_ip, fix_version=fix_version,
        )
        _bump("dry_run")
        return {"cve_id": cve_id, "category": "safe_autofix",
                "status": "dry_run", "log_id": log_id,
                "message": f"Dry-run: would apply {fix_fn_name}."}

    log_id = insert_log_entry(
        scan_id, vulnerability_id, cve_id, category="safe_autofix",
        status="in_progress",
        output_log=f"Applying {fix_fn_name}...",
        target_ip=target_ip, fix_version=fix_version,
    )

    start = time.time()
    try:
        result = _validate_fix_result(_call_with_retry(fix_fn, target_ip), fix_fn_name)
    except Exception as e:
        logger.exception(f"Fix {fix_fn_name} failed")
        elapsed = int((time.time() - start) * 1000)
        update_log_entry(log_id, status="failed",
                         output_log=f"Exception: {e}",
                         duration_ms=elapsed)
        _bump("failed")
        return {"cve_id": cve_id, "category": "safe_autofix",
                "status": "failed", "log_id": log_id,
                "message": f"Fix failed: {e}"}

    elapsed = int((time.time() - start) * 1000)
    status = "applied" if result["success"] else "failed"
    applied_at = datetime.now(timezone.utc).isoformat() if result["success"] else None

    update_log_entry(
        log_id, status=status,
        backup_data=result["backup_data"],
        output_log=f"{result['message']}\n\n{result['output_log']}",
        applied_at=applied_at,
        duration_ms=elapsed,
    )
    _bump("applied" if result["success"] else "failed")

    return {"cve_id": cve_id, "category": "safe_autofix",
            "status": status, "log_id": log_id,
            "message": result["message"]}


_APPROVAL_LOCK = threading.Lock()


def approve_and_apply(log_id, target_ip, approved_by):
    with _APPROVAL_LOCK:
        entry = get_log_entry(log_id)
        if entry is None:
            return {"success": False, "message": f"Log entry {log_id} not found."}

        with get_connection() as conn:
            cur = conn.execute(
                "UPDATE remediation_log SET status='in_progress' "
                "WHERE id=? AND status='pending_approval'", (log_id,)
            )
            conn.commit()
            if cur.rowcount != 1:
                return {"success": False,
                        "message": f"Cannot approve: status is '{entry['status']}' "
                                   f"(race or already handled)."}

        fix_entry = get_fix_for_cve(entry["cve_id"])
        if fix_entry is None:
            update_log_entry(log_id, status="failed",
                             output_log=(entry["output_log"] or "") + "\n\nCatalog entry vanished.")
            return {"success": False, "message": "Fix catalog entry missing."}

        fix_fn_name = fix_entry["fix_function_name"]
        fix_fn = fix_library.FIX_DISPATCH.get(fix_fn_name)
        if fix_fn is None:
            update_log_entry(log_id, status="failed",
                             output_log=(entry["output_log"] or "") + f"\n\nFix fn '{fix_fn_name}' missing.")
            return {"success": False, "message": "Fix function missing."}

        start = time.time()
        try:
            result = _validate_fix_result(_call_with_retry(fix_fn, target_ip), fix_fn_name)
        except Exception as e:
            update_log_entry(log_id, status="failed",
                             output_log=(entry["output_log"] or "") + f"\n\nApproved apply failed: {e}")
            return {"success": False, "message": f"Fix failed: {e}"}

        elapsed = int((time.time() - start) * 1000)
        status = "applied" if result["success"] else "failed"
        applied_at = datetime.now(timezone.utc).isoformat() if result["success"] else None

        update_log_entry(
            log_id, status=status,
            backup_data=result["backup_data"],
            output_log=((entry["output_log"] or "")
                        + f"\n\n[Approved by {approved_by}]\n"
                        + f"{result['message']}\n{result['output_log']}"),
            applied_at=applied_at,
            approved_by=approved_by,
            approved_at=datetime.now(timezone.utc).isoformat(),
            duration_ms=elapsed,
        )
        _bump("applied" if result["success"] else "failed")
        return {"success": result["success"], "message": result["message"],
                "log_id": log_id}


def reject_fix(log_id, rejected_by, reason=""):
    entry = get_log_entry(log_id)
    if entry is None:
        return {"success": False, "message": f"Log entry {log_id} not found."}
    if entry["status"] != "pending_approval":
        return {"success": False,
                "message": f"Cannot reject: status is '{entry['status']}'."}

    update_log_entry(
        log_id, status="rejected",
        output_log=((entry["output_log"] or "")
                    + f"\n\n[Rejected by {rejected_by}] {reason or 'No reason.'}"),
        approved_by=rejected_by,
        approved_at=datetime.now(timezone.utc).isoformat(),
    )
    _bump("rejected")
    return {"success": True, "message": "Fix rejected and logged."}


def rollback_fix(log_id, target_ip, rolled_back_by):
    lock = _target_lock(target_ip)
    with lock:
        entry = get_log_entry(log_id)
        if entry is None:
            return {"success": False, "message": f"Log entry {log_id} not found."}
        if entry["status"] != "applied":
            return {"success": False,
                    "message": f"Cannot rollback: status is '{entry['status']}'."}

        fix_entry = get_fix_for_cve(entry["cve_id"])
        rb_name = (fix_entry or {}).get("rollback_function_name")
        if not rb_name:
            return {"success": False, "message": "No rollback function defined."}

        rb_fn = fix_library.ROLLBACK_DISPATCH.get(rb_name)
        if rb_fn is None:
            return {"success": False,
                    "message": f"Rollback fn '{rb_name}' missing from dispatch."}

        try:
            result = _validate_fix_result(
                _call_with_retry(rb_fn, target_ip, entry["backup_data"]), rb_name
            )
        except Exception as e:
            logger.exception(f"Rollback {rb_name} failed")
            return {"success": False, "message": f"Rollback failed: {e}"}

        if result["success"]:
            update_log_entry(
                log_id, status="rolled_back",
                output_log=((entry["output_log"] or "")
                            + f"\n\n[Rolled back by {rolled_back_by}] "
                            + f"{result['message']}\n{result['output_log']}"),
            )
            _bump("rolled_back")

        return {"success": result["success"], "message": result["message"],
                "log_id": log_id}


def get_remediation_summary_for_scan(scan_id):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM remediation_log WHERE scan_id = ? ORDER BY requested_at ASC",
            (scan_id,)
        ).fetchall()
        return [dict(r) for r in rows]


if __name__ == "__main__":
    print("[+] remediation_engine.py v2 loaded — AutoPwn Remediation Engine")
    print(f"[+] Fix functions available: {len(fix_library.FIX_DISPATCH)}")
    print(f"[+] Dry-run mode: {'ON' if DRY_RUN else 'OFF'}")
    print(f"[+] Metrics: {get_metrics()}")
