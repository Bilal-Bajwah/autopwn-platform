"""
soc_scheduler.py - background SOC monitoring loop (Module 6, Part 5).

A daemon thread started by app.py wakes up every AUTOPWN_SOC_INTERVAL_SECONDS
(default 300, minimum 30, maximum 86400) and runs, in this order:
  1. the account-signal detection over the audit log (soc_engine.run_detection)
  2. the response sweep (soc_engine.sweep_responses): notifications and the
     playbooks. While the response mode is monitor the playbooks only record
     what they would do.
Every pass leaves a heartbeat in soc_scheduler_status, which the dashboard shows.

The loop only reads and writes the platform database. It never scans a target:
scans are started by people from the dashboard. Switch it off with
AUTOPWN_SOC_SCHEDULER=0. Run the platform as a single process, because every
extra process would start its own loop.
"""

import logging
import os
import threading

log = logging.getLogger("autopwn.soc.scheduler")

DEFAULT_INTERVAL_SECONDS = 300
MIN_INTERVAL_SECONDS = 30
MAX_INTERVAL_SECONDS = 86400
INITIAL_DELAY_SECONDS = 20
MAX_DETAIL_CHARS = 200

SCHEMA = """
CREATE TABLE IF NOT EXISTS soc_scheduler_status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_run_at TIMESTAMP,
    last_status TEXT,
    last_detail TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0
);
"""

_state = {"thread": None, "stop": None}
_state_lock = threading.Lock()


def is_enabled():
    return os.environ.get("AUTOPWN_SOC_SCHEDULER", "1").strip() != "0"


def get_interval():
    raw = os.environ.get("AUTOPWN_SOC_INTERVAL_SECONDS", "").strip()
    try:
        value = int(raw) if raw else DEFAULT_INTERVAL_SECONDS
    except ValueError:
        value = DEFAULT_INTERVAL_SECONDS
    return max(MIN_INTERVAL_SECONDS, min(MAX_INTERVAL_SECONDS, value))


def _connect():
    import soc_engine
    return soc_engine._connect()


def ensure_schema(conn):
    conn.executescript(SCHEMA)


def record_run(conn, result):
    ensure_schema(conn)
    failed = 0 if result.get("status") == "ok" else 1
    conn.execute("INSERT OR IGNORE INTO soc_scheduler_status (id, runs, failures) VALUES (1, 0, 0)")
    conn.execute(
        "UPDATE soc_scheduler_status SET last_run_at = CURRENT_TIMESTAMP, last_status = ?, "
        "last_detail = ?, runs = runs + 1, failures = failures + ? WHERE id = 1",
        (result.get("status"), str(result.get("detail") or "")[:MAX_DETAIL_CHARS], failed),
    )
    conn.commit()


def run_once(conn=None):
    """One monitoring pass. Never raises. Returns a result dict."""
    own = conn is None
    result = {"status": "error", "detail": "unexpected error", "detection": None, "responses": None}
    try:
        if own:
            conn = _connect()
        import soc_engine
        detection = soc_engine.run_detection(conn)
        responses = soc_engine.sweep_responses(conn)
        detail = "%d new and %d updated alerts" % (detection["new_alerts"], detection["updated_alerts"])
        if isinstance(responses, dict) and responses.get("busy"):
            detail += "; the response sweep was busy"
        result = {"status": "ok", "detail": detail, "detection": detection, "responses": responses}
    except Exception as exc:
        log.warning("SOC scheduler pass failed", exc_info=True)
        result["detail"] = type(exc).__name__
    try:
        if conn is not None:
            record_run(conn, result)
    except Exception:
        log.warning("could not record the SOC scheduler heartbeat", exc_info=True)
    finally:
        if own and conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return result


def get_status(conn):
    ensure_schema(conn)
    status = {
        "enabled": is_enabled(),
        "interval_seconds": get_interval(),
        "running": is_running(),
        "last_run_at": None,
        "last_status": None,
        "last_detail": None,
        "runs": 0,
        "failures": 0,
    }
    row = conn.execute(
        "SELECT last_run_at, last_status, last_detail, runs, failures "
        "FROM soc_scheduler_status WHERE id = 1"
    ).fetchone()
    if row is not None:
        status["last_run_at"] = row[0]
        status["last_status"] = row[1]
        status["last_detail"] = row[2]
        status["runs"] = row[3]
        status["failures"] = row[4]
    return status


def is_running():
    with _state_lock:
        thread = _state["thread"]
    return thread is not None and thread.is_alive()


def _loop(halt, interval):
    if halt.wait(INITIAL_DELAY_SECONDS):
        return
    while not halt.is_set():
        try:
            run_once()
        except Exception:
            log.warning("SOC scheduler loop caught an unexpected error", exc_info=True)
        if halt.wait(interval):
            break


def start():
    """Starts the background loop once. Returns True when a new loop was started."""
    if not is_enabled():
        log.info("SOC scheduler is switched off (AUTOPWN_SOC_SCHEDULER=0)")
        return False
    with _state_lock:
        current = _state["thread"]
        if current is not None and current.is_alive():
            return False
        halt = threading.Event()
        interval = get_interval()
        thread = threading.Thread(target=_loop, args=(halt, interval), name="soc-scheduler", daemon=True)
        _state["thread"] = thread
        _state["stop"] = halt
        thread.start()
    log.info("SOC scheduler started: one pass every %d seconds", interval)
    return True


def stop(timeout=5):
    with _state_lock:
        thread = _state["thread"]
        halt = _state["stop"]
        _state["thread"] = None
        _state["stop"] = None
    if halt is not None:
        halt.set()
    if thread is not None:
        thread.join(timeout)
