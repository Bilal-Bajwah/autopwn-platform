import logging
import os
import sqlite3
import sys
import threading
import time
import traceback

import soc_api
import soc_engine
import soc_scheduler as sched

ENV_KEYS = ("AUTOPWN_SOC_SCHEDULER", "AUTOPWN_SOC_INTERVAL_SECONDS")
SAVED_ENV = {key: os.environ.get(key) for key in ENV_KEYS}
SAVED = (soc_engine.run_detection, soc_engine.sweep_responses, sched.run_once,
         sched._connect, sched.INITIAL_DELAY_SECONDS)

passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name)


def guarded(fn):
    global failed
    try:
        fn()
    except Exception:
        failed += 1
        print("  [FAIL] section crashed: " + fn.__name__)
        traceback.print_exc()


def set_env(**values):
    for key in ENV_KEYS:
        os.environ.pop(key, None)
    for key, value in values.items():
        os.environ[key] = value


def make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    return conn


def heartbeat(conn):
    return conn.execute(
        "SELECT runs, failures, last_status, last_detail FROM soc_scheduler_status WHERE id = 1"
    ).fetchone()


def install_fakes(detect_error, sweep_result, calls):
    def fake_detect(conn, window_minutes=10):
        if calls is not None:
            calls.append("detect")
        if detect_error:
            raise RuntimeError("simulated detection failure")
        return {"window_minutes": 10, "new_alerts": 2, "updated_alerts": 3}

    def fake_sweep(conn):
        if calls is not None:
            calls.append("sweep")
        return sweep_result

    soc_engine.run_detection = fake_detect
    soc_engine.sweep_responses = fake_sweep


def section_config():
    set_env()
    check("config: the scheduler is on by default", sched.is_enabled() is True)
    check("config: the default interval is 300 seconds", sched.get_interval() == 300)
    set_env(AUTOPWN_SOC_SCHEDULER="0")
    check("config: AUTOPWN_SOC_SCHEDULER=0 switches it off", sched.is_enabled() is False)
    set_env(AUTOPWN_SOC_INTERVAL_SECONDS="120")
    check("config: the interval can be set", sched.get_interval() == 120)
    set_env(AUTOPWN_SOC_INTERVAL_SECONDS="5")
    check("config: a very short interval is raised to the minimum", sched.get_interval() == 30)
    set_env(AUTOPWN_SOC_INTERVAL_SECONDS="999999")
    check("config: a very long interval is cut to the maximum", sched.get_interval() == 86400)
    set_env(AUTOPWN_SOC_INTERVAL_SECONDS="abc")
    check("config: a non-numeric interval falls back to the default", sched.get_interval() == 300)
    set_env()


def section_run():
    conn = make_conn()
    calls = []
    install_fakes(False, {"mode": "monitor", "alerts": 5, "busy": False}, calls)
    result = sched.run_once(conn)
    check("run: detection runs first, then the response sweep",
          result["status"] == "ok" and calls == ["detect", "sweep"])
    check("run: the result summarises the alerts", "2 new and 3 updated" in result["detail"])
    row = heartbeat(conn)
    check("run: a heartbeat is written",
          row is not None and row["runs"] == 1 and row["failures"] == 0 and row["last_status"] == "ok")
    sched.run_once(conn)
    check("run: every pass is counted", heartbeat(conn)["runs"] == 2)

    install_fakes(True, None, None)
    logging.disable(logging.CRITICAL)
    try:
        bad = sched.run_once(conn)
    finally:
        logging.disable(logging.NOTSET)
    check("run: a failing detection is reported without raising",
          bad["status"] == "error" and "RuntimeError" in bad["detail"])
    row = heartbeat(conn)
    check("run: the failure is counted in the heartbeat",
          row["runs"] == 3 and row["failures"] == 1 and row["last_status"] == "error")

    install_fakes(False, None, None)
    check("run: a switched-off response sweep still counts as a good pass", sched.run_once(conn)["status"] == "ok")
    install_fakes(False, {"busy": True}, None)
    check("run: a busy response sweep is noted", "busy" in sched.run_once(conn)["detail"])

    own = make_conn()
    sched._connect = lambda: own
    install_fakes(False, None, None)
    sched.run_once()
    try:
        own.execute("SELECT 1")
        check("run: a connection opened by the scheduler is closed afterwards", False)
    except sqlite3.ProgrammingError:
        check("run: a connection opened by the scheduler is closed afterwards", True)

    def unreachable():
        raise sqlite3.OperationalError("unable to open database file")

    sched._connect = unreachable
    logging.disable(logging.CRITICAL)
    try:
        lost = sched.run_once()
    finally:
        logging.disable(logging.NOTSET)
    check("run: an unreachable database is reported without raising", lost["status"] == "error")


def section_status():
    set_env()
    conn = make_conn()
    status = sched.get_status(conn)
    check("status: before any pass there is no heartbeat",
          status["runs"] == 0 and status["last_run_at"] is None and status["last_status"] is None)
    install_fakes(False, None, None)
    sched.run_once(conn)
    status = sched.get_status(conn)
    check("status: after a pass the heartbeat is reported",
          status["runs"] == 1 and status["last_status"] == "ok" and bool(status["last_run_at"]))
    set_env(AUTOPWN_SOC_INTERVAL_SECONDS="60")
    status = sched.get_status(conn)
    check("status: the configured interval is reported",
          status["interval_seconds"] == 60 and status["enabled"] is True)
    check("status: the scheduler is not running unless it was started", status["running"] is False)
    set_env()


def section_thread():
    runs = []
    sched.INITIAL_DELAY_SECONDS = 0
    set_env(AUTOPWN_SOC_INTERVAL_SECONDS="30")
    sched.run_once = lambda *args, **kwargs: runs.append(1) or {"status": "ok"}
    try:
        started = sched.start()
        check("thread: the scheduler starts", started is True and sched.is_running())
        deadline = time.time() + 3
        while not runs and time.time() < deadline:
            time.sleep(0.02)
        check("thread: the loop runs a monitoring pass", len(runs) >= 1)
        second = sched.start()
        loops = sum(1 for t in threading.enumerate() if t.name == "soc-scheduler")
        check("thread: a second start does not add a second loop", second is False and loops == 1)
        sched.stop()
        check("thread: stop ends the loop promptly",
              not sched.is_running() and not any(t.name == "soc-scheduler" for t in threading.enumerate()))
        set_env(AUTOPWN_SOC_SCHEDULER="0")
        check("thread: a switched-off scheduler does not start",
              sched.start() is False and not sched.is_running())
        try:
            sched.stop()
            harmless = True
        except Exception:
            harmless = False
        check("thread: stopping a scheduler that is not running is harmless", harmless)
    finally:
        sched.stop()
        set_env()

    state = {"n": 0}

    def flaky():
        state["n"] += 1
        if state["n"] == 1:
            raise RuntimeError("simulated crash")
        return {"status": "ok"}

    sched.run_once = flaky
    halt = threading.Event()
    worker = threading.Thread(target=sched._loop, args=(halt, 0.05), daemon=True)
    logging.disable(logging.CRITICAL)
    try:
        worker.start()
        deadline = time.time() + 3
        while state["n"] < 2 and time.time() < deadline:
            time.sleep(0.02)
    finally:
        halt.set()
        worker.join(3)
        logging.disable(logging.NOTSET)
    check("thread: a crash in one pass does not stop the loop", state["n"] >= 2)


def read(path):
    with open(path) as handle:
        return handle.read()


def section_wiring():
    conn = make_conn()
    status = soc_api._scheduler_status(conn)
    keys = {"enabled", "interval_seconds", "running", "last_run_at", "last_status", "last_detail", "runs", "failures"}
    check("wiring: the response overview can include the scheduler status",
          isinstance(status, dict) and keys <= set(status))
    saved = sched.get_status

    def broken(connection):
        raise RuntimeError("simulated")

    sched.get_status = broken
    try:
        check("wiring: an unreadable scheduler status becomes None instead of an error",
              soc_api._scheduler_status(conn) is None)
    finally:
        sched.get_status = saved
    app_src = read("app.py")
    check("wiring: app.py starts the scheduler only in the serving process",
          "soc_scheduler.start()" in app_src and 'os.environ.get("WERKZEUG_RUN_MAIN") == "true"' in app_src)
    html = read("templates/index.html")
    check("wiring: the dashboard shows the scheduler note",
          html.count('id="socSchedNote"') == 1 and "schedText" in html)
    source = read("soc_scheduler.py")
    forbidden = ("import pipeline", "from scanner", "run_recon", "start_pipeline",
                 "remediate_vulnerability", "paramiko", "subprocess", "nmap")
    check("wiring: the scheduler never scans or changes a target", not any(token in source for token in forbidden))


try:
    for section in (section_config, section_run, section_status, section_thread, section_wiring):
        guarded(section)
finally:
    sched.stop()
    (soc_engine.run_detection, soc_engine.sweep_responses, sched.run_once,
     sched._connect, sched.INITIAL_DELAY_SECONDS) = SAVED
    for key, value in SAVED_ENV.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
