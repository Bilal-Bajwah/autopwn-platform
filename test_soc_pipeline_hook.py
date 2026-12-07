import logging
import sqlite3
import sys
import traceback

import pipeline
import soc_engine

soc_engine.AUDIT_ENABLED = False
soc_engine.RESPONSE_ENABLED = False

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


def new_job(auto_remediate):
    job_id = "test-job-%d" % len(pipeline.PIPELINE_JOBS)
    pipeline.PIPELINE_JOBS[job_id] = {
        "status": "running", "user_id": None, "auto_remediate": auto_remediate,
        "step": "starting_recon", "scan_id": None, "error": None, "remediation_results": [],
    }
    return job_id


def make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
    CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target_ip TEXT, status TEXT);
    CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, port INTEGER,
        protocol TEXT, state TEXT, service_name TEXT, product TEXT, version TEXT);
    CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
        cve_id TEXT, severity TEXT);
    """)
    return conn


def section_hook():
    calls = []
    saved = (pipeline.run_recon, pipeline._run_soc_analysis, pipeline.get_scan_details)
    try:
        pipeline.run_recon = lambda target_ip, user_id=None: 42

        def fake_soc(scan_id):
            calls.append(("soc", scan_id))
            return {"status": "baseline_created"}

        def fake_details(scan_id):
            calls.append(("details", scan_id))
            return {"vulnerabilities": []}

        pipeline._run_soc_analysis = fake_soc
        pipeline.get_scan_details = fake_details

        job = new_job(False)
        pipeline._run_pipeline(job, "10.0.0.5", None, False)
        state = pipeline.PIPELINE_JOBS[job]
        check("hook: SOC analysis runs for the finished scan", calls == [("soc", 42)])
        check("hook: job without remediation is done", state["status"] == "done")
        check("hook: SOC result is stored on the job", state.get("soc") == {"status": "baseline_created"})

        del calls[:]
        job2 = new_job(True)
        pipeline._run_pipeline(job2, "10.0.0.5", None, True)
        check("hook: SOC analysis runs before remediation", calls == [("soc", 42), ("details", 42)])
        check("hook: job with remediation is done", pipeline.PIPELINE_JOBS[job2]["status"] == "done")
    finally:
        pipeline.run_recon, pipeline._run_soc_analysis, pipeline.get_scan_details = saved


def section_failure_isolation():
    saved_recon = pipeline.run_recon
    saved_analyze = soc_engine.analyze_scan_standalone
    logging.disable(logging.CRITICAL)
    try:
        pipeline.run_recon = lambda target_ip, user_id=None: 7

        def boom(scan_id):
            raise RuntimeError("simulated SOC failure")

        soc_engine.analyze_scan_standalone = boom
        job = new_job(False)
        pipeline._run_pipeline(job, "10.0.0.5", None, False)
        state = pipeline.PIPELINE_JOBS[job]
        check("isolation: a SOC failure does not fail the pipeline",
              state["status"] == "done" and state["error"] is None)
        check("isolation: a failed SOC analysis is stored as None", state.get("soc") is None)
    finally:
        logging.disable(logging.NOTSET)
        pipeline.run_recon = saved_recon
        soc_engine.analyze_scan_standalone = saved_analyze


def section_standalone():
    saved = soc_engine._connect
    try:
        conn = make_conn()
        sid = conn.execute("INSERT INTO scans (target_ip, status) VALUES ('10.0.0.5', 'completed')").lastrowid
        conn.commit()
        soc_engine._connect = lambda: conn
        result = soc_engine.analyze_scan_standalone(sid)
        check("standalone: first completed scan creates the baseline", result["status"] == "baseline_created")

        conn2 = make_conn()
        soc_engine._connect = lambda: conn2
        check("standalone: unknown scan id is reported",
              soc_engine.analyze_scan_standalone(999)["status"] == "scan_not_found")
        try:
            conn.execute("SELECT 1")
            check("standalone: connection is closed after use", False)
        except sqlite3.ProgrammingError:
            check("standalone: connection is closed after use", True)
    finally:
        soc_engine._connect = saved


for section in (section_hook, section_failure_isolation, section_standalone):
    guarded(section)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
