"""Background scan pipeline: runs reconnaissance and remediation for a scan job and tracks the job status in memory."""

import threading
import uuid
import logging
from scanner.recon_pipeline import run_recon
from database import get_scan_details
from remediation_engine import remediate_vulnerability

logger = logging.getLogger(__name__)

# In-memory job tracker: { job_id: {status, step, scan_id, error} }
PIPELINE_JOBS = {}


def start_pipeline(target_ip, user_id=None, auto_remediate=True):
    job_id = str(uuid.uuid4())
    PIPELINE_JOBS[job_id] = {
        "status": "running",
        "user_id": user_id,
        "auto_remediate": auto_remediate,
        "step": "starting_recon",
        "scan_id": None,
        "error": None,
        "remediation_results": []
    }

    thread = threading.Thread(target=_run_pipeline, args=(job_id, target_ip, user_id, auto_remediate), daemon=True)
    thread.start()
    return job_id


def _run_soc_analysis(scan_id):
    """Compare the finished scan with the approved baseline (SOC detection).
    In active mode the SOC response playbooks may also act on new alerts.
    A failure here must never break the scan pipeline."""
    try:
        import soc_engine
        return soc_engine.analyze_scan_standalone(scan_id)
    except Exception:
        logger.exception("SOC analysis failed for scan_id=%s", scan_id)
        return None


def _run_pipeline(job_id, target_ip, user_id=None, auto_remediate=True):
    try:
        PIPELINE_JOBS[job_id]["step"] = "running_recon"
        scan_id = run_recon(target_ip, user_id=user_id)
        PIPELINE_JOBS[job_id]["scan_id"] = scan_id
        PIPELINE_JOBS[job_id]["soc"] = _run_soc_analysis(scan_id)

        if not auto_remediate:
            PIPELINE_JOBS[job_id]["step"] = "complete"
            PIPELINE_JOBS[job_id]["status"] = "done"
            return

        PIPELINE_JOBS[job_id]["step"] = "remediation_in_progress"
        scan_details = get_scan_details(scan_id)
        vulnerabilities = scan_details["vulnerabilities"] if scan_details else []

        remediation_results = []
        for vuln in vulnerabilities:
            cve_id = vuln.get("cve_id") or "N/A-Intentional-Backdoor"
            try:
                outcome = remediate_vulnerability(
                    scan_id=scan_id,
                    vulnerability_id=vuln["id"],
                    cve_id=cve_id,
                    target_ip=target_ip
                )
                remediation_results.append(outcome)
            except Exception as e:
                logger.exception(f"Remediation failed for vuln_id={vuln['id']} in pipeline {job_id}")
                remediation_results.append({
                    "cve_id": cve_id,
                    "vulnerability_id": vuln["id"],
                    "status": "failed",
                    "message": str(e)
                })

        PIPELINE_JOBS[job_id]["remediation_results"] = remediation_results

        PIPELINE_JOBS[job_id]["step"] = "complete"
        PIPELINE_JOBS[job_id]["status"] = "done"
    except Exception as e:
        logger.exception(f"Pipeline job {job_id} failed")
        PIPELINE_JOBS[job_id]["status"] = "error"
        PIPELINE_JOBS[job_id]["error"] = str(e)


def get_job_status(job_id):
    return PIPELINE_JOBS.get(job_id)


if __name__ == "__main__":
    print("[+] ./pipeline.py loaded successfully")
    print("Available functions/classes:", [x for x in dir() if not x.startswith("_")])
