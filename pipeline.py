import threading
import uuid
import logging
from scanner.recon_pipeline import run_recon
from exploitation_engine import run_all_exploits

logger = logging.getLogger(__name__)

# In-memory job tracker: { job_id: {status, step, scan_id, error} }
PIPELINE_JOBS = {}


def start_pipeline(target_ip):
    job_id = str(uuid.uuid4())
    PIPELINE_JOBS[job_id] = {
        "status": "running",
        "step": "starting_recon",
        "scan_id": None,
        "error": None
    }

    thread = threading.Thread(target=_run_pipeline, args=(job_id, target_ip), daemon=True)
    thread.start()
    return job_id


def _run_pipeline(job_id, target_ip):
    try:
        PIPELINE_JOBS[job_id]["step"] = "running_recon"
        scan_id = run_recon(target_ip)
        PIPELINE_JOBS[job_id]["scan_id"] = scan_id

        PIPELINE_JOBS[job_id]["step"] = "exploiting"
        run_all_exploits(scan_id, target_ip)

        PIPELINE_JOBS[job_id]["step"] = "complete"
        PIPELINE_JOBS[job_id]["status"] = "done"
    except Exception as e:
        logger.exception(f"Pipeline job {job_id} failed")
        PIPELINE_JOBS[job_id]["status"] = "error"
        PIPELINE_JOBS[job_id]["error"] = str(e)


def get_job_status(job_id):
    return PIPELINE_JOBS.get(job_id)
