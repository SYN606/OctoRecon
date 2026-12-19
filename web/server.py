from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import os
import io
import json
import uuid
import asyncio
from typing import List, Optional, Dict, Any

from core.scanner import Scanner
from core.module_loader import load_modules
from core.exporter import export_to_csv, export_to_pdf
from config import ALLOW_PRIVATE_TARGETS
import database

app = FastAPI(title="OctoRecon Web Dashboard")
app.add_middleware(GZipMiddleware, minimum_size=1000)

WEB_DIR = os.path.dirname(__file__)
TEMPLATES_DIR = os.path.join(WEB_DIR, "templates")
TEMPLATES_ASSETS_DIR = os.path.join(TEMPLATES_DIR, "assets")
if os.path.isdir(TEMPLATES_ASSETS_DIR):
    app.mount("/assets",
              StaticFiles(directory=TEMPLATES_ASSETS_DIR),
              name="assets")

# In-memory progress and job tracker for live scans (keyed by job_id)
active_scans_progress: Dict[str, Dict[str, Any]] = {}
scan_jobs: Dict[str, Dict[str, Any]] = {}


class ScanRequest(BaseModel):
    target: str
    modules: Optional[List[str]] = None
    active_mode: bool = False
    random_agent: bool = True


@app.on_event("startup")
async def startup_event():
    await database.init_db()


@app.get("/", response_class=HTMLResponse)
async def index():
    """Serves the built frontend from web/templates/index.html."""
    html_path = os.path.join(TEMPLATES_DIR, "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        return f.read()


@app.get("/api/modules")
async def get_modules():
    """Returns the list of dynamically loaded modules."""
    modules = load_modules()
    return [{"name": m.name, "category": m.category} for m in modules]


@app.get("/api/scans")
async def get_scans(limit: int = 50, offset: int = 0):
    """Returns past scans from the SQLite database."""
    scans = await database.list_scans(limit=limit, offset=offset)
    return scans


@app.get("/api/scans/diff")
async def diff_scans(id1: int, id2: int):
    """Compare two saved scans and return grade/score delta and finding changes."""
    s1 = await database.get_scan(id1)
    s2 = await database.get_scan(id2)
    if not s1 or not s2:
        missing = id1 if not s1 else id2
        raise HTTPException(status_code=404,
                            detail=f"Scan ID {missing} not found")

    r1 = s1.get("report", {})
    r2 = s2.get("report", {})
    score1 = r1.get("total_score", 0)
    score2 = r2.get("total_score", 0)

    def _collect(rep: dict) -> dict[tuple[str, str, str], dict]:
        items: dict[tuple[str, str, str], dict] = {}
        for mod_name, mod in rep.get("modules", {}).items():
            for f in mod.get("findings", []) or []:
                sev = str(f.get("severity", "INFO"))
                title = str(f.get("title", ""))
                items[(mod_name, sev, title)] = {
                    "module": mod_name,
                    "severity": sev,
                    "title": title,
                    "description": str(f.get("description", "")),
                }
        return items

    f1 = _collect(r1)
    f2 = _collect(r2)
    new_keys = sorted(set(f2.keys()) - set(f1.keys()))
    resolved_keys = sorted(set(f1.keys()) - set(f2.keys()))

    return {
        "id1": id1,
        "id2": id2,
        "target1": s1.get("target"),
        "target2": s2.get("target"),
        "grade1": r1.get("grade", "N/A"),
        "grade2": r2.get("grade", "N/A"),
        "score1": score1,
        "score2": score2,
        "score_delta": score2 - score1,
        "new_findings": [f2[k] for k in new_keys],
        "resolved_findings": [f1[k] for k in resolved_keys],
    }


@app.get("/api/scans/{scan_id}")
async def get_scan_report(scan_id: int):
    """Retrieves a specific scan report from the SQLite database."""
    scan = await database.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan.get("report", {})


@app.delete("/api/scans/{scan_id}")
async def delete_scan_entry(scan_id: int):
    """Deletes a scan entry from the SQLite database."""
    deleted = await database.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404,
                            detail="Scan not found or already deleted")
    return {"status": "success", "message": f"Scan {scan_id} deleted."}


@app.get("/api/export/{scan_id}/csv")
async def export_scan_csv(scan_id: int):
    """Exports a past scan report to CSV format."""
    scan = await database.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    report = scan.get("report", {})
    csv_text = export_to_csv(report)
    target_clean = scan.get("target",
                            "scan").replace("https://",
                                            "").replace("http://",
                                                        "").replace("/", "_")
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={
            "Content-Disposition":
            f"attachment; filename=octorecon_{target_clean}_{scan_id}.csv"
        })


@app.get("/api/export/{scan_id}/pdf")
async def export_scan_pdf(scan_id: int):
    """Exports a past scan report to a PDF document."""
    scan = await database.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    report = scan.get("report", {})

    # Generate in-memory PDF
    pdf_buffer = io.BytesIO()
    success = export_to_pdf(report, pdf_buffer)
    if not success:
        raise HTTPException(status_code=500,
                            detail="Failed to generate PDF report")

    target_clean = scan.get("target",
                            "scan").replace("https://",
                                            "").replace("http://",
                                                        "").replace("/", "_")
    return Response(
        content=pdf_buffer.getvalue(),
        media_type="application/pdf",
        headers={
            "Content-Disposition":
            f"attachment; filename=octorecon_{target_clean}_{scan_id}.pdf"
        })


def _prune_old_jobs():
    """Keep at most 50 completed/failed jobs in memory."""
    finished = [
        jid for jid, job in scan_jobs.items()
        if job.get("status") in ("completed", "failed")
    ]
    for jid in finished[:-50]:
        scan_jobs.pop(jid, None)


async def _execute_scan_job(job_id: str,
                            request: ScanRequest) -> Dict[str, Any]:
    target_clean = request.target.strip()
    active_scans_progress[job_id] = {
        "target": target_clean,
        "percent": 0,
        "status": "Connecting...",
        "module": "",
    }
    scan_jobs[job_id] = {
        "job_id": job_id,
        "target": target_clean,
        "status": "running",
        "percent": 0,
        "module": "",
        "message": "Connecting...",
        "report": None,
        "error": None,
    }

    def progress_callback(prog_data):
        state = {
            "target":
            target_clean,
            "percent":
            prog_data.get("percent", 0),
            "module":
            prog_data.get("module", ""),
            "status":
            f"Scanned {prog_data.get('completed', 0)}/{prog_data.get('total', 0)} modules",
        }
        active_scans_progress[job_id] = state
        if job_id in scan_jobs:
            scan_jobs[job_id]["percent"] = state["percent"]
            scan_jobs[job_id]["module"] = state["module"]
            scan_jobs[job_id]["message"] = state["status"]

    async with Scanner(
            target=target_clean,
            selected_modules=request.modules,
            quiet=True,
            active_mode=request.active_mode,
            block_private_ips=not ALLOW_PRIVATE_TARGETS,
            random_agent=request.random_agent,
            on_progress=progress_callback,
    ) as scanner:
        try:
            connected = await scanner.connect()
            if not connected:
                err_msg = scanner.last_error or (
                    f"Failed to connect to '{request.target}'. Please check if the host is valid and reachable."
                )
                scan_jobs[job_id]["status"] = "failed"
                scan_jobs[job_id]["error"] = err_msg
                raise HTTPException(status_code=400, detail=err_msg)

            await scanner.run_modules()
            await scanner.finish()

            report_dict = scanner.report.model_dump()
            report_dict["scan_id"] = scanner.scan_id
            scan_jobs[job_id]["status"] = "completed"
            scan_jobs[job_id]["percent"] = 100
            scan_jobs[job_id]["report"] = report_dict
            return report_dict
        except HTTPException:
            raise
        except Exception as e:
            scan_jobs[job_id]["status"] = "failed"
            scan_jobs[job_id]["error"] = str(e)
            raise
        finally:
            active_scans_progress.pop(job_id, None)
            _prune_old_jobs()


@app.post("/api/scan")
async def start_scan(request: ScanRequest):
    """Executes the OctoRecon scanner synchronously and returns the JSON report."""
    job_id = str(uuid.uuid4())
    return await _execute_scan_job(job_id, request)


@app.post("/api/scan/start")
async def start_scan_async(request: ScanRequest):
    """Starts an asynchronous background scan and returns a job_id immediately."""
    job_id = str(uuid.uuid4())

    async def _runner():
        try:
            await _execute_scan_job(job_id, request)
        except Exception:
            pass

    scan_jobs[job_id] = {
        "job_id": job_id,
        "target": request.target.strip(),
        "status": "running",
        "percent": 0,
        "module": "",
        "message": "Queued...",
        "report": None,
        "error": None,
    }
    asyncio.create_task(_runner())
    return {"job_id": job_id, "status": "running"}


@app.get("/api/scan/jobs/{job_id}")
async def get_scan_job(job_id: str):
    """Returns the status and completed report (if ready) for an async scan job."""
    job = scan_jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return job


@app.get("/api/scan/progress")
async def scan_progress_stream():
    """SSE endpoint to stream current scan progress."""

    async def event_generator():
        while True:
            if active_scans_progress:
                data = json.dumps(active_scans_progress)
                yield f"data: {data}\n\n"
            else:
                yield "data: {}\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(event_generator(), media_type="text/event-stream")
