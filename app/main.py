# version: 7
# path: app/main.py
# project: AyFondation/AyBomVulnScan

import asyncio
import io
import json
import logging
import os
import shutil
import zipfile
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from scanner import (
    DB_STATUS,
    ScanJob,
    ScannerEvent,
    ScanStatus,
    create_job,
    databases_ready,
    get_config_view,
    get_job,
    load_config,
    run_scan_job,
    warm_databases,
)
from validator import BomFormat, validate_bom

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

CONFIG_PATH = os.environ.get("CONFIG_PATH", "config.yml")
config = load_config(CONFIG_PATH)

# ---------------------------------------------------------------------------
# SSE event bus (job_id → list of queues)
# ---------------------------------------------------------------------------

_sse_queues: dict[str, list[asyncio.Queue]] = {}


def _emit_event(event: ScannerEvent) -> None:  # pragma: no cover - dead stub, superseded by _make_emitter
    """Push event to all SSE subscribers of the job owning this scanner."""
    # Broadcast to all queues (job_id resolved at subscription time via closure)
    pass  # resolved per-job in the scan task below


def _make_emitter(job_id: str):
    def emit(event: ScannerEvent) -> None:
        queues = _sse_queues.get(job_id, [])
        payload = json.dumps(asdict(event))
        for q in queues:
            q.put_nowait(payload)
    return emit


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    temp_dir = config.get("scan", {}).get("temp_dir", "/tmp/aybomvulnscan")
    Path(temp_dir).mkdir(parents=True, exist_ok=True)
    # Pre-warm scanner DBs in the background so the app starts (and stays healthy)
    # immediately while the first-scan latency is absorbed up front.
    if config.get("scan", {}).get("warm_db_on_startup", True):
        asyncio.create_task(warm_databases(config))
    yield
    # Cleanup on shutdown
    shutil.rmtree(temp_dir, ignore_errors=True)


app = FastAPI(
    title="AyBomVulnScan",
    description="Multi-scanner BOM vulnerability analysis — AyFondation",
    version="1.0.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {"status": "ok", "version": "1.0.0"}


# ---------------------------------------------------------------------------
# GET /ready — DB warm-up readiness (drives the UI "preparing databases" banner)
# ---------------------------------------------------------------------------

@app.get("/ready")
async def ready():
    is_ready = databases_ready()
    return JSONResponse(
        status_code=200 if is_ready else 503,
        content={"ready": is_ready, "databases": dict(DB_STATUS)},
    )


# ---------------------------------------------------------------------------
# GET /config — read-only runtime config view (IHM)
# ---------------------------------------------------------------------------

@app.get("/config")
async def get_config():
    """Secret-free snapshot of the active config + live local scanner versions."""
    return JSONResponse(content=await get_config_view(config))


# ---------------------------------------------------------------------------
# POST /scan — upload BOM and start scan job
# ---------------------------------------------------------------------------

# osv-scanner infers the SBOM format from the *filename*, not the content, so an
# upload kept under its original name fails with "Invalid SBOM filename". Persist
# it under a canonical, recognized name; trivy/grype detect by content and are
# unaffected by the rename.
_CANONICAL_BOM_NAME = {
    BomFormat.CYCLONEDX_JSON: "bom.cdx.json",
    BomFormat.CYCLONEDX_XML:  "bom.cdx.xml",
    BomFormat.SPDX_JSON:      "bom.spdx.json",
    BomFormat.SPDX_TV:        "bom.spdx",
}


def _canonical_bom_filename(fmt: BomFormat) -> str:
    """Return an osv-scanner-recognized filename for a validated BOM format."""
    return _CANONICAL_BOM_NAME.get(fmt, "bom.cdx.json")


@app.post("/scan")
async def start_scan(file: UploadFile = File(...)):
    max_mb = config.get("bom", {}).get("max_size_mb", 50)
    content = await file.read()

    if len(content) > max_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File too large (max {max_mb} MB)")

    # Validate BOM
    validation = validate_bom(file.filename or "upload", content)
    if not validation.valid:
        raise HTTPException(status_code=400, detail={
            "message": "Invalid BOM",
            "errors": validation.errors,
            "warnings": validation.warnings,
            "format": validation.format,
        })

    # Write BOM to temp dir
    temp_dir = config.get("scan", {}).get("temp_dir", "/tmp/aybomvulnscan")
    job = create_job("")  # create job first to get job_id
    bom_path = Path(temp_dir) / job.job_id / _canonical_bom_filename(validation.format)
    bom_path.parent.mkdir(parents=True, exist_ok=True)
    bom_path.write_bytes(content)
    job.bom_path = str(bom_path)
    job.bom_format = validation.format
    job.component_count = validation.component_count

    # Init SSE queue registry for this job
    _sse_queues[job.job_id] = []

    # Launch scan in background
    emitter = _make_emitter(job.job_id)
    asyncio.create_task(_run_and_finalize(job, emitter))

    return {
        "job_id": job.job_id,
        "format": validation.format,
        "component_count": validation.component_count,
        "warnings": validation.warnings,
    }


async def _run_and_finalize(job: ScanJob, emitter) -> None:
    try:
        await run_scan_job(job, config, emitter)
    except Exception as e:
        logger.error(f"Job {job.job_id} failed: {e}")
        job.status = ScanStatus.ERROR
    finally:
        # Signal SSE consumers that the stream is done
        for q in _sse_queues.get(job.job_id, []):
            q.put_nowait("__done__")


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/status — SSE progression stream
# ---------------------------------------------------------------------------

@app.get("/scan/{job_id}/status")
async def scan_status(job_id: str):
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    async def event_generator() -> AsyncIterator[str]:
        q: asyncio.Queue = asyncio.Queue()
        _sse_queues.setdefault(job_id, []).append(q)
        try:
            # Job already finished before this client subscribed: the terminal
            # "__done__" was broadcast to earlier subscribers only. Emit done now
            # instead of blocking until the keepalive timeout.
            if job.status in (ScanStatus.DONE, ScanStatus.ERROR) and q.empty():
                yield "event: done\ndata: {}\n\n"
                return
            while True:
                try:
                    payload = await asyncio.wait_for(q.get(), timeout=30)
                except asyncio.TimeoutError:  # pragma: no cover - 30s keepalive, not exercised in tests
                    yield "event: ping\ndata: {}\n\n"
                    continue

                if payload == "__done__":
                    yield "event: done\ndata: {}\n\n"
                    break
                yield f"event: scanner_event\ndata: {payload}\n\n"
        finally:
            queues = _sse_queues.get(job_id, [])
            if q in queues:
                queues.remove(q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/results — JSON results
# ---------------------------------------------------------------------------

@app.get("/scan/{job_id}/results")
async def scan_results(job_id: str):
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job.status not in (ScanStatus.DONE, ScanStatus.ERROR):
        raise HTTPException(status_code=202, detail="Scan in progress")

    output = {}
    for scanner_name, result in job.results.items():
        output[scanner_name] = {
            "status": result.status,
            "error": result.error,
            "findings": [
                {
                    "cve_id":        f.cve_id,
                    "severity":      f.severity,
                    "component":     f.component,
                    "version":       f.version,
                    "fixed_version": f.fixed_version,
                    "description":   f.description,
                }
                for f in result.findings
            ],
        }
    return JSONResponse(content=output)


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/meta — scan metadata for exports (versions, timestamp)
# ---------------------------------------------------------------------------

@app.get("/scan/{job_id}/meta")
async def scan_meta(job_id: str):
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    scanners = {
        name: {
            "version": job.scanner_versions.get(name),
            "db_version": job.db_versions.get(name),
        }
        for name in job.results
    }
    return JSONResponse(content={
        "tool": "AyBomVulnScan",
        "extracted_at": job.created_at,
        "bom_format": job.bom_format,
        "component_count": job.component_count,
        "scanners": scanners,
    })


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/download — ZIP of raw scanner outputs
# ---------------------------------------------------------------------------

@app.get("/scan/{job_id}/download")
async def download_results(job_id: str):
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job.status not in (ScanStatus.DONE, ScanStatus.ERROR):
        raise HTTPException(status_code=202, detail="Scan in progress")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for scanner_name, result in job.results.items():
            filename = f"{scanner_name}_results.json"
            zf.writestr(filename, json.dumps(result.raw, indent=2))

        # Add consolidated findings
        consolidated = {
            name: [
                {
                    "cve_id":        f.cve_id,
                    "severity":      f.severity,
                    "component":     f.component,
                    "version":       f.version,
                    "fixed_version": f.fixed_version,
                    "description":   f.description,
                }
                for f in res.findings
            ]
            for name, res in job.results.items()
        }
        zf.writestr("consolidated.json", json.dumps(consolidated, indent=2))

    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename=aybomvulnscan_{job_id[:8]}.zip"},
    )


# ---------------------------------------------------------------------------
# Static files (IHM)
# ---------------------------------------------------------------------------

static_dir = Path(__file__).parent / "static"
if static_dir.exists():
    app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="static")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover - process entry point
    import uvicorn
    port = int(os.environ.get("PORT", config.get("server", {}).get("port", 8000)))
    host = config.get("server", {}).get("host", "0.0.0.0")
    uvicorn.run("main:app", host=host, port=port, reload=False)
