import asyncio
import json
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

from scanner.engine import run_scan
from scanner.wordlists import WORDLISTS

app = FastAPI(title="LeakRadar")

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# In-memory scan store (good enough for a local tool; swap for Redis in prod)
_scans: dict = {}


class ScanRequest(BaseModel):
    url: str
    categories: list[str] | None = None
    concurrency: int = 15


@app.get("/", response_class=HTMLResponse)
async def index():
    return Path("static/index.html").read_text(encoding="utf-8")


@app.get("/api/wordlists")
async def wordlists():
    return {
        k: {"label": v["label"], "count": len(v["entries"])}
        for k, v in WORDLISTS.items()
    }


@app.post("/api/scan")
async def create_scan(req: ScanRequest):
    scan_id = str(uuid.uuid4())
    _scans[scan_id] = {
        "id": scan_id,
        "status": "running",
        "url": req.url,
        "progress": 0,
        "total": 0,
        "current_path": "",
        "findings": [],
        "_events": [],
    }
    asyncio.create_task(_run(scan_id, req))
    return {"scan_id": scan_id}


async def _run(scan_id: str, req: ScanRequest):
    state = _scans[scan_id]

    async def on_progress(scanned: int, total: int, path: str):
        state["progress"] = scanned
        state["total"] = total
        state["current_path"] = path
        state["_events"].append({"type": "progress", "scanned": scanned, "total": total, "path": path})

    async def on_finding(finding: dict):
        state["findings"].append(finding)
        state["_events"].append({"type": "finding", "data": finding})

    try:
        await run_scan(
            req.url,
            categories=req.categories,
            concurrency=req.concurrency,
            on_progress=on_progress,
            on_finding=on_finding,
        )
        state["status"] = "completed"
        state["_events"].append({"type": "done"})
    except Exception as exc:
        state["status"] = "error"
        state["error"] = str(exc)
        state["_events"].append({"type": "error", "message": str(exc)})


@app.get("/api/scan/{scan_id}/stream")
async def stream(scan_id: str, request: Request):
    if scan_id not in _scans:
        return {"error": "not found"}

    async def generator():
        cursor = 0
        while True:
            if await request.is_disconnected():
                break
            state = _scans[scan_id]
            events = state["_events"]
            while cursor < len(events):
                yield f"data: {json.dumps(events[cursor])}\n\n"
                cursor += 1
            if state["status"] in ("completed", "error"):
                break
            await asyncio.sleep(0.08)

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    if scan_id not in _scans:
        return {"error": "not found"}
    s = _scans[scan_id]
    return {k: v for k, v in s.items() if not k.startswith("_")}
