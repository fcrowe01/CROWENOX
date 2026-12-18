"""FastAPI web interface for CROWENOX Security Portal and loganalyzer (the CLI is unaffected)."""
import os
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from loganalyzer.detectors.bruteforce import BruteForceDetector
from loganalyzer.parsers.auth_log import AuthLogParser

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MiB
RAW_PREVIEW_LINES = 500
MAX_EVIDENCE_LINES = 100

# Single-file UI uses inline CSS/JS and local /static assets; nothing external is allowed.
_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_HTML_HEADERS = {
    "Content-Security-Policy": _CSP,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}

app = FastAPI(title="CROWENOX Security Portal", docs_url="/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _html_page(filename: str) -> FileResponse:
    return FileResponse(STATIC_DIR / filename, media_type="text/html", headers=_HTML_HEADERS)


@app.get("/", include_in_schema=False)
def portal() -> FileResponse:
    return _html_page("portal.html")


@app.get("/tools/log-analyzer", include_in_schema=False)
def log_analyzer() -> FileResponse:
    return _html_page("index.html")


@app.get("/tools/port-scanner")
def port_scanner_placeholder() -> JSONResponse:
    return JSONResponse(
        {"tool": "port-scanner", "status": "coming_soon", "message": "Port Scanner is coming soon."},
        status_code=501,
    )


@app.get("/tools/hash-checker")
def hash_checker_placeholder() -> JSONResponse:
    return JSONResponse(
        {"tool": "hash-checker", "status": "coming_soon", "message": "Hash Checker is coming soon."},
        status_code=501,
    )


@app.get("/tools/password-strength")
def password_strength_placeholder() -> JSONResponse:
    return JSONResponse(
        {"tool": "password-strength", "status": "coming_soon", "message": "Password Strength is coming soon."},
        status_code=501,
    )


@app.post("/analyze")
def analyze(
    file: Annotated[UploadFile, File(description="auth.log file")],
    year: Annotated[int | None, Query(ge=1970, le=2100, description="Year for syslog timestamps")] = None,
    threshold: Annotated[int, Query(ge=1, le=100_000)] = 10,
    window: Annotated[int, Query(ge=1, le=86_400, description="seconds")] = 60,
    cooldown: Annotated[int, Query(ge=0, le=86_400, description="seconds")] = 300,
) -> dict:
    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"File too large (max {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB)")
    if not data.strip():
        raise HTTPException(400, "Uploaded file is empty")
    if b"\x00" in data[:8192]:
        raise HTTPException(415, "Binary file; expected a text auth.log")

    lines = data.decode("utf-8", errors="replace").splitlines()
    parser = AuthLogParser(year=year)
    detector = BruteForceDetector(threshold=threshold, window_seconds=window, cooldown_seconds=cooldown)

    ips: set[str] = set()
    raw_by_id: dict[str, str] = {}
    alerts = []
    for event in parser.parse_lines(lines):
        if event.src_ip is not None:
            ips.add(str(event.src_ip))
        if event.outcome == "failure":
            raw_by_id[event.event_id] = event.raw
        alert = detector.process(event)
        if alert is not None:
            item = alert.model_dump(mode="json")
            item["evidence"] = [raw_by_id[i] for i in alert.event_ids[:MAX_EVIDENCE_LINES] if i in raw_by_id]
            alerts.append(item)

    s = parser.stats
    return {
        "filename": file.filename,
        "config": {"year": parser.year, "threshold": threshold, "window": window, "cooldown": cooldown},
        "metrics": {
            "parsed_events": s.parsed,
            "alerts": len(alerts),
            "unique_ips": len(ips),
            "high_severity": sum(a["severity"] in ("high", "critical") for a in alerts),
        },
        "stats": {"parsed": s.parsed, "ignored": s.ignored, "unparsed": s.unparsed, "invalid": s.invalid, "total_lines": len(lines)},
        "alerts": alerts,
        "raw": {"lines": lines[:RAW_PREVIEW_LINES], "total_lines": len(lines), "truncated": len(lines) > RAW_PREVIEW_LINES},
    }


def run() -> None:
    import uvicorn

    uvicorn.run("loganalyzer.web:app", host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8000")))


if __name__ == "__main__":
    run()
