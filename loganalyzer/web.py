"""FastAPI web interface for CROWENOX Security Portal and loganalyzer (the CLI is unaffected)."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import math
import os
import re
import socket
import time
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from loganalyzer.detectors.bruteforce import BruteForceDetector
from loganalyzer.parsers.auth_log import AuthLogParser

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MiB
RAW_PREVIEW_LINES = 500
MAX_EVIDENCE_LINES = 100

MAX_SCAN_PORTS = 1024
PORT_SCAN_ALLOWLIST: set[str] = {
    h.strip().lower()
    for h in os.getenv("CROWENOX_SCAN_ALLOWLIST", "127.0.0.1,localhost,::1").split(",")
    if h.strip()
}

_HASH_ALGORITHMS = {
    "md5": ("MD5", hashlib.md5),
    "sha1": ("SHA-1", hashlib.sha1),
    "sha-1": ("SHA-1", hashlib.sha1),
    "sha256": ("SHA-256", hashlib.sha256),
    "sha-256": ("SHA-256", hashlib.sha256),
    "sha512": ("SHA-512", hashlib.sha512),
    "sha-512": ("SHA-512", hashlib.sha512),
}

_COMMON_WORDS = {
    "password", "pass", "admin", "root", "user", "login", "welcome", "qwerty",
    "letmein", "monkey", "dragon", "football", "baseball", "shadow", "master",
    "superman", "batman", "trustno1", "iloveyou", "secret", "changeme", "default",
    "guest", "test", "oracle", "ubuntu", "kali", "crowenox", "123456", "12345678",
    "123456789", "000000", "111111", "abc123", "qwerty123", "admin123", "p@ssw0rd",
}

_SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm")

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


class PortScanRequest(BaseModel):
    host: str = Field(default="127.0.0.1", min_length=1, max_length=255)
    ports: str = Field(default="22,80,443,8000,8080", min_length=1, max_length=2000)
    timeout_ms: int = Field(default=200, ge=50, le=2000)


class PasswordStrengthRequest(BaseModel):
    password: str = Field(max_length=1024)


def _html_page(filename: str) -> FileResponse:
    return FileResponse(STATIC_DIR / filename, media_type="text/html", headers=_HTML_HEADERS)


def _parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for token in spec.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-", 1)
            if not (pieces[0].strip().isdigit() and pieces[1].strip().isdigit()):
                raise HTTPException(400, f"Invalid port range: {part}")
            start, end = int(pieces[0].strip()), int(pieces[1].strip())
            if start < 1 or end > 65535 or start > end:
                raise HTTPException(400, f"Port range out of bounds (1-65535): {part}")
            if len(ports) + (end - start + 1) > MAX_SCAN_PORTS:
                raise HTTPException(400, f"Too many ports requested (max {MAX_SCAN_PORTS})")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise HTTPException(400, f"Invalid port number: {part}")
            port = int(part)
            if port < 1 or port > 65535:
                raise HTTPException(400, f"Port out of bounds (1-65535): {port}")
            ports.add(port)
            if len(ports) > MAX_SCAN_PORTS:
                raise HTTPException(400, f"Too many ports requested (max {MAX_SCAN_PORTS})")
    if not ports:
        raise HTTPException(400, "No valid ports specified")
    return sorted(ports)


def _probe_tcp_port(host: str, port: int, timeout_s: float) -> dict | None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        try:
            if sock.connect_ex((host, port)) == 0:
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"
                return {"port": port, "protocol": "tcp", "state": "open", "service": service}
        except OSError:
            return None
    return None


def _format_crack_time(seconds: float) -> str:
    if seconds < 1:
        return "instant (< 1 second)"
    units = [
        ("second", 60),
        ("minute", 60),
        ("hour", 24),
        ("day", 30.4375),
        ("month", 12),
        ("year", 100),
        ("century", 1000),
    ]
    value = seconds
    for name, factor in units:
        if value < factor:
            rounded = max(1, round(value))
            plural = "centuries" if name == "century" and rounded != 1 else f"{name}s" if rounded != 1 else name
            return f"{rounded:,} {plural}"
        value /= factor
    return "millions of years+"


def _evaluate_password(password: str) -> dict:
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    has_length = length >= 12

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 33

    raw_entropy = length * math.log2(pool) if (length > 0 and pool > 0) else 0.0

    patterns: list[str] = []
    penalty_bits = 0.0
    lower_pw = password.lower()

    if length == 0:
        return {
            "score": 0,
            "rating": "Empty",
            "entropy_bits": 0.0,
            "crack_time_display": "instant",
            "length": 0,
            "checks": {
                "length": False,
                "lowercase": False,
                "uppercase": False,
                "digits": False,
                "symbols": False,
            },
            "patterns": [],
            "recommendations": ["Enter a password to evaluate its strength."],
        }

    matched_words = sorted({w for w in _COMMON_WORDS if w in lower_pw})
    if matched_words:
        patterns.append(f"Contains common word or password ({', '.join(matched_words[:3])})")
        penalty_bits += 20.0

    if re.search(r"(.)\1\1", password):
        patterns.append("Contains repeated characters (e.g. aaa, 111)")
        penalty_bits += 10.0

    has_seq = False
    for seq in _SEQUENCES:
        for i in range(len(seq) - 2):
            tri = seq[i : i + 3]
            if tri in lower_pw or tri[::-1] in lower_pw:
                has_seq = True
                break
        if has_seq:
            break
    if has_seq:
        patterns.append("Contains sequential or keyboard pattern (e.g. 123, abc, qwe)")
        penalty_bits += 12.0

    if re.search(r"(19|20)\d{2}", password):
        patterns.append("Contains a year-like pattern (e.g. 1990-2099)")
        penalty_bits += 6.0

    if length > 0 and len(set(password)) <= max(2, length // 3):
        patterns.append("Low character diversity (many repeated characters)")
        penalty_bits += 10.0

    effective_entropy = max(0.0, round(raw_entropy - penalty_bits, 1))
    # Assume 1e10 offline guesses/sec (fast GPU hash cracking)
    guesses = 2.0 ** min(effective_entropy, 128.0)
    crack_seconds = guesses / 1e10
    crack_time = _format_crack_time(crack_seconds)

    score = int(min(100, round((effective_entropy / 80.0) * 100)))
    if length < 8:
        score = min(score, 35)
    if matched_words and lower_pw in _COMMON_WORDS:
        score = min(score, 15)

    if score < 25:
        rating = "Very Weak"
    elif score < 50:
        rating = "Weak"
    elif score < 70:
        rating = "Fair"
    elif score < 88:
        rating = "Strong"
    else:
        rating = "Very Strong"

    recommendations: list[str] = []
    if length < 12:
        recommendations.append("Use at least 12-16 characters for strong offline resistance.")
    if not has_upper:
        recommendations.append("Add uppercase letters (A-Z).")
    if not has_lower:
        recommendations.append("Add lowercase letters (a-z).")
    if not has_digit:
        recommendations.append("Include numeric digits (0-9).")
    if not has_symbol:
        recommendations.append("Include special symbols (e.g. !@#$%^&*).")
    if matched_words:
        recommendations.append("Avoid dictionary words, usernames, or leaked passwords.")
    if has_seq:
        recommendations.append("Avoid predictable sequences like 123, abc, or qwerty.")
    if not recommendations:
        recommendations.append("Strong password structure. Use a unique password per service.")

    return {
        "score": score,
        "rating": rating,
        "entropy_bits": effective_entropy,
        "crack_time_display": crack_time,
        "length": length,
        "checks": {
            "length": has_length,
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
        },
        "patterns": patterns,
        "recommendations": recommendations,
    }


@app.get("/", include_in_schema=False)
def portal() -> FileResponse:
    return _html_page("portal.html")


@app.get("/tools/log-analyzer", include_in_schema=False)
def log_analyzer() -> FileResponse:
    return _html_page("index.html")


@app.get("/tools/port-scanner", include_in_schema=False)
def port_scanner_page() -> FileResponse:
    return _html_page("port_scanner.html")


@app.get("/tools/hash-checker", include_in_schema=False)
def hash_checker_page() -> FileResponse:
    return _html_page("hash_checker.html")


@app.get("/tools/password-strength", include_in_schema=False)
def password_strength_page() -> FileResponse:
    return _html_page("password_strength.html")


@app.post("/api/port-scan")
def port_scan(req: PortScanRequest) -> dict:
    host = req.host.strip().lower()
    if host not in PORT_SCAN_ALLOWLIST:
        allowed = ", ".join(sorted(PORT_SCAN_ALLOWLIST))
        raise HTTPException(403, f"Host '{req.host}' is not in the scan allowlist ({allowed})")

    ports = _parse_ports(req.ports)
    timeout_s = req.timeout_ms / 1000.0
    t0 = time.perf_counter()
    workers = min(64, len(ports))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: _probe_tcp_port(host, p, timeout_s), ports))
    open_ports = [r for r in results if r is not None]
    duration_ms = round((time.perf_counter() - t0) * 1000, 1)

    return {
        "host": host,
        "scanned_count": len(ports),
        "open_count": len(open_ports),
        "duration_ms": duration_ms,
        "allowlist": sorted(PORT_SCAN_ALLOWLIST),
        "open_ports": open_ports,
    }


@app.post("/api/hash")
def compute_hash(
    algorithm: Annotated[str, Form()] = "sha256",
    text: Annotated[str | None, Form()] = None,
    expected_hash: Annotated[str | None, Form()] = None,
    file: Annotated[UploadFile | None, File()] = None,
) -> dict:
    algo_key = algorithm.strip().lower()
    if algo_key not in _HASH_ALGORITHMS:
        raise HTTPException(400, f"Unsupported algorithm '{algorithm}'. Choose MD5, SHA-1, SHA-256, or SHA-512.")

    canonical_name, factory = _HASH_ALGORITHMS[algo_key]

    if file is not None and file.filename:
        data = file.file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"File too large (max {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB)")
        source = file.filename
    elif text is not None:
        data = text.encode("utf-8")
        source = "text"
    else:
        raise HTTPException(400, "Provide either text input or a file to hash.")

    digest = factory(data).hexdigest()
    expected = expected_hash.strip().lower() if expected_hash and expected_hash.strip() else None
    matched = hmac.compare_digest(digest.lower(), expected) if expected is not None else None

    return {
        "algorithm": canonical_name,
        "source": source,
        "bytes": len(data),
        "digest": digest,
        "expected": expected,
        "matched": matched,
    }


@app.post("/api/password-strength")
def password_strength(req: PasswordStrengthRequest) -> JSONResponse:
    return JSONResponse(
        _evaluate_password(req.password),
        headers={"Cache-Control": "no-store"},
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
