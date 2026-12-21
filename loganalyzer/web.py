"""FastAPI web interface for CROWENOX Security Portal and loganalyzer (the CLI is unaffected)."""
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import hashlib
import hmac
import math
import os
import re
import socket
import time
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from loganalyzer import auth, sandbox, soc_suite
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
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
_HTML_HEADERS = {
    "Content-Security-Policy": _CSP,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    auth.init_db()
    yield


auth.init_db()

app = FastAPI(title="CROWENOX Security Portal", docs_url="/docs", redoc_url=None, lifespan=_lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class PortScanRequest(BaseModel):
    host: str = Field(default="127.0.0.1", min_length=1, max_length=255)
    ports: str = Field(default="22,80,443,8000,8080", min_length=1, max_length=2000)
    timeout_ms: int = Field(default=200, ge=50, le=2000)


class PasswordStrengthRequest(BaseModel):
    password: str = Field(max_length=1024)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class SandboxExecRequest(BaseModel):
    command: str = Field(max_length=1000)
    lesson_id: str | None = Field(default=None, max_length=16)


class ThreatLookupRequest(BaseModel):
    indicator: str = Field(min_length=1, max_length=512)


class ThreatExtractRequest(BaseModel):
    text: str = Field(max_length=100_000)


class BlocklistCreateRequest(BaseModel):
    indicator: str = Field(min_length=1, max_length=512)
    reason: str = Field(default="", max_length=300)


class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    severity: str = Field(default="medium", max_length=20)
    description: str = Field(default="", max_length=4000)
    evidence: str = Field(default="", max_length=20_000)


class CaseStatusRequest(BaseModel):
    status: str = Field(min_length=1, max_length=20)


class FlagSubmitRequest(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=32)
    flag: str = Field(min_length=1, max_length=256)


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
    if exc.status_code == 404:
        path = request.url.path
        accept = (request.headers.get("accept") or "").lower()
        is_api = path.startswith("/api/") or path in ("/me", "/analyze")
        if not is_api and ("text/html" in accept or "*/*" in accept or not accept):
            return FileResponse(
                STATIC_DIR / "404.html",
                status_code=404,
                media_type="text/html",
                headers=_HTML_HEADERS,
            )
    return await http_exception_handler(request, exc)


def _html_page(filename: str) -> FileResponse:
    return FileResponse(STATIC_DIR / filename, media_type="text/html", headers=_HTML_HEADERS)


def _is_production() -> bool:
    return os.getenv("ENV", "").strip().lower() == "production"


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _current_user_or_none(request: Request) -> dict | None:
    token = request.cookies.get(auth.SESSION_COOKIE_NAME)
    return auth.get_session_user(token)


def require_api_user(request: Request) -> dict:
    user = _current_user_or_none(request)
    if user is None:
        raise HTTPException(401, "Authentication required")
    return user


def require_admin_user(request: Request) -> dict:
    user = require_api_user(request)
    if user["role"] != "admin":
        raise HTTPException(403, "Administrator privileges required")
    return user


def _protected_page(request: Request, filename: str) -> Response:
    if _current_user_or_none(request) is None:
        return RedirectResponse(url="/login", status_code=303)
    return _html_page(filename)


async def _parse_credentials(request: Request) -> dict[str, str]:
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        data = await request.json()
        if not isinstance(data, dict):
            raise HTTPException(400, "Invalid JSON payload")
        return {str(k): ("" if v is None else str(v)) for k, v in data.items()}
    form = await request.form()
    return {str(k): ("" if v is None else str(v)) for k, v in form.items()}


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


# ---------- Auth routes ----------


@app.get("/login", include_in_schema=False)
def login_page(request: Request) -> Response:
    if _current_user_or_none(request) is not None:
        return RedirectResponse(url="/", status_code=303)
    return _html_page("login.html")


@app.post("/login")
async def login_submit(request: Request) -> RedirectResponse:
    ip = _client_ip(request)
    if auth.is_rate_limited(ip):
        raise HTTPException(429, "Too many failed login attempts. Try again in 60 seconds.")

    payload = await _parse_credentials(request)
    username = payload.get("username", "")
    password = payload.get("password", "")

    user = auth.authenticate_user(username, password)
    if user is None:
        auth.record_failed_login(ip)
        raise HTTPException(401, "Invalid username or password")

    auth.clear_failed_logins(ip)
    token, _ = auth.create_session(user["id"])

    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=auth.SESSION_COOKIE_NAME,
        value=token,
        max_age=auth.SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_production(),
        path="/",
    )
    return resp


@app.get("/register", include_in_schema=False)
def register_page(request: Request) -> Response:
    if _current_user_or_none(request) is not None:
        return RedirectResponse(url="/", status_code=303)
    return _html_page("register.html")


@app.post("/register", status_code=201)
async def register_submit(request: Request) -> dict:
    payload = await _parse_credentials(request)
    username = payload.get("username", "")
    password = payload.get("password", "")
    email = payload.get("email")

    try:
        user = auth.create_user(username=username, password=password, email=email)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(409, str(exc)) from exc

    return {"id": user["id"], "username": user["username"], "email": user["email"], "role": user["role"]}


@app.post("/logout")
def logout(request: Request) -> JSONResponse:
    token = request.cookies.get(auth.SESSION_COOKIE_NAME)
    auth.delete_session(token)
    resp = JSONResponse({"status": "logged_out"})
    resp.delete_cookie(key=auth.SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/me")
def me(user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "email": user["email"],
        "created_at": user["created_at"],
    }


# ---------- Protected pages ----------


@app.get("/", include_in_schema=False)
def portal(request: Request) -> Response:
    return _protected_page(request, "portal.html")


@app.get("/admin", include_in_schema=False)
def admin_page(request: Request) -> Response:
    user = _current_user_or_none(request)
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    if user["role"] != "admin":
        raise HTTPException(403, "Administrator privileges required")
    return _html_page("admin.html")


@app.get("/profile", include_in_schema=False)
def profile_page(request: Request) -> Response:
    return _protected_page(request, "profile.html")


@app.get("/tools/log-analyzer", include_in_schema=False)
def log_analyzer(request: Request) -> Response:
    return _protected_page(request, "index.html")


@app.get("/tools/port-scanner", include_in_schema=False)
def port_scanner_page(request: Request) -> Response:
    return _protected_page(request, "port_scanner.html")


@app.get("/tools/hash-checker", include_in_schema=False)
def hash_checker_page(request: Request) -> Response:
    return _protected_page(request, "hash_checker.html")


@app.get("/tools/password-strength", include_in_schema=False)
def password_strength_page(request: Request) -> Response:
    return _protected_page(request, "password_strength.html")


@app.get("/academy", include_in_schema=False)
def academy_course_page(request: Request) -> Response:
    return _protected_page(request, "academy.html")


@app.get("/tools/academy", include_in_schema=False)
def academy_page(request: Request) -> Response:
    return _protected_page(request, "academy.html")


@app.get("/tools/threat-intel", include_in_schema=False)
def threat_intel_page(request: Request) -> Response:
    return _protected_page(request, "threat_intel.html")


@app.get("/cases", include_in_schema=False)
def cases_page(request: Request) -> Response:
    return _protected_page(request, "cases.html")


@app.get("/arena", include_in_schema=False)
@app.get("/ctf", include_in_schema=False)
def arena_page(request: Request) -> Response:
    return _protected_page(request, "arena.html")


# ---------- Admin & Profile APIs ----------


@app.get("/api/admin/users")
def admin_list_users(_admin: Annotated[dict, Depends(require_admin_user)]) -> dict:
    return {"users": auth.list_users()}


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, admin: Annotated[dict, Depends(require_admin_user)]) -> dict:
    if user_id == admin["id"]:
        raise HTTPException(400, "Cannot delete your own account")
    if not auth.delete_user(user_id):
        raise HTTPException(404, "User not found")
    return {"status": "deleted", "id": user_id}


@app.patch("/api/admin/users/{user_id}/role")
def admin_toggle_role(user_id: int, admin: Annotated[dict, Depends(require_admin_user)]) -> dict:
    if user_id == admin["id"]:
        raise HTTPException(400, "Cannot change your own role")
    updated = auth.toggle_user_role(user_id)
    if updated is None:
        raise HTTPException(404, "User not found")
    return updated


@app.post("/api/profile/password")
def profile_change_password(
    req: ChangePasswordRequest,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    try:
        auth.change_password(user["id"], req.current_password, req.new_password)
    except PermissionError as exc:
        raise HTTPException(400, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "password_updated"}


@app.get("/api/academy/challenges")
def academy_challenges(_user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return {"challenges": sandbox.list_challenges()}


@app.post("/api/academy/sandbox/exec")
def academy_sandbox_exec(
    req: SandboxExecRequest,
    request: Request,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    key = request.cookies.get(auth.SESSION_COOKIE_NAME) or f"user:{user['id']}"
    session = sandbox.get_sandbox_session(key)
    return session.execute(req.command, lesson_id=req.lesson_id)


@app.post("/api/academy/sandbox/reset")
def academy_sandbox_reset(
    request: Request,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    key = request.cookies.get(auth.SESSION_COOKIE_NAME) or f"user:{user['id']}"
    session = sandbox.reset_sandbox_session(key)
    return {"status": "reset", "cwd": session.cwd}


# ---------- Threat Intelligence & IOC Hub APIs ----------


@app.post("/api/threat-intel/lookup")
def threat_intel_lookup(
    req: ThreatLookupRequest,
    _user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    try:
        return soc_suite.lookup_ioc(req.indicator)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/threat-intel/extract")
def threat_intel_extract(
    req: ThreatExtractRequest,
    _user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    iocs = soc_suite.extract_iocs(req.text)
    return {"count": len(iocs), "iocs": iocs}


@app.get("/api/threat-intel/blocklist")
def threat_intel_list_blocklist(_user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return {"items": soc_suite.list_blocklist()}


@app.post("/api/threat-intel/blocklist", status_code=201)
def threat_intel_add_blocklist(
    req: BlocklistCreateRequest,
    admin: Annotated[dict, Depends(require_admin_user)],
) -> dict:
    try:
        return soc_suite.add_blocklist_entry(req.indicator, req.reason, admin["username"])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.delete("/api/threat-intel/blocklist/{entry_id}")
def threat_intel_remove_blocklist(
    entry_id: int,
    _admin: Annotated[dict, Depends(require_admin_user)],
) -> dict:
    if not soc_suite.remove_blocklist_entry(entry_id):
        raise HTTPException(404, "Blocklist entry not found")
    return {"status": "deleted", "id": entry_id}


# ---------- Incident Response Case Manager APIs ----------


def _check_case_access(case: dict | None, user: dict) -> dict:
    if case is None:
        raise HTTPException(404, "Case not found")
    if user["role"] != "admin" and case["created_by"] != user["id"]:
        raise HTTPException(403, "You do not have permission to access this case")
    return case


@app.get("/api/cases")
def api_list_cases(user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return {"cases": soc_suite.list_cases(user["id"], is_admin=(user["role"] == "admin"))}


@app.post("/api/cases", status_code=201)
def api_create_case(
    req: CaseCreateRequest,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    try:
        return soc_suite.create_case(
            title=req.title,
            severity=req.severity,
            created_by=user["id"],
            initial_description=req.description,
            initial_evidence=req.evidence,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/cases/{case_id}")
def api_get_case(case_id: int, user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return _check_case_access(soc_suite.get_case_detail(case_id), user)


@app.patch("/api/cases/{case_id}/status")
def api_update_case_status(
    case_id: int,
    req: CaseStatusRequest,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    _check_case_access(soc_suite.get_case_detail(case_id), user)
    try:
        updated = soc_suite.update_case_status(case_id, req.status)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if updated is None:
        raise HTTPException(404, "Case not found")
    return updated


@app.post("/api/cases/{case_id}/events", status_code=201)
async def api_add_case_event(
    case_id: int,
    request: Request,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    _check_case_access(soc_suite.get_case_detail(case_id), user)
    ctype = (request.headers.get("content-type") or "").lower()
    description = ""
    evidence = ""
    if "application/json" in ctype:
        body = await request.json()
        description = str(body.get("description", ""))
        evidence = str(body.get("evidence", ""))
    else:
        form = await request.form()
        description = str(form.get("description", ""))
        evidence = str(form.get("evidence", ""))
        upload = form.get("file")
        if upload is not None and hasattr(upload, "read") and getattr(upload, "filename", None):
            raw = await upload.read(65536)
            snippet = raw.decode("utf-8", errors="replace")
            file_note = f"[File: {upload.filename} ({len(raw)} B)]\n{snippet}"
            evidence = f"{evidence}\n{file_note}".strip() if evidence.strip() else file_note

    try:
        return soc_suite.add_case_event(case_id, description, evidence)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


# ---------- CTF / Challenge Arena APIs ----------


@app.get("/api/arena/challenges")
def api_arena_challenges(user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return soc_suite.list_challenges_for_user(user["id"])


@app.post("/api/arena/submit")
def api_arena_submit(
    req: FlagSubmitRequest,
    user: Annotated[dict, Depends(require_api_user)],
) -> dict:
    try:
        return soc_suite.submit_flag(req.challenge_id, user["id"], req.flag)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/arena/leaderboard")
def api_arena_leaderboard(_user: Annotated[dict, Depends(require_api_user)]) -> dict:
    return {"leaderboard": soc_suite.get_leaderboard()}


# ---------- Protected APIs ----------


@app.post("/api/port-scan")
def port_scan(req: PortScanRequest, _user: Annotated[dict, Depends(require_api_user)]) -> dict:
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
    _user: Annotated[dict, Depends(require_api_user)],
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
def password_strength(req: PasswordStrengthRequest, _user: Annotated[dict, Depends(require_api_user)]) -> JSONResponse:
    return JSONResponse(
        _evaluate_password(req.password),
        headers={"Cache-Control": "no-store"},
    )


@app.post("/analyze")
def analyze(
    _user: Annotated[dict, Depends(require_api_user)],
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
            soc_suite.record_alert_ip(str(alert.src_ip), alert.rule_id)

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
