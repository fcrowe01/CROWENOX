# CROWENOX Security Portal (`loganalyzer`)

Local cybersecurity operations portal and CLI built with FastAPI, SQLite, and vanilla HTML/CSS/JS (zero external CDNs).

## Tools & Modules

- **SSH Log Analyzer (`/tools/log-analyzer`)** — In-memory Linux `auth.log` parser and SSH brute-force detector (configurable threshold, window, cooldown) with raw evidence inspection and JSON/PDF report export.
- **Port Scanner (`/tools/port-scanner`)** — Fast TCP port scanner restricted to allowlisted local targets (`127.0.0.1`, `localhost`, `::1`).
- **Hash Checker (`/tools/hash-checker`)** — Offline MD5, SHA-1, SHA-256, and SHA-512 calculator for text and files with constant-time reference hash verification and JSON/PDF export.
- **Password Strength (`/tools/password-strength`)** — Local password entropy, offline crack-time estimator, weak pattern detector, and recommendations with JSON/PDF export (passwords are never stored or logged).
- **Threat Intel & IOC Hub (`/tools/threat-intel`)** — Enrich IPs, domains, URLs, and file hashes (correlated with Log Analyzer alerts and an admin-managed SQLite blocklist) plus regex-based IOC extraction from raw text/logs.
- **Incident Response Case Manager (`/cases`)** — SQLite-backed incident tracking with severity/status workflows (`open`/`contained`/`closed`), chronological timelines, text/file evidence attachments, alert escalation from Log Analyzer, and role-based case visibility.
- **CTF Challenge Arena (`/arena` or `/ctf`)** — 10 seeded challenges across 5 categories (`logs`, `web`, `crypto`, `forensics`, `networking`) with SHA-256 hashed flags, duplicate-solve prevention, per-user scoring, and a live leaderboard.

## CROWENOX Cybersecurity Academy (`/academy`)

Dedicated, standalone three-level cybersecurity course accessible from the portal header (`ACADEMY`), featuring 24 structured modules (8 per level), syllabus navigation, search, level filtering, frontend progress tracking, and ethical conduct warnings:

- **Level 1 — Beginner**: Linux foundations, permissions, remote security, process triage, filesystem auditing, integrity hashing, and basic networking (`grep`, `chmod`, `chown`, `ssh`, `ps`, `find`, `sha256sum`, `ping`/`traceroute`).
- **Level 2 — Intermediate**: Network reconnaissance, socket forensics, systemd/structured log analysis, host firewalling, DNS enumeration, and HTTP header auditing (`nmap`, `netstat`, `ss`, `journalctl`, `awk`, `ufw`, `dig`, `curl`).
- **Level 3 — Advanced**: Packet capture, TLS diagnostics, low-level netfilter rules, incident response file handles, kernel audit rules, static binary triage, kernel hardening, and encrypted evidence packaging (`tcpdump`, `openssl`, `iptables`, `lsof`, `auditctl`, `strings`, `sysctl`, `tar`/`gpg`).
- **Interactive Simulated Terminal Sandbox**: Click **Practice** on any lesson card (or **Open Sandbox**) to launch a TryHackMe-style in-memory Linux lab (`Simulated sandbox — no real commands are executed.`) supporting all 26 curriculum commands plus basic shell utilities (`ls`, `cd`, `pwd`, `cat`, `echo`, `whoami`, `clear`, `history`, `help`), dangerous-command blocking, and automatic challenge validation that marks lessons complete.

## Multi-User Authentication & Roles

- **Database**: SQLite (`crowenox.db`) storing `users` (bcrypt-hashed passwords) and `sessions` (32-byte random tokens, 24-hour expiration, `HttpOnly` + `SameSite=Lax` cookies, `Secure` when `ENV=production`).
- **Default Admin Account** (created automatically on startup if missing):
  - Username: `CROWE` (configurable via `ADMIN_USERNAME`)
  - Password: **Required** via the `ADMIN_PASSWORD` environment variable (the application refuses to start if `ADMIN_PASSWORD` is missing or empty)
  - Role: `admin`
- **Registration (`/register`)**: Regular user accounts (`role='user'`) require lowercase usernames; passwords may include uppercase letters and symbols.
- **Rate Limiting**: 5 failed login attempts per IP within 60 seconds returns HTTP 429.
- **Admin Panel (`/admin`)**: Admin-only user management table to toggle user roles and delete accounts (excluding the current user).
- **Operator Profile (`/profile`)**: View account details (username, role, registration date) and update password with bcrypt hashing.

## Configuration

Copy `.env.example` to `.env` and adjust values as needed (`HOST`, `PORT`, `ENV`, `CROWENOX_DB_PATH`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `CROWENOX_SCAN_ALLOWLIST`).

## Installation & Running

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"

# Start the CROWENOX web portal (http://127.0.0.1:8000)
python -m loganalyzer.web

# Run with auto-reload
uvicorn loganalyzer.web:app --reload

# Run the full test suite
pytest
```

## CLI Usage

The standalone `auth.log` CLI remains fully operational:

```bash
loganalyzer /var/log/auth.log --year 2026
loganalyzer /var/log/auth.log --format text --threshold 5 --window 30
python -m loganalyzer auth.log
```
