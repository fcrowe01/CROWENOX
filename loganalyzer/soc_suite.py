"""CROWENOX SOC Educational Suite: Threat Intel & IOC Hub, Case Manager, and CTF Arena."""
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import re
import sqlite3
from urllib.parse import urlparse

from loganalyzer import auth

_ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}
_ALLOWED_STATUSES = {"open", "contained", "closed"}
_ALLOWED_CATEGORIES = {"logs", "web", "crypto", "forensics", "networking"}

_KNOWN_MALWARE_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": "EICAR-Test-File (MD5)",
    "3395856ce81f2b7382dee72602f798b642f14140": "EICAR-Test-File (SHA-1)",
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File (SHA-256)",
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": "Simulated-Dropper.A (SHA-256)",
}

_ASNS = [
    ("AS15169", "Google LLC"),
    ("AS13335", "Cloudflare Inc."),
    ("AS16509", "Amazon Data Services"),
    ("AS24940", "Hetzner Online GmbH"),
    ("AS14061", "DigitalOcean LLC"),
    ("AS64512", "CROWENOX Lab Autonomous System"),
]

_GEOS = [
    ("United States", "Ashburn"),
    ("Germany", "Frankfurt"),
    ("Netherlands", "Amsterdam"),
    ("United Kingdom", "London"),
    ("Singapore", "Singapore"),
    ("Japan", "Tokyo"),
]

_REGISTRARS = [
    "Namecheap, Inc.",
    "Cloudflare Registrar",
    "GoDaddy.com, LLC",
    "Gandi SAS",
    "MarkMonitor Inc.",
]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


SEED_CHALLENGES: list[tuple[str, str, str, str, int, str, str, str]] = [
    (
        "LOG-01",
        "Brute-Force Culprit",
        "logs",
        "Beginner",
        100,
        _sha256("CROWENOX{203.0.113.5}"),
        "Inspect /var/log/auth.log in the Academy sandbox or Log Analyzer to identify the primary IPv4 address launching SSH brute-force attempts. Flag format: CROWENOX{<ip>}.",
        "Run grep -i 'failed password' /var/log/auth.log in the sandbox.",
    ),
    (
        "LOG-02",
        "Second Wave",
        "logs",
        "Intermediate",
        150,
        _sha256("CROWENOX{198.51.100.42}"),
        "Identify the secondary IPv4 address attempting to authenticate as root in the lab auth.log. Flag format: CROWENOX{<ip>}.",
        "Filter /var/log/auth.log for root failures and check the source IP.",
    ),
    (
        "WEB-01",
        "Hardened Headers",
        "web",
        "Beginner",
        100,
        _sha256("CROWENOX{nosniff}"),
        "Inspect the simulated HTTP response headers for /login using curl -I and submit the value of X-Content-Type-Options. Flag format: CROWENOX{<value>}.",
        "Use curl -I http://127.0.0.1:8000/login in the Academy sandbox.",
    ),
    (
        "WEB-02",
        "Portal Listener",
        "web",
        "Intermediate",
        150,
        _sha256("CROWENOX{8000}"),
        "Determine which TCP port the CROWENOX FastAPI portal is listening on in the simulated lab environment. Flag format: CROWENOX{<port>}.",
        "Run ss -tulpn or netstat -tulnp in the sandbox.",
    ),
    (
        "CRY-01",
        "Digest Standard",
        "crypto",
        "Beginner",
        100,
        _sha256("CROWENOX{sha256}"),
        "Verify the integrity of notes.txt using checksums.sha256 in the lab. Submit the lowercase algorithm name used. Flag format: CROWENOX{<algo>}.",
        "Check the checksum filename and run sha256sum -c checksums.sha256.",
    ),
    (
        "CRY-02",
        "Modern Transport",
        "crypto",
        "Advanced",
        200,
        _sha256("CROWENOX{TLSv1.3}"),
        "Inspect the simulated TLS handshake on localhost:443 with openssl s_client and submit the negotiated protocol version. Flag format: CROWENOX{<version>}.",
        "Run openssl s_client -connect localhost:443 in the sandbox.",
    ),
    (
        "FOR-01",
        "Embedded Beacon",
        "forensics",
        "Intermediate",
        150,
        _sha256("CROWENOX{c2.example.invalid}"),
        "Perform static string extraction on suspicious.bin in /home/analyst to uncover the hardcoded C2 domain. Flag format: CROWENOX{<domain>}.",
        "Run strings suspicious.bin in the sandbox.",
    ),
    (
        "FOR-02",
        "Privileged Binary",
        "forensics",
        "Advanced",
        200,
        _sha256("CROWENOX{/usr/bin/passwd}"),
        "Locate the SUID binary used for password management on the simulated lab filesystem. Flag format: CROWENOX{<full_path>}.",
        "Run find / -perm -4000 in the sandbox.",
    ),
    (
        "NET-01",
        "First Hop Gateway",
        "networking",
        "Beginner",
        100,
        _sha256("CROWENOX{10.0.0.1}"),
        "Trace the simulated route to 127.0.0.1 and submit the IP address of hop 1 (gateway.crowenox.lab). Flag format: CROWENOX{<ip>}.",
        "Run traceroute 127.0.0.1 in the sandbox.",
    ),
    (
        "NET-02",
        "Packet Trail",
        "networking",
        "Advanced",
        200,
        _sha256("CROWENOX{41001}"),
        "Capture simulated SSH traffic on eth0 with tcpdump and identify the attacker's ephemeral source port from 203.0.113.5. Flag format: CROWENOX{<port>}.",
        "Run sudo tcpdump -i eth0 tcp port 22 in the sandbox.",
    ),
]


def init_soc_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS blocklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            added_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS alert_iocs (
            ip TEXT PRIMARY KEY,
            alert_count INTEGER NOT NULL DEFAULT 0,
            last_seen TEXT NOT NULL,
            last_rule TEXT NOT NULL DEFAULT 'ssh-bruteforce'
        );

        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
            status TEXT NOT NULL CHECK(status IN ('open', 'contained', 'closed')) DEFAULT 'open',
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS case_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            description TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS challenges (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            category TEXT NOT NULL CHECK(category IN ('logs', 'web', 'crypto', 'forensics', 'networking')),
            difficulty TEXT NOT NULL,
            points INTEGER NOT NULL,
            flag_hash TEXT NOT NULL,
            description TEXT NOT NULL,
            hint TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS solves (
            challenge_id TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            solved_at TEXT NOT NULL,
            PRIMARY KEY (challenge_id, user_id),
            FOREIGN KEY (challenge_id) REFERENCES challenges(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """
    )
    for row in SEED_CHALLENGES:
        conn.execute(
            """
            INSERT OR IGNORE INTO challenges
                (id, title, category, difficulty, points, flag_hash, description, hint)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )


# ---------- Threat Intelligence & IOC Hub ----------


def record_alert_ip(ip: str, rule_id: str = "ssh-bruteforce") -> None:
    clean_ip = ip.strip()
    if not clean_ip:
        return
    now = _utc_now()
    with auth._connect() as conn:
        conn.execute(
            """
            INSERT INTO alert_iocs (ip, alert_count, last_seen, last_rule)
            VALUES (?, 1, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                alert_count = alert_count + 1,
                last_seen = excluded.last_seen,
                last_rule = excluded.last_rule
            """,
            (clean_ip, now, rule_id),
        )
        conn.commit()


def classify_indicator(raw: str) -> tuple[str, str]:
    val = raw.strip()
    if not val:
        raise ValueError("Indicator is required")
    if re.match(r"^https?://", val, re.IGNORECASE):
        return "url", val
    try:
        ipaddress.ip_address(val)
        return "ip", val
    except ValueError:
        pass
    low = val.lower()
    if re.fullmatch(r"[0-9a-f]{32}", low):
        return "hash", low
    if re.fullmatch(r"[0-9a-f]{40}", low):
        return "hash", low
    if re.fullmatch(r"[0-9a-f]{64}", low):
        return "hash", low
    if re.fullmatch(r"[0-9a-f]{128}", low):
        return "hash", low
    if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", low):
        return "domain", low
    raise ValueError("Unsupported indicator format. Provide an IP, domain, URL, or MD5/SHA1/SHA256/SHA512 hash.")


def _deterministic_int(seed: str) -> int:
    return int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16)


def lookup_ioc(raw_indicator: str) -> dict:
    kind, indicator = classify_indicator(raw_indicator)
    seed = _deterministic_int(indicator.lower())

    with auth._connect() as conn:
        bl_row = conn.execute(
            "SELECT id, indicator, reason, added_by, created_at FROM blocklist WHERE LOWER(indicator) = LOWER(?)",
            (indicator,),
        ).fetchone()
        alert_row = None
        if kind == "ip":
            alert_row = conn.execute(
                "SELECT alert_count, last_seen, last_rule FROM alert_iocs WHERE ip = ?",
                (indicator,),
            ).fetchone()

    in_blocklist = bl_row is not None
    blocklist_reason = bl_row["reason"] if bl_row else None

    if kind == "ip":
        ip_obj = ipaddress.ip_address(indicator)
        asn, org = _ASNS[seed % len(_ASNS)]
        country, city = _GEOS[(seed >> 4) % len(_GEOS)]
        if ip_obj.is_private or ip_obj.is_loopback:
            country, city = "Private / Local", "Internal Network"
            asn, org = "AS64512", "RFC1918 / Loopback"
        seen_in_alerts = alert_row is not None
        alert_count = alert_row["alert_count"] if alert_row else 0
        base_score = 10 if (ip_obj.is_private or ip_obj.is_loopback) else (15 + (seed % 55))
        if seen_in_alerts:
            base_score = max(base_score, 80)
        if in_blocklist:
            base_score = 98
        verdict = "malicious" if base_score >= 75 else "suspicious" if base_score >= 45 else "benign"
        return {
            "indicator": indicator,
            "type": "ip",
            "reputation_score": base_score,
            "verdict": verdict,
            "in_blocklist": in_blocklist,
            "blocklist_reason": blocklist_reason,
            "details": {
                "asn": asn,
                "organization": org,
                "country": country,
                "city": city,
                "seen_in_alerts": seen_in_alerts,
                "alert_count": alert_count,
                "last_alert_rule": alert_row["last_rule"] if alert_row else None,
            },
        }

    if kind == "domain":
        registrar = _REGISTRARS[seed % len(_REGISTRARS)]
        year = 2015 + (seed % 11)
        base_score = 95 if in_blocklist else (10 + (seed % 65))
        if indicator.endswith(".invalid") or "c2" in indicator or "malware" in indicator:
            base_score = max(base_score, 85)
        verdict = "malicious" if base_score >= 75 else "suspicious" if base_score >= 45 else "benign"
        return {
            "indicator": indicator,
            "type": "domain",
            "reputation_score": base_score,
            "verdict": verdict,
            "in_blocklist": in_blocklist,
            "blocklist_reason": blocklist_reason,
            "details": {
                "registrar": registrar,
                "created_year": year,
                "status": "clientTransferProhibited",
                "nameservers": [f"ns1.{indicator}", f"ns2.{indicator}"],
            },
        }

    if kind == "url":
        parsed = urlparse(indicator)
        host = (parsed.hostname or "").lower()
        base_score = 95 if in_blocklist else (20 + (seed % 60))
        if any(k in indicator.lower() for k in ("beacon", "payload", "login-verify", "malware", ".invalid")):
            base_score = max(base_score, 88)
        verdict = "malicious" if base_score >= 75 else "suspicious" if base_score >= 45 else "benign"
        return {
            "indicator": indicator,
            "type": "url",
            "reputation_score": base_score,
            "verdict": verdict,
            "in_blocklist": in_blocklist,
            "blocklist_reason": blocklist_reason,
            "details": {
                "scheme": parsed.scheme,
                "host": host,
                "path": parsed.path or "/",
            },
        }

    # Hash
    algo_map = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
    algo = algo_map[len(indicator)]
    known_family = _KNOWN_MALWARE_HASHES.get(indicator)
    known_malware = known_family is not None or in_blocklist
    base_score = 98 if known_malware else (5 + (seed % 35))
    verdict = "malicious" if known_malware else "benign"
    return {
        "indicator": indicator,
        "type": "hash",
        "reputation_score": base_score,
        "verdict": verdict,
        "in_blocklist": in_blocklist,
        "blocklist_reason": blocklist_reason,
        "details": {
            "algorithm": algo,
            "known_malware": known_malware,
            "malware_family": known_family or ("Local Blocklist Match" if in_blocklist else "None"),
        },
    }


def extract_iocs(text: str) -> list[dict]:
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def _add(kind: str, val: str) -> None:
        key = (kind, val.lower())
        if key not in seen:
            seen.add(key)
            found.append({"type": kind, "value": val})

    for m in re.findall(r"https?://[^\s<>'\"`]+", text, re.IGNORECASE):
        _add("url", m.rstrip(".,;)"))

    for m in re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text):
        try:
            ipaddress.ip_address(m)
            _add("ip", m)
        except ValueError:
            pass

    for m in re.findall(r"\b[0-9a-fA-F]{64}\b", text):
        _add("hash", m.lower())
    for m in re.findall(r"\b[0-9a-fA-F]{40}\b", text):
        _add("hash", m.lower())
    for m in re.findall(r"\b[0-9a-fA-F]{32}\b", text):
        _add("hash", m.lower())

    for m in re.findall(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|ru|cn|de|uk|xyz|top|info|biz|invalid|lab|local)\b", text):
        _add("domain", m.lower())

    return found


def list_blocklist() -> list[dict]:
    with auth._connect() as conn:
        rows = conn.execute(
            "SELECT id, indicator, kind, reason, added_by, created_at FROM blocklist ORDER BY id DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def add_blocklist_entry(raw_indicator: str, reason: str, added_by: str) -> dict:
    kind, indicator = classify_indicator(raw_indicator)
    created_at = _utc_now()
    with auth._connect() as conn:
        existing = conn.execute(
            "SELECT id FROM blocklist WHERE LOWER(indicator) = LOWER(?)", (indicator,)
        ).fetchone()
        if existing is not None:
            raise LookupError("Indicator is already in the local blocklist")
        cur = conn.execute(
            "INSERT INTO blocklist (indicator, kind, reason, added_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (indicator, kind, reason.strip() or "Blocked by administrator", added_by, created_at),
        )
        conn.commit()
        return {
            "id": cur.lastrowid,
            "indicator": indicator,
            "kind": kind,
            "reason": reason.strip() or "Blocked by administrator",
            "added_by": added_by,
            "created_at": created_at,
        }


def remove_blocklist_entry(entry_id: int) -> bool:
    with auth._connect() as conn:
        cur = conn.execute("DELETE FROM blocklist WHERE id = ?", (entry_id,))
        conn.commit()
        return cur.rowcount > 0


# ---------- Incident Response Case Manager ----------


def create_case(
    title: str,
    severity: str,
    created_by: int,
    initial_description: str = "",
    initial_evidence: str = "",
) -> dict:
    clean_title = title.strip()
    sev = severity.strip().lower()
    if not clean_title:
        raise ValueError("Case title is required")
    if sev not in _ALLOWED_SEVERITIES:
        raise ValueError("Invalid severity; choose low, medium, high, or critical")

    now = _utc_now()
    with auth._connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO cases (title, severity, status, created_by, created_at, updated_at)
            VALUES (?, ?, 'open', ?, ?, ?)
            """,
            (clean_title, sev, created_by, now, now),
        )
        case_id = cur.lastrowid
        if initial_description.strip() or initial_evidence.strip():
            conn.execute(
                "INSERT INTO case_events (case_id, ts, description, evidence) VALUES (?, ?, ?, ?)",
                (case_id, now, initial_description.strip() or "Case opened", initial_evidence.strip()),
            )
        conn.commit()
    return get_case_detail(int(case_id))  # type: ignore[return-value]


def list_cases(user_id: int, is_admin: bool) -> list[dict]:
    with auth._connect() as conn:
        if is_admin:
            rows = conn.execute(
                """
                SELECT c.id, c.title, c.severity, c.status, c.created_by, u.username AS creator_username,
                       c.created_at, c.updated_at,
                       (SELECT COUNT(*) FROM case_events e WHERE e.case_id = c.id) AS event_count
                FROM cases c
                JOIN users u ON u.id = c.created_by
                ORDER BY c.id DESC
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT c.id, c.title, c.severity, c.status, c.created_by, u.username AS creator_username,
                       c.created_at, c.updated_at,
                       (SELECT COUNT(*) FROM case_events e WHERE e.case_id = c.id) AS event_count
                FROM cases c
                JOIN users u ON u.id = c.created_by
                WHERE c.created_by = ?
                ORDER BY c.id DESC
                """,
                (user_id,),
            ).fetchall()
    return [dict(r) for r in rows]


def get_case_detail(case_id: int) -> dict | None:
    with auth._connect() as conn:
        row = conn.execute(
            """
            SELECT c.id, c.title, c.severity, c.status, c.created_by, u.username AS creator_username,
                   c.created_at, c.updated_at
            FROM cases c
            JOIN users u ON u.id = c.created_by
            WHERE c.id = ?
            """,
            (case_id,),
        ).fetchone()
        if row is None:
            return None
        events = conn.execute(
            "SELECT id, case_id, ts, description, evidence FROM case_events WHERE case_id = ? ORDER BY id ASC",
            (case_id,),
        ).fetchall()
    data = dict(row)
    data["events"] = [dict(e) for e in events]
    return data


def add_case_event(case_id: int, description: str, evidence: str = "") -> dict:
    desc = description.strip()
    if not desc:
        raise ValueError("Event description is required")
    now = _utc_now()
    with auth._connect() as conn:
        cur = conn.execute(
            "INSERT INTO case_events (case_id, ts, description, evidence) VALUES (?, ?, ?, ?)",
            (case_id, now, desc, evidence.strip()),
        )
        conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        conn.commit()
        return {
            "id": cur.lastrowid,
            "case_id": case_id,
            "ts": now,
            "description": desc,
            "evidence": evidence.strip(),
        }


def update_case_status(case_id: int, status: str) -> dict | None:
    st = status.strip().lower()
    if st not in _ALLOWED_STATUSES:
        raise ValueError("Invalid status; choose open, contained, or closed")
    now = _utc_now()
    with auth._connect() as conn:
        cur = conn.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (st, now, case_id))
        conn.commit()
        if cur.rowcount == 0:
            return None
    return get_case_detail(case_id)


# ---------- CTF / Challenge Arena ----------


def list_challenges_for_user(user_id: int) -> dict:
    with auth._connect() as conn:
        ch_rows = conn.execute(
            "SELECT id, title, category, difficulty, points, description, hint FROM challenges ORDER BY id ASC"
        ).fetchall()
        solve_rows = conn.execute(
            "SELECT challenge_id, solved_at FROM solves WHERE user_id = ?", (user_id,)
        ).fetchall()
    solved_map = {r["challenge_id"]: r["solved_at"] for r in solve_rows}
    challenges = []
    score = 0
    for r in ch_rows:
        item = dict(r)
        is_solved = item["id"] in solved_map
        item["solved"] = is_solved
        item["solved_at"] = solved_map.get(item["id"])
        if is_solved:
            score += item["points"]
        challenges.append(item)
    return {
        "challenges": challenges,
        "score": score,
        "solved_count": len(solved_map),
        "total_count": len(challenges),
    }


def submit_flag(challenge_id: str, user_id: int, flag: str) -> dict:
    clean_flag = flag.strip()
    if not clean_flag:
        raise ValueError("Flag is required")
    with auth._connect() as conn:
        ch = conn.execute(
            "SELECT id, title, points, flag_hash FROM challenges WHERE id = ?", (challenge_id,)
        ).fetchone()
        if ch is None:
            raise LookupError("Challenge not found")
        already = conn.execute(
            "SELECT solved_at FROM solves WHERE challenge_id = ? AND user_id = ?",
            (challenge_id, user_id),
        ).fetchone()
        if already is not None:
            return {
                "correct": True,
                "already_solved": True,
                "points_awarded": 0,
                "message": "You have already solved this challenge.",
            }
        submitted_hash = _sha256(clean_flag)
        if not hmac.compare_digest(submitted_hash, ch["flag_hash"]):
            return {
                "correct": False,
                "already_solved": False,
                "points_awarded": 0,
                "message": "Incorrect flag. Check your analysis and try again.",
            }
        now = _utc_now()
        conn.execute(
            "INSERT INTO solves (challenge_id, user_id, solved_at) VALUES (?, ?, ?)",
            (challenge_id, user_id, now),
        )
        conn.commit()
        return {
            "correct": True,
            "already_solved": False,
            "points_awarded": ch["points"],
            "message": f"Correct! +{ch['points']} pts awarded for {ch['title']}.",
        }


def get_leaderboard(limit: int = 20) -> list[dict]:
    with auth._connect() as conn:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.role,
                   COALESCE(SUM(c.points), 0) AS score,
                   COUNT(s.challenge_id) AS solves,
                   MAX(s.solved_at) AS last_solve
            FROM users u
            LEFT JOIN solves s ON s.user_id = u.id
            LEFT JOIN challenges c ON c.id = s.challenge_id
            GROUP BY u.id
            HAVING solves > 0
            ORDER BY score DESC, solves DESC, last_solve ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
