"""Safe, purely in-memory simulated Linux terminal sandbox for CROWENOX Academy.

No real OS commands, subprocesses, filesystem writes, or network connections are ever executed.
"""
from dataclasses import dataclass, field
import hashlib
import posixpath
import re
import shlex
import threading


DANGEROUS_COMMANDS: dict[str, str] = {
    "rm": "Destructive file deletion (`rm`) is disabled in this learning sandbox.",
    "rmdir": "Directory removal (`rmdir`) is disabled in this learning sandbox.",
    "dd": "Raw block-device writes (`dd`) can destroy disks and are blocked in the sandbox.",
    "mkfs": "Filesystem formatting (`mkfs`) is blocked for safety.",
    "fdisk": "Disk partitioning (`fdisk`) is blocked for safety.",
    "shutdown": "System power commands (`shutdown`) are blocked in the sandbox.",
    "reboot": "System power commands (`reboot`) are blocked in the sandbox.",
    "poweroff": "System power commands (`poweroff`) are blocked in the sandbox.",
    "halt": "System power commands (`halt`) are blocked in the sandbox.",
    "kill": "Process termination (`kill`) is disabled in this read-only lab environment.",
    "pkill": "Process termination (`pkill`) is disabled in this read-only lab environment.",
    "killall": "Process termination (`killall`) is disabled in this read-only lab environment.",
    "nc": "Raw socket shells (`nc`) are restricted in this educational sandbox.",
    "ncat": "Raw socket shells (`ncat`) are restricted in this educational sandbox.",
    "netcat": "Raw socket shells (`netcat`) are restricted in this educational sandbox.",
    "wget": "External downloads (`wget`) are blocked; this sandbox is completely offline.",
    "python": "Arbitrary code interpreters (`python`) are blocked in the sandbox.",
    "python3": "Arbitrary code interpreters (`python3`) are blocked in the sandbox.",
    "perl": "Arbitrary code interpreters (`perl`) are blocked in the sandbox.",
    "ruby": "Arbitrary code interpreters (`ruby`) are blocked in the sandbox.",
    "bash": "Nested shell spawning (`bash`) is disabled in the simulated terminal.",
    "sh": "Nested shell spawning (`sh`) is disabled in the simulated terminal.",
    "zsh": "Nested shell spawning (`zsh`) is disabled in the simulated terminal.",
    "eval": "Dynamic evaluation (`eval`) is blocked in the sandbox.",
    "exec": "Process replacement (`exec`) is blocked in the sandbox.",
    "su": "Interactive privilege switching (`su`) is disabled; prefix lab commands with `sudo` if needed.",
}


@dataclass
class FSNode:
    kind: str  # "file" or "dir"
    mode: int = 0o644
    owner: str = "analyst"
    group: str = "analyst"
    content: str = ""
    children: dict[str, "FSNode"] = field(default_factory=dict)


def _format_mode(node: FSNode) -> str:
    prefix = "d" if node.kind == "dir" else "-"
    bits = node.mode
    chars = []
    for shift in (6, 3, 0):
        val = (bits >> shift) & 0o7
        chars.append("r" if val & 4 else "-")
        chars.append("w" if val & 2 else "-")
        x = "x" if val & 1 else "-"
        if shift == 6 and (bits & 0o4000):
            x = "s" if x == "x" else "S"
        elif shift == 3 and (bits & 0o2000):
            x = "s" if x == "x" else "S"
        chars.append(x)
    return prefix + "".join(chars)


class FakeFS:
    """In-memory POSIX-like filesystem for the CROWENOX lab."""

    def __init__(self) -> None:
        self.root = FSNode(kind="dir", mode=0o755, owner="root", group="root")
        self._populate()

    def _populate(self) -> None:
        auth_log = (
            "Dec 16 09:59:58 crowenox-lab CRON[401]: pam_unix(cron:session): session opened for user root\n"
            "Dec 16 10:00:01 crowenox-lab sshd[1204]: Failed password for invalid user admin from 203.0.113.5 port 41001 ssh2\n"
            "Dec 16 10:00:03 crowenox-lab sshd[1204]: Failed password for invalid user root from 203.0.113.5 port 41002 ssh2\n"
            "Dec 16 10:00:05 crowenox-lab sshd[1204]: Failed password for invalid user admin from 203.0.113.5 port 41003 ssh2\n"
            "Dec 16 10:00:09 crowenox-lab sshd[1204]: Failed password for root from 198.51.100.42 port 55210 ssh2\n"
            "Dec 16 10:01:30 crowenox-lab sshd[1290]: Accepted publickey for analyst from 127.0.0.1 port 50122 ssh2\n"
        )
        notes = "CROWENOX Lab Notes\nTarget host: 127.0.0.1\nCheck /var/log/auth.log for SSH brute-force activity.\n"
        notes_hash = hashlib.sha256(notes.encode("utf-8")).hexdigest()

        self.mkdir_p("/home/analyst/.ssh", mode=0o700, owner="analyst", group="analyst")
        self.write_file("/home/analyst/.ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nSIMULATED-LAB-KEY-ONLY\n-----END OPENSSH PRIVATE KEY-----\n", mode=0o644)
        self.write_file("/home/analyst/.ssh/lab_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nSIMULATED-LAB-KEY-ONLY\n-----END OPENSSH PRIVATE KEY-----\n", mode=0o600)
        self.write_file("/home/analyst/notes.txt", notes, mode=0o644)
        self.write_file("/home/analyst/checksums.sha256", f"{notes_hash}  notes.txt\n", mode=0o644)
        self.write_file(
            "/home/analyst/suspicious.bin",
            "\x7fELF\x00\x00http://c2.example.invalid/beacon\x00/etc/shadow\x00ssh-bruteforce-probe\x00",
            mode=0o755,
        )

        self.mkdir_p("/var/log", mode=0o755, owner="root", group="adm")
        self.write_file("/var/log/auth.log", auth_log, mode=0o640, owner="syslog", group="adm")
        self.write_file("/var/log/syslog", "Dec 16 10:00:00 crowenox-lab systemd[1]: Started OpenSSH server daemon.\n", mode=0o640, owner="syslog", group="adm")

        self.mkdir_p("/etc/ssh", mode=0o755, owner="root", group="root")
        self.write_file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanalyst:x:1000:1000:CROWENOX Analyst:/home/analyst:/bin/bash\n", mode=0o644, owner="root", group="root")
        self.write_file("/etc/hosts", "127.0.0.1 localhost crowenox-lab\n::1 localhost\n", mode=0o644, owner="root", group="root")
        self.write_file("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\nPort 22\n", mode=0o644, owner="root", group="root")

        self.mkdir_p("/usr/bin", mode=0o755, owner="root", group="root")
        self.write_file("/usr/bin/passwd", "ELF-SIMULATED-SUID-PASSWD", mode=0o4755, owner="root", group="root")
        self.write_file("/usr/bin/sudo", "ELF-SIMULATED-SUID-SUDO", mode=0o4755, owner="root", group="root")
        self.write_file("/usr/bin/nmap", "ELF-SIMULATED-NMAP", mode=0o755, owner="root", group="root")

        self.mkdir_p("/tmp", mode=0o1777, owner="root", group="root")
        self.write_file("/tmp/demo.txt", "temporary lab artifact\n", mode=0o644)

    def resolve(self, path: str, cwd: str = "/home/analyst") -> str:
        if path == "~" or path.startswith("~/"):
            path = "/home/analyst" + path[1:]
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        return posixpath.normpath(path)

    def get(self, path: str, cwd: str = "/home/analyst") -> FSNode | None:
        norm = self.resolve(path, cwd)
        if norm == "/":
            return self.root
        node = self.root
        for part in norm.strip("/").split("/"):
            if node.kind != "dir" or part not in node.children:
                return None
            node = node.children[part]
        return node

    def mkdir_p(self, path: str, mode: int = 0o755, owner: str = "analyst", group: str = "analyst") -> FSNode:
        norm = self.resolve(path, "/")
        node = self.root
        for part in norm.strip("/").split("/"):
            if not part:
                continue
            if part not in node.children:
                node.children[part] = FSNode(kind="dir", mode=mode, owner=owner, group=group)
            node = node.children[part]
        return node

    def write_file(
        self,
        path: str,
        content: str,
        mode: int = 0o644,
        owner: str = "analyst",
        group: str = "analyst",
        cwd: str = "/",
    ) -> FSNode:
        norm = self.resolve(path, cwd)
        parent_path = posixpath.dirname(norm)
        name = posixpath.basename(norm)
        parent = self.mkdir_p(parent_path)
        node = FSNode(kind="file", mode=mode, owner=owner, group=group, content=content)
        parent.children[name] = node
        return node

    def walk(self, start: str = "/") -> list[tuple[str, FSNode]]:
        results: list[tuple[str, FSNode]] = []
        norm = self.resolve(start, "/")
        node = self.get(norm, "/")
        if node is None:
            return results

        def _visit(cur_path: str, cur_node: FSNode) -> None:
            results.append((cur_path, cur_node))
            if cur_node.kind == "dir":
                for name in sorted(cur_node.children):
                    child_path = "/" + name if cur_path == "/" else f"{cur_path}/{name}"
                    _visit(child_path, cur_node.children[name])

        _visit(norm, node)
        return results


def parse_pipeline(command_line: str) -> list[list[list[str]]]:
    """Parse a command line into `&&`-separated chains of `|`-separated token lists."""
    chains: list[list[list[str]]] = []
    for segment in command_line.split("&&"):
        seg = segment.strip()
        if not seg:
            continue
        pipe_stages: list[list[str]] = []
        for stage in seg.split("|"):
            st = stage.strip()
            if not st:
                continue
            try:
                tokens = shlex.split(st)
            except ValueError:
                tokens = st.split()
            # Drop shell redirections like 2>/dev/null for clean simulation
            cleaned = [t for t in tokens if not re.match(r"^[12]?>/dev/null$", t)]
            if cleaned:
                pipe_stages.append(cleaned)
        if pipe_stages:
            chains.append(pipe_stages)
    return chains


@dataclass
class Challenge:
    lesson_id: str
    title: str
    prompt: str
    hint: str
    starter: str


CHALLENGES: dict[str, Challenge] = {
    "B-01": Challenge("B-01", "Search SSH Failures with grep", "Use grep to find 'failed password' entries (case-insensitive) in /var/log/auth.log.", "Try: grep -i \"failed password\" /var/log/auth.log", "grep -i \"failed password\" /var/log/auth.log"),
    "B-02": Challenge("B-02", "Lock Down SSH Key Permissions", "Use chmod to set ~/.ssh/id_ed25519 to permissions 600.", "Try: chmod 600 ~/.ssh/id_ed25519", "chmod 600 ~/.ssh/id_ed25519"),
    "B-03": Challenge("B-03", "Set Log Ownership with chown", "Use chown to assign /var/log/auth.log ownership to root:adm.", "Try: sudo chown root:adm /var/log/auth.log", "sudo chown root:adm /var/log/auth.log"),
    "B-04": Challenge("B-04", "Connect via SSH to Lab Host", "Simulate an SSH key-based connection to 127.0.0.1.", "Try: ssh -i ~/.ssh/lab_key analyst@127.0.0.1", "ssh -i ~/.ssh/lab_key analyst@127.0.0.1"),
    "B-05": Challenge("B-05", "Inspect Active Processes", "List running processes using ps.", "Try: ps aux", "ps aux"),
    "B-06": Challenge("B-06", "Discover SUID Binaries", "Use find to search / for files with the SUID bit (-perm -4000).", "Try: find / -perm -4000", "find / -perm -4000"),
    "B-07": Challenge("B-07", "Verify File Integrity", "Use sha256sum to hash notes.txt or verify checksums.sha256.", "Try: sha256sum -c checksums.sha256", "sha256sum -c checksums.sha256"),
    "B-08": Challenge("B-08", "Test Network Reachability", "Use ping or traceroute against 127.0.0.1.", "Try: ping -c 4 127.0.0.1", "ping -c 4 127.0.0.1"),
    "I-01": Challenge("I-01", "Audit Local Ports with nmap", "Run nmap against 127.0.0.1 to inspect open services.", "Try: nmap -sV 127.0.0.1", "nmap -sV 127.0.0.1"),
    "I-02": Challenge("I-02", "Inspect Listening Sockets with netstat", "Run netstat with listening/numeric flags (e.g. -tulnp).", "Try: netstat -tulnp", "netstat -tulnp"),
    "I-03": Challenge("I-03", "Query Kernel Sockets with ss", "Run ss to list listening TCP/UDP sockets.", "Try: ss -tulpn", "ss -tulpn"),
    "I-04": Challenge("I-04", "Review SSH Logs with journalctl", "Query the ssh unit logs using journalctl -u ssh.", "Try: journalctl -u ssh", "journalctl -u ssh"),
    "I-05": Challenge("I-05", "Extract Attacker IPs with awk", "Use awk (alone or piped from grep) on /var/log/auth.log.", "Try: grep \"Failed password\" /var/log/auth.log | awk '{print $(NF-3)}'", "grep \"Failed password\" /var/log/auth.log | awk '{print $(NF-3)}'"),
    "I-06": Challenge("I-06", "Harden Firewall with ufw", "Configure or inspect the host firewall using ufw (e.g. status, allow, limit, or enable).", "Try: sudo ufw limit 22/tcp", "sudo ufw limit 22/tcp"),
    "I-07": Challenge("I-07", "Enumerate DNS Records with dig", "Query DNS records for a domain using dig.", "Try: dig +short TXT example.com", "dig +short TXT example.com"),
    "I-08": Challenge("I-08", "Inspect HTTP Headers with curl", "Fetch HTTP response headers using curl -I.", "Try: curl -I http://127.0.0.1:8000/login", "curl -I http://127.0.0.1:8000/login"),
    "A-01": Challenge("A-01", "Capture SSH Packets with tcpdump", "Run tcpdump filtering for port 22 traffic.", "Try: sudo tcpdump -i eth0 tcp port 22", "sudo tcpdump -i eth0 tcp port 22"),
    "A-02": Challenge("A-02", "Inspect TLS Handshake with openssl", "Use openssl s_client to inspect a TLS endpoint.", "Try: openssl s_client -connect localhost:443", "openssl s_client -connect localhost:443"),
    "A-03": Challenge("A-03", "Inspect or Add Netfilter Rules", "Use iptables to list (-L) or append (-A) a firewall rule.", "Try: sudo iptables -L -n", "sudo iptables -L -n"),
    "A-04": Challenge("A-04", "Inspect Open Network Handles with lsof", "Run lsof to inspect open files or network sockets (-i or +L1).", "Try: sudo lsof -iTCP -nP", "sudo lsof -iTCP -nP"),
    "A-05": Challenge("A-05", "Add a Kernel Audit Rule", "Use auditctl to watch /etc/passwd or list rules (-l).", "Try: sudo auditctl -w /etc/passwd -p wa -k identity_changes", "sudo auditctl -w /etc/passwd -p wa -k identity_changes"),
    "A-06": Challenge("A-06", "Extract Artifacts with strings", "Run strings on suspicious.bin to inspect embedded IOCs.", "Try: strings suspicious.bin", "strings suspicious.bin"),
    "A-07": Challenge("A-07", "Tune Kernel Parameters with sysctl", "Use sysctl to inspect or enable net.ipv4.tcp_syncookies.", "Try: sudo sysctl -w net.ipv4.tcp_syncookies=1", "sudo sysctl -w net.ipv4.tcp_syncookies=1"),
    "A-08": Challenge("A-08", "Package & Encrypt Evidence", "Archive /var/log/auth.log with tar or encrypt an archive with gpg.", "Try: tar -czf incident.tar.gz /var/log/auth.log && gpg -c incident.tar.gz", "tar -czf incident.tar.gz /var/log/auth.log && gpg -c incident.tar.gz"),
}


class SandboxSession:
    """Stateful in-memory simulated terminal session."""

    def __init__(self) -> None:
        self.fs = FakeFS()
        self.cwd = "/home/analyst"
        self.user = "analyst"
        self.host = "crowenox-lab"
        self.history: list[str] = []
        self.ufw_rules: list[str] = ["22/tcp ALLOW IN Anywhere"]
        self.iptables_rules: list[str] = ["ACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:22"]
        self.audit_rules: list[str] = []
        self.sysctl_vals: dict[str, str] = {
            "net.ipv4.tcp_syncookies": "1",
            "net.ipv4.conf.all.rp_filter": "1",
            "kernel.randomize_va_space": "2",
        }

    def execute(self, raw_command: str, lesson_id: str | None = None) -> dict:
        cmd_str = raw_command.strip()
        if not cmd_str:
            return {"output": "", "cwd": self.cwd, "exit_code": 0, "clear": False, "blocked": False, "challenge_passed": None, "challenge_message": None}

        self.history.append(cmd_str)
        if len(self.history) > 200:
            self.history = self.history[-200:]

        if ":(){" in cmd_str or ":(){ :|:& };:" in cmd_str:
            return {
                "output": "[SANDBOX BLOCKED] Fork bombs are blocked in this educational sandbox.",
                "cwd": self.cwd,
                "exit_code": 126,
                "clear": False,
                "blocked": True,
                "challenge_passed": False if lesson_id else None,
                "challenge_message": None,
            }

        chains = parse_pipeline(cmd_str)
        outputs: list[str] = []
        exit_code = 0
        clear_flag = False
        blocked = False

        for stages in chains:
            stdin_text = ""
            for tokens in stages:
                out, code, clr, blk = self._run_single(tokens, stdin_text)
                if clr:
                    clear_flag = True
                if blk:
                    blocked = True
                stdin_text = out
                exit_code = code
                if code != 0:
                    break
            if stdin_text:
                outputs.append(stdin_text)
            if exit_code != 0:
                break

        final_output = "\n".join(outputs).rstrip("\n")
        passed, msg = self._validate_challenge(lesson_id, cmd_str, exit_code, blocked) if lesson_id else (None, None)
        return {
            "output": final_output,
            "cwd": self.cwd,
            "exit_code": exit_code,
            "clear": clear_flag,
            "blocked": blocked,
            "challenge_passed": passed,
            "challenge_message": msg,
        }

    def _run_single(self, tokens: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        if not tokens:
            return "", 0, False, False
        if tokens[0] == "sudo":
            tokens = tokens[1:]
            if not tokens:
                return "usage: sudo <command>", 1, False, False

        cmd = tokens[0]
        args = tokens[1:]

        if cmd in DANGEROUS_COMMANDS:
            return f"[SANDBOX BLOCKED] {DANGEROUS_COMMANDS[cmd]}", 126, False, True

        handler = getattr(self, f"_cmd_{cmd}", None)
        if handler is None:
            return f"bash: {cmd}: command not found", 127, False, False
        return handler(args, stdin_text)

    def _validate_challenge(self, lesson_id: str, cmd_str: str, exit_code: int, blocked: bool) -> tuple[bool, str | None]:
        if blocked or exit_code != 0 or lesson_id not in CHALLENGES:
            return False, None
        low = cmd_str.lower()
        ok = False
        if lesson_id == "B-01":
            ok = "grep" in low and "auth.log" in low and ("failed" in low or "invalid" in low or "password" in low)
        elif lesson_id == "B-02":
            node = self.fs.get("/home/analyst/.ssh/id_ed25519")
            ok = "chmod" in low and node is not None and (node.mode & 0o777) == 0o600
        elif lesson_id == "B-03":
            node = self.fs.get("/var/log/auth.log")
            ok = "chown" in low and node is not None and node.owner == "root"
        elif lesson_id == "B-04":
            ok = "ssh" in low and ("127.0.0.1" in low or "localhost" in low or "@" in low)
        elif lesson_id == "B-05":
            ok = low.startswith("ps") or " ps " in low
        elif lesson_id == "B-06":
            ok = "find" in low and "4000" in low
        elif lesson_id == "B-07":
            ok = "sha256sum" in low
        elif lesson_id == "B-08":
            ok = "ping" in low or "traceroute" in low
        elif lesson_id == "I-01":
            ok = "nmap" in low and ("127.0.0.1" in low or "localhost" in low)
        elif lesson_id == "I-02":
            ok = "netstat" in low
        elif lesson_id == "I-03":
            ok = re.search(r"\bss\b", low) is not None
        elif lesson_id == "I-04":
            ok = "journalctl" in low and "ssh" in low
        elif lesson_id == "I-05":
            ok = "awk" in low and "auth.log" in low
        elif lesson_id == "I-06":
            ok = "ufw" in low
        elif lesson_id == "I-07":
            ok = re.search(r"\bdig\b", low) is not None
        elif lesson_id == "I-08":
            ok = "curl" in low
        elif lesson_id == "A-01":
            ok = "tcpdump" in low and ("22" in low or "tcp" in low)
        elif lesson_id == "A-02":
            ok = "openssl" in low and "s_client" in low
        elif lesson_id == "A-03":
            ok = "iptables" in low
        elif lesson_id == "A-04":
            ok = "lsof" in low
        elif lesson_id == "A-05":
            ok = "auditctl" in low
        elif lesson_id == "A-06":
            ok = "strings" in low and "suspicious.bin" in low
        elif lesson_id == "A-07":
            ok = "sysctl" in low
        elif lesson_id == "A-08":
            ok = "tar" in low or "gpg" in low

        if ok:
            return True, f"Challenge {lesson_id} completed! Lesson marked as complete."
        return False, None

    # ---------- Basic shell commands ----------

    def _cmd_pwd(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return self.cwd, 0, False, False

    def _cmd_whoami(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return self.user, 0, False, False

    def _cmd_echo(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return " ".join(args), 0, False, False

    def _cmd_clear(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return "", 0, True, False

    def _cmd_history(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return "\n".join(f"{i + 1:4d}  {c}" for i, c in enumerate(self.history)), 0, False, False

    def _cmd_help(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "CROWENOX Simulated Terminal Sandbox (no real OS commands executed)\n"
            "Shell:   ls, cd, pwd, cat, echo, whoami, clear, history, help\n"
            "Begin:   grep, chmod, chown, ssh, ps, find, sha256sum, ping, traceroute\n"
            "Interm:  nmap, netstat, ss, journalctl, awk, ufw, dig, curl\n"
            "Adv:     tcpdump, openssl, iptables, lsof, auditctl, strings, sysctl, tar, gpg\n"
            "Filters: sort, uniq, head, tail, wc"
        ), 0, False, False

    def _cmd_cd(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        target = args[0] if args else "~"
        resolved = self.fs.resolve(target, self.cwd)
        node = self.fs.get(resolved)
        if node is None:
            return f"bash: cd: {target}: No such file or directory", 1, False, False
        if node.kind != "dir":
            return f"bash: cd: {target}: Not a directory", 1, False, False
        self.cwd = resolved
        return "", 0, False, False

    def _cmd_ls(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")]
        target = paths[0] if paths else self.cwd
        resolved = self.fs.resolve(target, self.cwd)
        node = self.fs.get(resolved)
        if node is None:
            return f"ls: cannot access '{target}': No such file or directory", 1, False, False
        show_all = "a" in flags
        long_fmt = "l" in flags
        if node.kind == "file":
            if long_fmt:
                return f"{_format_mode(node)} 1 {node.owner} {node.group} {len(node.content):5d} {posixpath.basename(resolved)}", 0, False, False
            return posixpath.basename(resolved), 0, False, False
        names = sorted(n for n in node.children if show_all or not n.startswith("."))
        if long_fmt:
            lines = [f"total {len(names)}"]
            for n in names:
                c = node.children[n]
                lines.append(f"{_format_mode(c)} 1 {c.owner:8s} {c.group:8s} {len(c.content):5d} Dec 16 10:00 {n}")
            return "\n".join(lines), 0, False, False
        return "  ".join(names), 0, False, False

    def _cmd_cat(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        if not args:
            return stdin_text, 0, False, False
        out = []
        for path in args:
            node = self.fs.get(path, self.cwd)
            if node is None:
                return f"cat: {path}: No such file or directory", 1, False, False
            if node.kind == "dir":
                return f"cat: {path}: Is a directory", 1, False, False
            out.append(node.content.rstrip("\n"))
        return "\n".join(out), 0, False, False

    # ---------- Utility pipe filters ----------

    def _cmd_sort(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        lines = [l for l in stdin_text.splitlines() if l]
        reverse = any("r" in a for a in args if a.startswith("-"))
        numeric = any("n" in a for a in args if a.startswith("-"))
        if numeric:
            def _key(s: str) -> float:
                m = re.match(r"\s*(-?\d+)", s)
                return float(m.group(1)) if m else 0.0
            lines.sort(key=_key, reverse=reverse)
        else:
            lines.sort(reverse=reverse)
        return "\n".join(lines), 0, False, False

    def _cmd_uniq(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        count_flag = any("c" in a for a in args if a.startswith("-"))
        lines = stdin_text.splitlines()
        out: list[str] = []
        prev = None
        cnt = 0
        for line in lines:
            if line == prev:
                cnt += 1
            else:
                if prev is not None:
                    out.append(f"{cnt:7d} {prev}" if count_flag else prev)
                prev = line
                cnt = 1
        if prev is not None:
            out.append(f"{cnt:7d} {prev}" if count_flag else prev)
        return "\n".join(out), 0, False, False

    def _cmd_head(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        n = 10
        for i, a in enumerate(args):
            if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                n = int(args[i + 1])
        return "\n".join(stdin_text.splitlines()[:n]), 0, False, False

    def _cmd_tail(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        n = 10
        for i, a in enumerate(args):
            if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                n = int(args[i + 1])
        return "\n".join(stdin_text.splitlines()[-n:]), 0, False, False

    def _cmd_wc(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        lines = stdin_text.splitlines()
        return f"{len(lines):7d} {len(stdin_text.split()):7d} {len(stdin_text):7d}", 0, False, False

    # ---------- Beginner curriculum commands ----------

    def _cmd_grep(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        flags = ""
        positional: list[str] = []
        for a in args:
            if a.startswith("-"):
                flags += a[1:]
            else:
                positional.append(a)
        if not positional:
            return "usage: grep [OPTIONS] PATTERN [FILE]", 2, False, False
        pattern = positional[0]
        re_flags = re.IGNORECASE if "i" in flags else 0
        try:
            rx = re.compile(pattern, re_flags)
        except re.error as exc:
            return f"grep: invalid pattern: {exc}", 2, False, False

        if len(positional) > 1:
            node = self.fs.get(positional[1], self.cwd)
            if node is None or node.kind != "file":
                return f"grep: {positional[1]}: No such file or directory", 2, False, False
            text = node.content
        else:
            text = stdin_text

        matches = []
        for idx, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                matches.append(f"{idx}:{line}" if "n" in flags else line)
        return ("\n".join(matches), 0, False, False) if matches else ("", 1, False, False)

    def _cmd_chmod(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) < 2:
            return "usage: chmod MODE FILE", 1, False, False
        mode_str, target = positional[0], positional[1]
        if not re.fullmatch(r"[0-7]{3,4}", mode_str):
            return f"chmod: invalid mode: '{mode_str}'", 1, False, False
        node = self.fs.get(target, self.cwd)
        if node is None:
            return f"chmod: cannot access '{target}': No such file or directory", 1, False, False
        node.mode = int(mode_str, 8)
        return f"mode of '{target}' changed to {mode_str} ({_format_mode(node)})", 0, False, False

    def _cmd_chown(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) < 2:
            return "usage: chown OWNER[:GROUP] FILE", 1, False, False
        spec, target = positional[0], positional[1]
        node = self.fs.get(target, self.cwd)
        if node is None:
            return f"chown: cannot access '{target}': No such file or directory", 1, False, False
        if ":" in spec:
            owner, group = spec.split(":", 1)
            if owner:
                node.owner = owner
            if group:
                node.group = group
        else:
            node.owner = spec
        return f"changed ownership of '{target}' to {node.owner}:{node.group}", 0, False, False

    def _cmd_ssh(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        if not args:
            return "usage: ssh [OPTIONS] [USER@]HOST", 1, False, False
        target = args[-1]
        return (
            f"[SIMULATED SSH] Authenticating to {target} using publickey (ED25519)...\n"
            f"Welcome to {target} (CROWENOX Lab Node — simulated session closed automatically)."
        ), 0, False, False

    def _cmd_ps(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "USER       PID %CPU %MEM COMMAND\n"
            "root         1  0.0  0.2 /sbin/init\n"
            "root       412  0.0  0.4 /usr/sbin/sshd -D\n"
            "analyst    880  0.2  1.1 uvicorn loganalyzer.web:app --host 127.0.0.1 --port 8000\n"
            "analyst   1042  0.0  0.1 -bash"
        ), 0, False, False

    def _cmd_find(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        start = args[0] if args and not args[0].startswith("-") else self.cwd
        want_suid = "-4000" in args or "4000" in args
        name_pat = None
        if "-name" in args:
            idx = args.index("-name")
            if idx + 1 < len(args):
                name_pat = args[idx + 1].replace("*", "")
        results = []
        for path, node in self.fs.walk(start):
            if want_suid and not (node.mode & 0o4000):
                continue
            if name_pat and name_pat not in posixpath.basename(path):
                continue
            results.append(path)
        return "\n".join(results), 0, False, False

    def _cmd_sha256sum(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        if "-c" in args:
            idx = args.index("-c")
            if idx + 1 >= len(args):
                return "sha256sum: missing checksum file", 1, False, False
            cnode = self.fs.get(args[idx + 1], self.cwd)
            if cnode is None:
                return f"sha256sum: {args[idx + 1]}: No such file or directory", 1, False, False
            out = []
            for line in cnode.content.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    expected, fname = parts[0], parts[1]
                    fnode = self.fs.get(fname, self.cwd)
                    if fnode and hashlib.sha256(fnode.content.encode("utf-8")).hexdigest() == expected:
                        out.append(f"{fname}: OK")
                    else:
                        out.append(f"{fname}: FAILED")
            return "\n".join(out), 0, False, False

        files = [a for a in args if not a.startswith("-")]
        if not files:
            digest = hashlib.sha256(stdin_text.encode("utf-8")).hexdigest()
            return f"{digest}  -", 0, False, False
        out = []
        for f in files:
            node = self.fs.get(f, self.cwd)
            if node is None or node.kind != "file":
                return f"sha256sum: {f}: No such file or directory", 1, False, False
            out.append(f"{hashlib.sha256(node.content.encode('utf-8')).hexdigest()}  {f}")
        return "\n".join(out), 0, False, False

    def _cmd_ping(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        hosts = [a for a in args if not a.startswith("-") and not a.isdigit()]
        target = hosts[-1] if hosts else "127.0.0.1"
        return (
            f"PING {target} (127.0.0.1) 56(84) bytes of data.\n"
            f"64 bytes from {target}: icmp_seq=1 ttl=64 time=0.042 ms\n"
            f"64 bytes from {target}: icmp_seq=2 ttl=64 time=0.039 ms\n"
            f"--- {target} ping statistics ---\n"
            f"2 packets transmitted, 2 received, 0% packet loss"
        ), 0, False, False

    def _cmd_traceroute(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        target = args[-1] if args else "127.0.0.1"
        return (
            f"traceroute to {target}, 30 hops max, 60 byte packets\n"
            f" 1  gateway.crowenox.lab (10.0.0.1)  0.412 ms  0.388 ms\n"
            f" 2  {target}  0.914 ms  0.871 ms"
        ), 0, False, False

    # ---------- Intermediate curriculum commands ----------

    def _cmd_nmap(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        target = args[-1] if args and not args[-1].startswith("-") else "127.0.0.1"
        return (
            f"Starting Nmap 7.94 (SIMULATED) — scan report for {target}\n"
            "Host is up (0.00041s latency).\n"
            "PORT     STATE SERVICE VERSION\n"
            "22/tcp   open  ssh     OpenSSH 9.6p1\n"
            "8000/tcp open  http    CROWENOX FastAPI Portal\n"
            "Nmap done: 1 IP address (1 host up) scanned in 0.12 seconds"
        ), 0, False, False

    def _cmd_netstat(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "Active Internet connections (only servers)\n"
            "Proto Local Address           Foreign Address         State       PID/Program name\n"
            "tcp   0.0.0.0:22              0.0.0.0:*               LISTEN      412/sshd\n"
            "tcp   127.0.0.1:8000          0.0.0.0:*               LISTEN      880/uvicorn"
        ), 0, False, False

    def _cmd_ss(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=412))\n'
            'tcp   LISTEN 0      128    127.0.0.1:8000     0.0.0.0:*         users:(("uvicorn",pid=880))'
        ), 0, False, False

    def _cmd_journalctl(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        node = self.fs.get("/var/log/auth.log")
        return node.content.rstrip("\n") if node else "", 0, False, False

    def _cmd_awk(self, args: list[str], stdin_text: str) -> tuple[str, int, bool, bool]:
        if not args:
            return "usage: awk 'PROGRAM' [FILE]", 1, False, False
        prog = args[0]
        if len(args) > 1:
            node = self.fs.get(args[1], self.cwd)
            if node is None or node.kind != "file":
                return f"awk: cannot open {args[1]}", 1, False, False
            text = node.content
        else:
            text = stdin_text

        m = re.search(r"\$\(NF-(\d+)\)|\$(\d+)", prog)
        lines = text.splitlines()
        if not m:
            return "\n".join(lines), 0, False, False
        out = []
        for line in lines:
            fields = line.split()
            if not fields:
                continue
            if m.group(1):
                idx = len(fields) - 1 - int(m.group(1))
            else:
                idx = int(m.group(2)) - 1
            if 0 <= idx < len(fields):
                out.append(fields[idx])
        return "\n".join(out), 0, False, False

    def _cmd_ufw(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        if not args or args[0] == "status":
            return "Status: active\n" + "\n".join(self.ufw_rules), 0, False, False
        rule = " ".join(args)
        self.ufw_rules.append(f"[SIMULATED] {rule}")
        return f"Rule updated (simulated): ufw {rule}", 0, False, False

    def _cmd_dig(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        domain = next((a for a in args if "." in a and not a.startswith("+") and not a.startswith("@")), "example.com")
        if "TXT" in [a.upper() for a in args]:
            return f'"v=spf1 -all"  ;; simulated TXT record for {domain}', 0, False, False
        return f"{domain}.  300  IN  A  93.184.216.34  ;; simulated DNS response", 0, False, False

    def _cmd_curl(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        url = args[-1] if args else "http://127.0.0.1:8000/login"
        return (
            f"HTTP/1.1 200 OK  (simulated response for {url})\n"
            "content-type: text/html; charset=utf-8\n"
            "x-content-type-options: nosniff\n"
            "cache-control: no-store"
        ), 0, False, False

    # ---------- Advanced curriculum commands ----------

    def _cmd_tcpdump(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "tcpdump: listening on eth0 (SIMULATED), link-type EN10MB\n"
            "10:00:01.104122 IP 203.0.113.5.41001 > 10.0.0.10.22: Flags [S], seq 1049201, win 64240\n"
            "10:00:01.104309 IP 10.0.0.10.22 > 203.0.113.5.41001: Flags [S.], seq 882104, ack 1049202\n"
            "2 packets captured (simulated)"
        ), 0, False, False

    def _cmd_openssl(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "CONNECTION ESTABLISHED (SIMULATED)\n"
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
            "Peer certificate: CN=crowenox.lab\n"
            "Verify return code: 0 (ok)"
        ), 0, False, False

    def _cmd_iptables(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        if "-L" in args or not args:
            return "Chain INPUT (policy DROP)\n" + "\n".join(self.iptables_rules), 0, False, False
        rule = " ".join(args)
        self.iptables_rules.append(f"[SIMULATED] {rule}")
        return f"iptables rule applied (simulated): {rule}", 0, False, False

    def _cmd_lsof(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        return (
            "COMMAND  PID    USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "sshd     412    root    3u  IPv4  18201      0t0  TCP *:22 (LISTEN)\n"
            "uvicorn  880 analyst    6u  IPv4  24910      0t0  TCP 127.0.0.1:8000 (LISTEN)"
        ), 0, False, False

    def _cmd_auditctl(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        if "-l" in args or not args:
            return "\n".join(self.audit_rules) if self.audit_rules else "No audit rules loaded.", 0, False, False
        rule = " ".join(args)
        self.audit_rules.append(rule)
        return f"audit rule added (simulated): {rule}", 0, False, False

    def _cmd_strings(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        files = [a for a in args if not a.startswith("-") and not a.isdigit()]
        if not files:
            return "usage: strings [OPTIONS] FILE", 1, False, False
        node = self.fs.get(files[-1], self.cwd)
        if node is None or node.kind != "file":
            return f"strings: '{files[-1]}': No such file", 1, False, False
        found = re.findall(r"[ -~]{4,}", node.content)
        return "\n".join(found), 0, False, False

    def _cmd_sysctl(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        if not args or "-a" in args:
            return "\n".join(f"{k} = {v}" for k, v in self.sysctl_vals.items()), 0, False, False
        out = []
        for a in args:
            if a.startswith("-"):
                continue
            if "=" in a:
                k, v = a.split("=", 1)
                self.sysctl_vals[k] = v
                out.append(f"{k} = {v}")
            else:
                out.append(f"{a} = {self.sysctl_vals.get(a, '0')}")
        return "\n".join(out), 0, False, False

    def _cmd_tar(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        files = [a for a in args if not a.startswith("-")]
        if not files:
            return "usage: tar -czf ARCHIVE.tar.gz PATH", 1, False, False
        archive = files[0]
        self.fs.write_file(archive, "SIMULATED-TAR-GZ-ARCHIVE", mode=0o644, cwd=self.cwd)
        return f"Created simulated archive: {archive}", 0, False, False

    def _cmd_gpg(self, args: list[str], _stdin: str) -> tuple[str, int, bool, bool]:
        files = [a for a in args if not a.startswith("-") and a != "AES256"]
        target = files[-1] if files else "archive.tar.gz"
        enc = target + ".gpg"
        self.fs.write_file(enc, "SIMULATED-AES256-PGP-MESSAGE", mode=0o600, cwd=self.cwd)
        return f"Encrypted '{target}' -> '{enc}' (AES-256 simulated)", 0, False, False


_sessions_lock = threading.Lock()
_sandbox_sessions: dict[str, SandboxSession] = {}


def get_sandbox_session(key: str) -> SandboxSession:
    with _sessions_lock:
        if key not in _sandbox_sessions:
            _sandbox_sessions[key] = SandboxSession()
        return _sandbox_sessions[key]


def reset_sandbox_session(key: str) -> SandboxSession:
    with _sessions_lock:
        _sandbox_sessions[key] = SandboxSession()
        return _sandbox_sessions[key]


def list_challenges() -> dict[str, dict]:
    return {
        k: {"lesson_id": c.lesson_id, "title": c.title, "prompt": c.prompt, "hint": c.hint, "starter": c.starter}
        for k, c in CHALLENGES.items()
    }
