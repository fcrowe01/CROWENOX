"""Command line: parse an auth.log and print SSH brute-force alerts."""
import argparse
import sys
from pathlib import Path

from loganalyzer.detectors.bruteforce import BruteForceDetector
from loganalyzer.parsers.auth_log import AuthLogParser


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="loganalyzer", description=__doc__)
    p.add_argument("logfile", type=Path, help="path to auth.log, or '-' for stdin")
    p.add_argument("--year", type=int, default=None, help="year for syslog timestamps (default: current)")
    p.add_argument("--threshold", type=int, default=10, help="failures needed to alert (default 10)")
    p.add_argument("--window", type=int, default=60, help="window in seconds (default 60)")
    p.add_argument("--cooldown", type=int, default=300, help="per-IP suppression after an alert, seconds (default 300)")
    p.add_argument("--format", choices=("json", "text"), default="json", help="alert output format (default json)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    try:
        detector = BruteForceDetector(args.threshold, args.window, args.cooldown)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    parser = AuthLogParser(year=args.year)
    try:
        stream = sys.stdin if str(args.logfile) == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    alerts = 0
    try:
        for event in parser.parse_lines(stream):
            alert = detector.process(event)
            if alert is None:
                continue
            alerts += 1
            if args.format == "json":
                print(alert.model_dump_json())
            else:
                print(
                    f"[{alert.severity.upper()}] {alert.ts.isoformat()} {alert.rule_id} "
                    f"src={alert.src_ip} failures={alert.count}/{alert.window_seconds}s "
                    f"users={','.join(alert.users)}"
                )
    finally:
        if stream is not sys.stdin:
            stream.close()

    s = parser.stats
    print(
        f"parsed={s.parsed} ignored={s.ignored} unparsed={s.unparsed} invalid={s.invalid} alerts={alerts}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
