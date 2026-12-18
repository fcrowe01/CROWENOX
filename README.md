# loganalyzer

auth.log parser (Pydantic) + SSH brute-force rule (10 failures / 60 s / source IP).

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                                   # run the tests
loganalyzer /var/log/auth.log --year 2026            # JSON alerts on stdout, stats on stderr
loganalyzer /var/log/auth.log --format text --threshold 5 --window 30
python -m loganalyzer auth.log           # same thing without installing the script
```

Layout: `schema.py` (Event/Alert) · `parsers/auth_log.py` · `detectors/bruteforce.py` · `cli.py`.
