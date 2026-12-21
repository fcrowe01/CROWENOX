import os
import tempfile

# Ensure tests always have a valid ADMIN_PASSWORD and isolated SQLite DB before importing loganalyzer.web.
os.environ.setdefault("ADMIN_PASSWORD", "TestAdmin#Pass99")
if "CROWENOX_DB_PATH" not in os.environ:
    _tmp_db = os.path.join(tempfile.gettempdir(), f"crowenox_pytest_{os.getpid()}.db")
    os.environ["CROWENOX_DB_PATH"] = _tmp_db
