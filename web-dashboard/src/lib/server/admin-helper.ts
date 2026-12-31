// Fixed helper from console/internal/admin/helper.py.
export const adminHelper = String.raw`"""Fixed routines run inside the selected Evaluator container."""
import contextlib
import io
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from aegis_security.application.cli import main


action = sys.argv[1]
database = Path("/data/quarantine.db")

if action == "verify":
    with tempfile.TemporaryDirectory() as work:
        copy = Path(work) / "audit.jsonl"
        copy.write_bytes(sys.stdin.buffer.read(32 * 1024 * 1024 + 1))
        sys.exit(main(["--audit-log", str(copy), "verify-audit"]))
elif action == "quarantine":
    with tempfile.TemporaryDirectory() as work:
        copy = Path(work) / "quarantine.db"
        # Open the persistent database read-only and use SQLite's consistent
        # backup API, including committed data still in WAL.
        with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source:
            with contextlib.closing(sqlite3.connect(copy)) as destination:
                source.backup(destination, pages=128)
        output = io.StringIO()
        args = ["--database", str(copy)]
        code = main(args + ["list"], stdout=output)
        if code:
            sys.exit(code)
        listing = output.getvalue()
        details = {}
        for line in listing.splitlines():
            approval = line.split("\t", 1)[0]
            if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}", approval):
                output = io.StringIO()
                code = main(args + ["show", approval], stdout=output)
                if code:
                    sys.exit(code)
                details[approval] = output.getvalue()
        print(json.dumps({"listing": listing, "details": details}))
else:
    sys.exit(2)
`;
