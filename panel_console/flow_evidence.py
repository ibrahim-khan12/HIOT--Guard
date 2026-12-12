"""Resolve retained Module 2 captures by database identity and recording scope."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3


def retained_capture(state, scope, capture_id):
    state = state.resolve()
    database = state / "monitoring.sqlite3"
    with closing(sqlite3.connect(database.as_uri()+"?mode=ro", uri=True)) as db:
        row = db.execute("SELECT data FROM captures WHERE id=? AND scope=?", (capture_id, scope)).fetchone()
    if not row:
        return None
    record = json.loads(row[0])
    raw = Path(record.get("raw_capture", "")).resolve()
    if not raw.is_relative_to(state) or not raw.is_file():
        return None
    with raw.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != record.get("sha256"):
            return None
    return raw
