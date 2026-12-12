import hashlib
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from panel_console.flow_evidence import retained_capture


class FlowCaptureTests(unittest.TestCase):
    def test_download_requires_scope_retention_and_matching_original(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder); raw=state/"retained.pcap"; raw.write_bytes(b"packet evidence")
            record={"raw_capture":str(raw),"sha256":hashlib.sha256(raw.read_bytes()).hexdigest()}
            with closing(sqlite3.connect(state/"monitoring.sqlite3")) as db, db:
                db.execute("CREATE TABLE captures(id TEXT,scope TEXT,data TEXT)")
                db.execute("INSERT INTO captures VALUES(?,?,?)",("capture-a","scope-a",json.dumps(record)))
            self.assertEqual(retained_capture(state,"scope-a","capture-a"),raw.resolve())
            self.assertIsNone(retained_capture(state,"other-scope","capture-a"))
            raw.write_bytes(b"changed evidence")
            self.assertIsNone(retained_capture(state,"scope-a","capture-a"))

    def test_database_path_cannot_escape_state_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            parent=Path(folder); state=parent/"state";state.mkdir();outside=parent/"outside.pcap";outside.write_bytes(b"outside")
            record={"raw_capture":str(outside),"sha256":hashlib.sha256(outside.read_bytes()).hexdigest()}
            with closing(sqlite3.connect(state/"monitoring.sqlite3")) as db, db:
                db.execute("CREATE TABLE captures(id TEXT,scope TEXT,data TEXT)")
                db.execute("INSERT INTO captures VALUES(?,?,?)",("a","s",json.dumps(record)))
            self.assertIsNone(retained_capture(state,"s","a"))
