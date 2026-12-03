import unittest
from decimal import Decimal

from signed_io import FIELDS, corroborate


class SignedWindowTests(unittest.TestCase):
    def test_matched_successful_io_within_window_tree_and_session(self):
        features = {"streams":[{"stream":"0", "server":"test-server","windows":[{"start_epoch":"100"}]}]}
        rows = []
        def add(cmd, name, tree="1", ok=True):
            req = len(rows)+1
            for response in (False, True):
                rows.append(dict.fromkeys(FIELDS,"") | {
                    "frame.number":str(len(rows)+1), "frame.time_epoch":"105","tcp.stream":"0",
                    "smb2.cmd":cmd, "smb2.flags.signature":"True", "smb2.flags.response":str(response),
                    "smb2.tid":tree,"smb2.sesid":"1","smb2.filename":name,
                    "smb2.nt_status":"0x00000000" if ok else "0xc0000022",
                    "smb2.response_to":str(req) if response else "",
                    "ip.src":"test-server" if response else "test-client"})
        for name in ("a","b","c","d","e"):
            add("8",name)
        interim = dict(rows[-1], **{"smb2.nt_status":"0x00000103","smb2.flags.signature":"False"})
        rows.insert(-1, interim)
        for name in ("a","b","c","backup/d"):
            add("9",name)
        add("9","d",ok=False)
        add("9","e",tree="2")
        proof = corroborate(features,rows)["0",Decimal(100)]
        self.assertEqual(proof["distinct_read_then_rewritten_files"],3)
        self.assertEqual(len(proof["frames"]),12)
        rows[-1]["smb2.header.transform.signature"]="encrypted"
        self.assertEqual(corroborate(features,rows),{})
