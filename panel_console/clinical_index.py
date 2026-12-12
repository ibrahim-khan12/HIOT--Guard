"""Index paired clinical transactions after the scoped rehearsal finishes."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def write_index(folder, *, normal=False):
    from module4.forwarding_study import exchanges, packets
    current = json.loads((folder / "results.json").read_text()) if not normal else {}
    revision = len(current.get("runs", []))
    results_path = folder / ("panel-normal-results.json" if normal else f"panel-results-{revision}.json")
    if not normal:
        # Freeze a readable snapshot while the next scenario updates results.json.
        from .scenarios import atomic_json
        atomic_json(results_path, current)
    raw = results_path.read_bytes()
    results = json.loads(raw)
    scope = results["capture_context"]["scope"]
    samples = []
    for endpoint, protocol in (("10.77.20.20", "HL7/MLLP"), ("10.77.20.30", "DICOM")):
        context = results.get("normal_classification", {}).get(endpoint, {})
        digest = context.get("capture_sha256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or context.get("scope") != scope:
            continue
        pcap = folder / "module2-service/.module4-evidence" / (digest + ".pcap")
        if not pcap.is_file() or hashlib.sha256(pcap.read_bytes()).hexdigest() != digest:
            continue
        txs = [tx for tx in exchanges(packets(pcap, os.environ.get("IOMT_TSHARK", r"C:\Program Files\Wireshark\tshark.exe")), digest)
               if tx.sender == endpoint and tx.protocol == protocol and (protocol != "DICOM" or "ct_storage" in tx.workflows)]
        if txs:
            samples.append(dict(txs[0].evidence(), scope=scope, asset_id=context["asset_id"], verified_exchanges_in_capture=len(txs)))
    receipts = results.get("clinical_after", {}).get("result", {})
    index = dict(recording=folder.name, results_file=results_path.name, source_sha256={results_path.name:hashlib.sha256(raw).hexdigest()},
                 request_ids=[r["request_id"] for r in results.get("runs", []) if r.get("request_id")],
                 clinical_checks=sum(bool(r.get("success")) for r in receipts.values()), exchanges=samples,
                 limitations=["Presenter-selected bounded scenarios in one hospital session; repeat runs are not independent recordings. The pre-scenario alert snapshot has no reviewed exposure denominator."])
    temporary = folder / "panel-clinical.tmp"
    temporary.write_text(json.dumps(index, indent=2), encoding="utf-8")
    temporary.replace(folder / ("panel-normal.json" if normal else "panel-clinical.json"))


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "Module 4"))
    write_index(Path(sys.argv[1]))
