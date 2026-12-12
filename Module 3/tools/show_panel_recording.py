"""Serve the saved scenarios-v1 panel recording from a disposable inventory."""
import argparse
from contextlib import closing
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

import _bootstrap
from config import address, registry, tshark_path
from module4 import ROLE_LABELS
from module3.classification import LiveClassification
from module3.evaluation import load_evaluation
from module3.server import handler
from module3.store import Store
from module2.stream_check import check_stream
import subprocess


RECORDING = Path("runs/module5-classification-six-20261203-04")
MANIFEST = Path("runs/gns3-hospital-scenarios-v1-manifest.json")
MODEL = Path("runs/module4-final-20261126/fitted")
SCORECARD = Path("Module 4/docs/final-evaluation-scorecard.json")


def prepare(folder, with_registry):
    context = json.loads((RECORDING / "results.json").read_text())["capture_context"]
    topology = json.loads(MANIFEST.read_text())
    if (topology["profile"] != "scenarios-v1" or context["project_id"] != topology["project_id"]
            or context["links"] != topology["links"]):
        raise ValueError("The recording does not match the scenarios-v1 topology")

    scope = context["scope"]
    original = RECORDING / "clinical-context/inventory.sqlite3"
    copy = folder / "inventory.sqlite3"
    with closing(sqlite3.connect(original.resolve().as_uri() + "?mode=ro", uri=True)) as saved:
        saved.execute("BEGIN")
        sync = saved.execute("SELECT source,scope,revision,digest,at FROM sync").fetchall()
        if len(sync) != 1 or sync[0][1] != scope:
            raise ValueError("Expected the single inventory scope identified by the recording")
        source, _, revision, digest, captured_at = sync[0]
        saved_config = saved.execute("SELECT data FROM settings WHERE key=?",
                                     (f"config:{source}:{scope}",)).fetchone()
        direct_links = json.loads(saved_config[0])["direct_links"]
        with closing(sqlite3.connect(copy)) as destination:
            saved.backup(destination)
        mapping = {ip: row for ip, row in registry("gns3").items()
                   if row["role"] in topology["nodes"]} if with_registry else {}
        store = Store(copy, mapping, direct_links)
        # The saved single-scope flows and captures already use Store.apply's staging columns.
        store.apply(saved, dict(source_id=source, scope=scope, revision=revision,
                                digest=digest, mode="imported_snapshot"))
    store.setting("input", dict(state="imported_snapshot", live=False, last_success=captured_at,
                                scope=scope, source_id=source))
    try:
        trial = json.loads((RECORDING / "udp-single.run.json").read_text())
        session = Path(trial["module1_session"])
        measured = check_stream(store, source, context, trial, session / "scenario_service.pcap", session / "burst_a.pcap",
                                RECORDING / "corroboration-captures/module2")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        measured = {"error": str(exc), "scope": scope, "source_id": source}
    store.setting("stream:"+source+":"+scope, measured)
    assessment = LiveClassification(store, scope, RECORDING / "module2-service", tshark_path(),
                                    model_root=MODEL, replay_cache=folder / "assessment-cache")
    assessment.once()
    return store, assessment


def classification_review(store, assessment, external_path):
    saved = json.loads((RECORDING / "results.json").read_text())
    rows = []
    for role, expected in ROLE_LABELS.items():
        ip = address(role, "gns3")
        original = saved["final_classification"][ip]
        asset = store.asset(original["asset_id"])
        result = assessment.for_asset(store, asset)
        if (asset["ip"] != ip or asset["scope"] != saved["capture_context"]["scope"]
                or result.get("state") != "current"
                or any(result.get(key) != original[key] for key in ("capture_sha256", "category", "model_sha256"))):
            raise ValueError(f"Replayed assessment differs from saved recording for {ip}")
        rows.append(dict(endpoint=ip, asset=asset["asset_id"], expected=expected,
                         prediction=result["category"], roles=result.get("observed_roles", [])))
    external = None
    if external_path.is_file():
        report = json.loads(external_path.read_text())
        external = dict(capture=report["capture"], devices=[
            dict(endpoint=r["ip"], name=r["identity"]["name"], expected=r["identity"]["label"],
                 prediction=r["category"], reason=r["reason"], frames=r["identity"]["frames"])
            for r in report["endpoints"] if r.get("identity") and "excluded" not in r])
    return dict(recording=RECORDING.name, devices=rows, external=external)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8918)
    parser.add_argument("--without-registry", action="store_true", help="Replay the evaluation control")
    parser.add_argument("--external-report",type=Path,default=Path("runs/ciciomt-benign-20261206/final.json"))
    args = parser.parse_args()
    evaluation = load_evaluation(SCORECARD)
    with TemporaryDirectory(prefix="hiot-panel-") as temporary:
        store, assessment = prepare(Path(temporary), not args.without_registry)
        review = classification_review(store, assessment, args.external_report)
        with ThreadingHTTPServer(("127.0.0.1", args.port), handler(store, assessment, evaluation, review)) as server:
            print(f"http://127.0.0.1:{args.port}/?endpoint=10.77.20.30", flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
