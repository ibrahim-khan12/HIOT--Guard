"""Score grouped offline alerts against independently reviewed recording intervals."""
import argparse
import csv
import hashlib
import json
from contextlib import closing
import sqlite3
from pathlib import Path

from check_splits import HEADER, validate
from dashboard import SCHEMA, ingest
from replay import LABELS


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def counts():
    return dict(hits=0, misses=0, false_alerts=0, benign_false_alerts=0,
                benign_seconds=0.0, excluded_episodes=0, unscored_alerts=0,
                delay_seconds=[])


def score_recording(report, truth, totals):
    capture = report["capture"]
    if (capture["sha256"] != truth["capture_sha256"] or report["segment"] != truth["segment"]
            or truth["schema"] != "hiot.reviewed-intervals.v1"):
        raise ValueError("Labels must match the replay capture and segment")
    if capture.get("first_epoch") is None or capture.get("last_epoch") is None:
        raise ValueError("Replay this capture again to record its observed time bounds")
    start, end = float(capture["first_epoch"]), float(capture["last_epoch"])
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.executescript(SCHEMA)
        ingest(db, report)
        alerts = list(db.execute("SELECT * FROM alerts ORDER BY first,id"))
    for kind, label in LABELS.items():
        result = totals[kind]
        intervals = sorted((i for i in truth["intervals"] if i["detector"] == kind),
                           key=lambda i: float(i["start"]))
        previous = start
        used = set()
        for i in intervals:
            lo, hi = float(i["start"]), float(i["end"])
            if not previous <= lo < hi <= end:
                raise ValueError("Overlapping review intervals or interval outside capture")
            previous = hi
            state = i["state"]
            if state == "insufficient":
                result["excluded_episodes"] += int(i.get("expected_episode") is True)
                continue
            if state not in ("benign", "episode"):
                raise ValueError("Unknown interval state")
            selected = [a for a in alerts if a["label"] == label and lo <= a["first"] < hi]
            used.update(a["id"] for a in selected)
            if state == "benign":
                result["benign_seconds"] += hi-lo
                result["benign_false_alerts"] += len(selected)
                result["false_alerts"] += len(selected)
                continue
            expected = [a for a in selected if a["source"] == i["source"]
                        and a["target"] in (i["targets"] if "targets" in i else [i["target"]])
                        and a["vlan"] == i["vlan"]]
            if expected:
                result["hits"] += 1
                result["delay_seconds"].append(expected[0]["first"]-lo)
            else:
                result["misses"] += 1
            result["false_alerts"] += len(selected)-bool(expected)
        result["unscored_alerts"] += sum(a["label"] == label and a["id"] not in used for a in alerts)
    if any(i["detector"] not in LABELS for i in truth["intervals"]):
        raise ValueError("Unknown or unsupported detector in review")


def metrics(result):
    tp, fp, fn = (result[k] for k in ("hits", "false_alerts", "misses"))
    def ratio(x, y):
        return x/y if y else None
    return dict(**result, precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                f1=ratio(2*tp, 2*tp+fp+fn),
                false_alerts_per_benign_hour=ratio(3600*result["benign_false_alerts"], result["benign_seconds"]))


def evaluate(manifest, root, split, config_hash, version):
    with manifest.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        if next(reader, None) != HEADER:
            raise ValueError("Invalid manifest header")
        rows = list(reader)
    validate(rows)
    totals = {kind: counts() for kind in LABELS}
    recordings = []
    for record, digest, group, _, part in rows:
        if part.strip() != split:
            continue
        folder = root / record.strip()
        report, truth = load(folder/"replay.json"), load(folder/"review.json")
        actual = hashlib.sha256(json.dumps(report["config"], sort_keys=True).encode()).hexdigest()
        if (actual != report["config_sha256"] or actual != config_hash or
                report["method_version"] != version or report["capture"]["sha256"] != digest.strip().lower()):
            raise ValueError("Recording, method or frozen settings mismatch")
        score_recording(report, truth, totals)
        recordings.append(dict(recording=record, group=group, capture=report["capture"],
                               health=report["health"], processing_seconds=report["processing_seconds"]))
    return dict(schema="hiot.core-evaluation.v1", split=split, config_sha256=config_hash,
                method_version=version, recordings=recordings,
                detectors={k: metrics(v) for k, v in totals.items()})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest", type=Path)
    p.add_argument("root", type=Path)
    p.add_argument("--split", choices=["validation", "test"], required=True)
    p.add_argument("--config-sha256", required=True)
    p.add_argument("--method-version", required=True)
    args = p.parse_args()
    print(json.dumps(evaluate(args.manifest, args.root, args.split, args.config_sha256, args.method_version),
                     indent=2, allow_nan=False))

