"""Select an SMB decision tree on recording-grouped development data."""
import argparse
import csv
import json
from pathlib import Path

from check_splits import HEADER, validate

SCENARIOS = {"document_access", "backup", "bulk_copy", "batch_rename", "mass_modify"}


def samples(folder, digest):
    features = json.loads((folder / "windows.json").read_text(encoding="utf-8-sig"))
    labels = json.loads((folder / "window-labels.json").read_text(encoding="utf-8-sig"))
    if (features["schema"] != "hiot.smb.raw.v2" or labels["schema"] != "hiot.smb.pilot.labels.v1"
            or any(data["capture_sha256"] != digest for data in (features, labels))):
        raise ValueError("Incompatible or mismatched recording")
    windows = {(s["stream"], i): w for s in features["streams"] for i, w in enumerate(s["windows"])}
    for label in labels["labels"]:
        w = windows.pop((label["stream"], label["window_index"]))
        if w["start_epoch"] != label["start_epoch"]:
            raise ValueError("Window origin mismatch")
        if label["scenario"] == "mixed_or_transition":
            continue
        values = w["values"]
        if label["scenario"] not in SCENARIOS or len(values) != 90 or any(type(n) != int or n < 0 for n in values):
            raise ValueError("Unexpected scenario or vector")
        yield values, label["scenario"]
    if windows:
        raise ValueError("Missing window labels")


SUMMARY_NAMES = ("short count", "server bytes", "client bytes", "active read seconds",
                 "active write seconds", "bidirectional seconds", "client share of payload",
                 "median short count", "median server bytes", "median client bytes")


def summarize_vector(values):
    from statistics import median
    counts, reads, writes = (values[offset::3] for offset in range(3))
    total = sum(reads) + sum(writes)
    return [sum(counts), sum(reads), sum(writes), sum(x > 0 for x in reads),
            sum(x > 0 for x in writes), sum(a > 0 and b > 0 for a,b in zip(reads,writes)),
            sum(writes) / total if total else 0, median(counts), median(reads), median(writes)]


def train(manifest, root, summary=False):
    from sklearn.tree import DecisionTreeClassifier, export_text

    with manifest.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        if next(reader, None) != HEADER:
            raise ValueError("Invalid split header")
        rows = list(reader)
    validate(rows)
    partitions = {"train": [], "validation": []}
    for recording, digest, group, family, split in rows:
        split = split.strip()
        if split in partitions:
            partitions[split].extend(samples(root / recording.strip(), digest.strip().lower()))
    for partition in partitions.values():
        if {s == "mass_modify" for _, s in partition} != {True, False}:
            raise ValueError("Both classes required in each development partition")
    train_x, train_s = zip(*partitions["train"])
    val_x, val_s = zip(*partitions["validation"])
    if summary:
        train_x = [summarize_vector(x) for x in train_x]
        val_x = [summarize_vector(x) for x in val_x]
    scores = []
    fitted = {}
    for depth in (1, 2, 3):
        model = DecisionTreeClassifier(max_depth=depth, random_state=0)
        model.fit(train_x, [s == "mass_modify" for s in train_s])
        fitted[depth] = model
        pred = model.predict(val_x)
        counts = {s: {"windows": 0, "positive": 0} for s in sorted(SCENARIOS)}
        for positive, scenario in zip(pred, val_s):
            counts[scenario]["windows"] += 1
            counts[scenario]["positive"] += int(positive)
        tp = counts["mass_modify"]["positive"]
        fp = sum(c["positive"] for s, c in counts.items() if s != "mass_modify")
        fn = counts["mass_modify"]["windows"] - tp
        scores.append(dict(max_depth=depth, validation_window_f1=2*tp/(2*tp+fp+fn),
                           validation_by_scenario=counts, tree=export_text(model, decimals=6)))
    selected = max(scores, key=lambda item: item["validation_window_f1"])
    tree = fitted[selected["max_depth"]].tree_
    artifact = dict(schema="hiot.smb.decision-tree.v1", width=90, layout="second-major",
                    left=tree.children_left.tolist(), right=tree.children_right.tolist(),
                    feature=tree.feature.tolist(), threshold=tree.threshold.tolist(),
                    positive=[bool(row[0].argmax()) for row in tree.value],
                    training_digests=[r[1].strip().lower() for r in rows if r[4].strip()=="train"],
                    validation_digests=[r[1].strip().lower() for r in rows if r[4].strip()=="validation"])
    if summary:
        artifact.update(schema="hiot.smb.summary-tree.v1", layout="window-summary", width=len(SUMMARY_NAMES))
    return dict(model=artifact, task="controlled dummy-file modification", feature_schema="hiot.smb.raw.v2",
                candidates=scores, selected_depth=selected["max_depth"], train_windows=len(train_x),
                validation_windows=len(val_x), holdout_opened=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("recordings", type=Path, help="Parent of per-recording artifact folders")
    parser.add_argument("--summary", action="store_true", help="Fit the time-shift-invariant comparison tree")
    args = parser.parse_args()
    print(json.dumps(train(args.manifest, args.recordings, args.summary), indent=2))

