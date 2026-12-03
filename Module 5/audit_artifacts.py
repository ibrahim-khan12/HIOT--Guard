"""Inspect the pinned public release and smoke-test its published decision tree."""
import argparse
import ast
import csv
import hashlib
import io
import json
import zipfile
from collections import Counter
from pathlib import Path

ARCHIVE_SHA256 = "267bf5211cb5eb34f6eb5e33658eba05d0739f9e89a6c17e9ec295e06a5be560"


def audit(path, neural=False):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != ARCHIVE_SHA256:
        raise ValueError("Unexpected archive revision")
    with zipfile.ZipFile(path) as archive:
        source = ast.parse(archive.read("30s/tree.py").decode("utf-8"))
        predict = next(f for f in source.body if getattr(f, "name", "") == "predict")
        namespace = {"__builtins__": {}}
        exec(compile(ast.Module(body=[predict], type_ignores=[]), "published tree", "exec"), namespace)
        files = {n: hashlib.sha256(archive.read(n)).hexdigest()
                 for n in archive.namelist() if n.startswith("30s/") and not n.endswith("/")}
        datasets = {}
        for name in ("train_data", "zeroDays"):
            labels = Counter()
            smoke = []
            with archive.open("30s/" + name + ".csv") as raw:
                for row in csv.reader(io.TextIOWrapper(raw, encoding="utf8")):
                    if len(row) != 91 or row[-1] not in ("0", "1"):
                        raise ValueError("Unexpected row schema")
                    labels[row[-1]] += 1
                    if len(smoke) < 3:
                        fields = {f"field{i}": float(v) for i, v in enumerate(row[:-1], 1)}
                        smoke.append({"prediction": namespace["predict"](fields), "label": row[-1]})
            datasets[name] = {"labels": labels, "first_three_published_rows": smoke}
        neural_result = None
        if neural:
            from bigml.deepnet import Deepnet
            from importlib.metadata import version
            model = Deepnet(json.loads(archive.read("30s/red_3hiddenLayers.json")))
            predictions = []
            with archive.open("30s/zeroDays.csv") as raw:
                for row in csv.reader(io.TextIOWrapper(raw, encoding="utf8")):
                    fields = {f"field{i}": float(v) for i, v in enumerate(row[:-1], 1)}
                    predictions.append({"prediction": model.predict(fields), "label": row[-1]})
                    if len(predictions) == 3:
                        break
            neural_result = {"bigml_version": version("bigml"), "first_three_published_rows": predictions}
        return {"doi": "10.17632/yhg5wk39kf.1", "license": "CC BY 4.0", "archive_sha256": digest,
                "members": archive.namelist(), "sha256_30s": files, "datasets": datasets,
                "neural_smoke": neural_result,
                "recording_ids": None, "split_status": "no recording-grouped split available"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--neural", action="store_true", help="Test the published neural export using BigML")
    args = parser.parse_args()
    print(json.dumps(audit(args.archive, args.neural), indent=2))

