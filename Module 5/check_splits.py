"""Validate a recording-level split manifest before building any windows."""
import argparse
import csv
import re
from pathlib import Path

HEADER = ["recording_id", "capture_sha256", "run_group", "family", "split"]


def validate(rows):
    seen = set()
    groups = {}
    family_splits = {}
    counts = dict.fromkeys(("train", "validation", "test"), 0)
    for line, row in enumerate(rows, 2):
        if len(row) != len(HEADER):
            raise ValueError(f"Line {line}: expected five columns")
        recording, digest, group, family, split = (s.strip() for s in row)
        digest = digest.lower()
        if not recording or not group or not re.fullmatch("[0-9a-f]{64}", digest) or split not in counts:
            raise ValueError(f"Line {line}: invalid recording, digest, group or split")
        for key in (("recording", recording), ("capture", digest)):
            if key in seen:
                raise ValueError(f"Line {line}: duplicate {key[0]}")
            seen.add(key)
        if groups.setdefault(group, split) != split:
            raise ValueError(f"Line {line}: related recordings cross splits")
        if family:
            family_splits.setdefault(family.casefold(), set()).add(split)
        counts[split] += 1
    if not all(counts.values()):
        raise ValueError("Each split needs at least one recording")
    for family, splits in family_splits.items():
        if "test" in splits and len(splits) > 1:
            raise ValueError(f"Test family also occurs in development: {family}")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    with args.manifest.open(encoding="utf-8-sig", newline="") as source:
        rows = csv.reader(source)
        if next(rows, None) != HEADER:
            parser.error(f"Expected header {','.join(HEADER)}")
        print(validate(rows))
