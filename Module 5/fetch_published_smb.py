"""Fetch a bounded selection of the authors' CC BY 4.0 version 2 release."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def fetch(metadata, out):
    out.mkdir(parents=True, exist_ok=True)
    total = sum(item["content_details"]["size"] for item in metadata)
    if total > 300*1024**2:
        raise ValueError("Selected release files exceed 300 MiB")
    for item in metadata:
        name = item["filename"]
        if Path(name).name != name:
            raise ValueError("Unexpected filename")
        details = item["content_details"]
        path = out/name
        if path.exists():
            with path.open("rb") as f:
                if hashlib.file_digest(f,"sha256").hexdigest() != details["sha256_hash"]:
                    raise ValueError("Existing artifact checksum mismatch")
            continue
        tmp = path.with_suffix(path.suffix+".part")
        subprocess.run(["curl.exe","--fail","--location","--silent","--show-error",
                        "--max-time","300","--max-filesize",str(details["size"]),
                        details["download_url"],"--output",str(tmp)],check=True,timeout=310)
        size = tmp.stat().st_size
        with tmp.open("rb") as source:
            digest = hashlib.file_digest(source,"sha256").hexdigest()
        if size != details["size"] or digest != details["sha256_hash"]:
            raise ValueError("Downloaded artifact checksum mismatch")
        tmp.replace(path)
        print(name, size, flush=True)
    (out/"manifest.json").write_text(json.dumps(dict(
        doi="10.17632/yhg5wk39kf.2", license="CC BY 4.0", contributor="Eduardo Berrueta", files=metadata),indent=2))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("metadata",type=Path)
    p.add_argument("out",type=Path)
    p.add_argument("--include-benign",action="store_true",help="Also fetch the 261 MB benign test CSV")
    a=p.parse_args()
    root=a.metadata
    items=json.loads((root/"mendeley-root.json").read_text())
    items+=json.loads((root/"mendeley-transfer.json").read_text())
    wanted={"tree.py","zeroDays.csv"}
    if a.include_benign:
        wanted.add("userSamples_test.csv")
    items += [r for r in json.loads((root/"mendeley-N30S30.json").read_text()) if r["filename"] in wanted]
    fetch(items,a.out)
