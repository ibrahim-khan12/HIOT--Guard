"""Reproduce the authors' tree on version 2 rows without executing their script."""
import argparse
import ast
import csv
import hashlib
from ipaddress import ip_address
import json
import math
from pathlib import Path

from smb_windows import extract


def load_predict(source):
    module = ast.parse(source)
    function = next(node for node in module.body if isinstance(node,ast.FunctionDef) and node.name=="predict")
    if function.decorator_list or len(function.args.args)!=1 or function.args.args[0].arg!="data":
        raise ValueError("Unexpected published function signature")
    allowed = (ast.FunctionDef,ast.arguments,ast.arg,ast.If,ast.Compare,ast.Return,ast.Constant,
               ast.Subscript,ast.Name,ast.Load,ast.Call,ast.Attribute,ast.Gt,ast.LtE,ast.Is)
    for node in ast.walk(function):
        if not isinstance(node,allowed):
            raise ValueError("Unsupported published expression: "+type(node).__name__)
        if isinstance(node,ast.Name) and node.id!="data":
            raise ValueError("Unexpected external name")
        if isinstance(node,ast.Attribute) and (node.attr!="get" or not isinstance(node.value,ast.Name)):
            raise ValueError("Unexpected method")
        if isinstance(node,ast.Call) and (not isinstance(node.func,ast.Attribute) or len(node.args)!=1 or node.keywords):
            raise ValueError("Unexpected function call")
    namespace={"__builtins__":{}}
    exec(compile(ast.Module(body=[function],type_ignores=[]),"restricted published tree","exec"),namespace)
    return namespace["predict"]


def score(path, predict):
    tp=fp=tn=fn=0
    widths=set()
    minimum=math.inf
    maximum=-math.inf
    with path.open(newline="",encoding="utf8") as source:
        for row in csv.reader(source):
            if not row or all(not value.strip() for value in row):
                continue
            if len(row) not in (91,92):
                raise ValueError("Expected 91 model columns and optional publisher metadata in "+path.name)
            widths.add(len(row))
            # The released tree script uses loadtxt(usecols=range(3*T+1)).
            # The 92nd column is retained as unclassified publisher metadata.
            values=[float(n) for n in row[:91]]
            if not all(math.isfinite(n) for n in values) or values[90] not in (0,1):
                raise ValueError("Invalid numeric data or label")
            minimum=min(minimum,min(values[:90]))
            maximum=max(maximum,max(values[:90]))
            result=predict({f"field{i}":v for i,v in enumerate(values[:-1],1)})
            if result not in ("0","1"):
                raise ValueError("Invalid model output")
            actual=bool(values[-1])
            positive=result=="1"
            tp+=int(actual and positive)
            fp+=int(not actual and positive)
            tn+=int(not actual and not positive)
            fn+=int(actual and not positive)
    def ratio(a,b):
        return a/b if b else None
    return dict(rows=tp+fp+tn+fn,hits=tp,misses=fn,false_positive_rows=fp,true_negative_rows=tn,
                column_counts=sorted(widths),feature_min=minimum,feature_max=maximum,
                precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1=ratio(2*tp,2*tp+fp+fn))


def validate(root, tshark):
    manifest=json.loads((root/"manifest.json").read_text())
    for item in manifest["files"]:
        with (root/item["filename"]).open("rb") as source:
            digest=hashlib.file_digest(source,"sha256").hexdigest()
        if digest!=item["content_details"]["sha256_hash"]:
            raise ValueError("Publisher artifact mismatch")
    predict=load_predict((root/"tree.py").read_text())
    files={item["filename"]:score(root/item["filename"],predict) for item in manifest["files"]
           if item["filename"].endswith(".csv")}
    captures={}
    for p in root.glob("*.pcap"):
        # Publisher snippets can omit negotiation. The endpoint is verified independently below.
        import subprocess
        addresses=subprocess.check_output([tshark,"-n","-r",str(p),"-Y","tcp.srcport == 445","-T","fields","-e","ip.src"],text=True)
        servers={ip for ip in addresses.splitlines() if ip}
        if len(servers)!=1:
            raise ValueError("Ambiguous SMB server in publisher snippet")
        features=extract(p,ip_address(servers.pop()),445,tshark,verify_clock=True)
        captures[p.name]=features
    report=dict(doi=manifest["doi"],license=manifest["license"],contributor=manifest["contributor"],
                model_sha256=hashlib.sha256((root/"tree.py").read_bytes()).hexdigest(),
                files=files,pcap_inspections=captures,
                evaluation_scope="Compatibility diagnostic of the released tree on released rows as stored. Scaling differs between files. Family filenames identify recording groups.",
                local_packet_transform_verified=False, live_detector_validated=False,
                published_scaling_equivalence_verified=False,
                false_alerts_per_benign_hour=None,detection_delay_seconds=None,
                timing_reason="Row timestamps and packet-to-row equivalence are unavailable.")
    (root/"validation.json").write_text(json.dumps(report,indent=2))
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("--tshark",default=r"C:\Program Files\Wireshark\tshark.exe")
    a=p.parse_args()
    r=validate(a.root,a.tshark)
    for name,score in r["files"].items():
        print(name,score,flush=True)
