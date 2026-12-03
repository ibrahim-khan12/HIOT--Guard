"""Reconcile the November hospital development rehearsal with the six core rules."""
import argparse
import json
from pathlib import Path

from evaluate_core import LABELS, counts, load, metrics, score_recording
from replay import run

CHANNELS = {"workstation-recon": ("recon", "workstation"), "pump-to-pacs": ("policy", "pump"),
            "udp-single": ("udp", "scenario_service"), "udp-dual": ("multi_udp", "scenario_service"),
            "mqtt-burst": ("mqtt", "scenario_service"), "arp-conflict": ("arp", "arp_observer")}


def review(session, logs, out, config, tshark):
    out.mkdir(parents=True, exist_ok=True)
    reports = {}
    reviews = {}
    matched_runs = []
    for path in sorted(logs.glob("*.run.json")):
        log = load(path)
        if Path(log["module1_session"]).resolve() != session.resolve() or log["scenario_id"] not in CHANNELS:
            continue
        if log["status"] != "completed":
            continue
        kind, role = CHANNELS[log["scenario_id"]]
        if role not in reports:
            report = run(session/(role+".pcap"), config, "hospital", tshark)
            reports[role] = report
            reviews[role] = dict(schema="hiot.reviewed-intervals.v1", segment="hospital",
                                 capture_sha256=report["capture"]["sha256"], intervals=[])
        sources = sorted(log["expected_sources"].values())
        targets = [dest["ip"] for dest in log["expected_destinations"].values()]
        review = dict(detector=kind, start=log["active_epoch"], end=log["active_end_epoch"],
                      state="episode", source=", ".join(sources), targets=targets, vlan="", run=log["run_id"])
        corroboration = load(logs/(log["run_id"]+".module1.json"))
        if corroboration["run_id"] != log["run_id"] or not corroboration["passed"]:
            review.update(state="insufficient", expected_episode=True)
        elif kind == "arp":
            claim = corroboration["legitimate_frames"][0]["claimed_ip"]
            review.update(source=claim, targets=[claim])
        reviews[role]["intervals"].append(review)
        matched_runs.append(log["run_id"])
    if not matched_runs:
        raise ValueError("No matching completed runs")
    totals = {k: counts() for k in LABELS}
    for role, report in reports.items():
        score_recording(report, reviews[role], totals)
        for suffix, body in (("replay", report), ("review", reviews[role])):
            (out/f"{role}.{suffix}.json").write_text(json.dumps(body), encoding="utf8")
    return dict(schema="hiot.core-evaluation.v1", split="development rehearsal", method_version=report["method_version"],
                config_sha256=report["config_sha256"], runs=matched_runs,
                recordings=[dict(link=k, capture=r["capture"], health=r["health"],
                                 processing_seconds=r["processing_seconds"]) for k,r in reports.items()],
                detectors={k:metrics(v) for k,v in totals.items()})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("session", "logs", "out", "config"):
        p.add_argument(arg, type=Path)
    p.add_argument("--tshark", default="tshark")
    args=p.parse_args()
    result=review(args.session,args.logs,args.out,load(args.config),args.tshark)
    (args.out/"evaluation.json").write_text(json.dumps(result,indent=2),encoding="utf8")
    for name, row in result["detectors"].items():
        print(name, row["hits"], "matched,", row["misses"], "missed,", row["excluded_episodes"], "excluded")
