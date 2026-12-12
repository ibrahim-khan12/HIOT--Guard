# Sustained UDP detection and material contributors

The revised `udp-guard-1` profile reduced grouped false alerts from 34 to one
on the reviewed CICIoMT2024 benign recording. Expected flood behavior remained
detectable at 192.168.137.250 in both attack recordings. The earlier external
evaluation supplies the baseline. These three already inspected recordings now
provide retrospective regression evidence for the revised profile.

| Recording | Original single / multi-source alerts | Revised single / multi-source alerts |
|---|---:|---:|
| Benign | 16 / 18 | 1 / 0 |
| UDP DoS | 2 / 1 | 2 / 0 |
| UDP DDoS | 10 / 19 | 8 / 13 |

The benign exposure remains 14,205 reviewed seconds, or 3.945833 hours. Combined
grouped false alerts decreased from 8.6167 to 0.2534 per reviewed hour, a 97.06%
reduction on this recording. One false alert remains, from 74.125.0.10 to
192.168.137.210. Other alerts in attack recordings remain unscored without
independent actor and interval labels. Group counts depend on the existing
60-second grouping and changing contributing source sets.

## Detection change

The profile requires at least 250 packets per second for a source-target pair,
or 500 packets per second from material contributors to a target. Both require
three consecutive complete, untruncated seconds above the rate floor and a
crossing of the configured CUSUM threshold. Each distributed contributor must
send at least 50 packets per second and supply at least 5% of all observed UDP
traffic to the target in that second. At least two contributors must persist
through the three-second run. Gaps, incomplete seconds and interruptions reset
persistence. Broadcast/VLAN scoping, event-time ordering and duplicate handling
follow the existing decoder contracts.

Counts and evidence for distributed alerts include the admitted stable sources.
Event measurements separately retain the target total and excluded source
counts. The observed DoS case with one flood sender and one DNS packet produces
zero multi-source alerts with this profile. The new rules describe suspicious
traffic behavior. Contributor qualification alone cannot authenticate an attacker's
intent or source identity.

`guarded_replay.py` reuses the original decoder and non-UDP rules.
`live_capture.py` dispatches profiles containing `udp_guard` through the new path.
Live events retain original packet references, capture identity, severity context,
and the existing acknowledgement and resolution workflow. The original frozen
replay and configuration continue to reproduce the earlier external baseline.

## Selection and verification

Calibration used the longest recording from each of 29 independently named IoT
Sentinel MAC groups, selected from pre-existing capture metadata. A deterministic
group allocation supplied 21 development groups and eight validation groups.
Every selected cached PCAP matched the original manifest's SHA-256. The largest
development source and target rate was 30 packets per second. Rate floors were
the larger of 125% of that development maximum and engineering floors of
250/500. Consequently the engineering floors determined this profile. The
50-packet contributor floor, 5% share and three-second duration are explicit
design choices. The selected configuration and inference-source hashes were
written before opening the validation results and rescoring CICIoMT2024.

All eight validation setup recordings returned zero UDP alerts. These are
existing recordings previously evaluated with the original rules, allocated
separately for this revision's calibration. They do not establish fresh external
attack performance. A final housekeeping change closed SQLite connections
explicitly, followed by repeating calibration and regression scoring with the
same parameter values and final source hashes.

The Module 5 suite passed 39 tests. Four newly generated classic PCAPs exercised
normal traffic, a single-second burst, a sustained single-source flood plus an
incidental sender, and a sustained distributed flood plus an incidental sender.
Each contained shuffled timestamps and an exact duplicate. For each capture,
in-memory and disk-backed revised decisions agreed on measurements and original
supporting frames. The live ingestion function stored the matching events and
repeated polling introduced zero duplicates. These are software verification
captures generated offline, with no traffic transmitted onto a network.

## Operational scope

The profile is explicitly selectable with `--config`. The original controlled
GNS3 UDP demonstrations send 25 packets per second for five seconds. They fall
below the revised profile's 250-packet floor. Their existing demonstration
profile remains the default. Applying the revised profile to those scenarios
will suppress them. A low-volume clinical service needs its own calibrated
expectations before using this profile in a live evaluation.

Shorter, low-rate or highly distributed floods whose individual sources supply
less than the configured share may be missed. Sustained legitimate traffic can
still cross the gates, as the remaining benign alert demonstrates. Fresh real
attack recordings and new GNS3 runtime latency measurements remain pending.
Running the three inspected CICIoMT files again cannot establish a new untouched
holdout. The revised implementation performs alert generation. It does not enact
containment.

## Artifacts and reproduction

The compact results and frozen profile are in `results/udp-guard-comparison.json`,
`results/udp-guard-profile.json`, and `results/udp-guard-freeze.json`. Detailed
reports and frame selectors are under `runs/udp-guard-20261207-final/`. Selectors
refer to the original read-only evidence databases in `runs/ciciomt-udp-reviewed/`
and bind to the original capture hashes. PCAPs and large evidence databases stay
under ignored run directories.

Run from the repository root in PowerShell, using fresh output paths.

```powershell
$env:PYTHONPATH='.;Module 5'
$py='.\.venv\Scripts\python.exe'
& $py 'Module 5/udp_guard_study.py' calibrate --out runs/udp-guard-reproduction
foreach ($name in 'Benign_test','TCP_IP-DoS-UDP_test','TCP_IP-DDoS-UDP1_test') {
    & $py 'Module 5/udp_guard_study.py' score `
      --database "runs/ciciomt-udp-reviewed/$name.sqlite" `
      --profile runs/udp-guard-reproduction/profile.json `
      --output "runs/udp-guard-reproduction/$name.json"
    if ($LASTEXITCODE) { throw "Scoring failed for $name" }
}
& $py 'Module 5/verify_udp_guard.py' `
  --profile runs/udp-guard-reproduction/profile.json `
  --out runs/udp-guard-reproduction/fresh-captures
& $py -m unittest discover -s 'Module 5' -v
```

For a new live capture invocation, select
`--config 'Module 5/results/udp-guard-profile.json'`. `live_demo.py` and
`connected_demo.py` accept the same optional flag. For a small offline capture,
use `guarded_replay.py` with `--config`, `--segment`, and `--tshark`. Larger
regressions use the validated read-only, disk-backed bins from the original
external adapter.
