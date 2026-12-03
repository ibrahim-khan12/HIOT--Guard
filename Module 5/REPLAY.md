# Module 5 development replay

The [blueprint](IMPLEMENTATION_PLAN.md) defines the seven detection objectives. The six core rules run offline against one completed classic PCAP and one observed segment per invocation. SMB has a separate 30-second extractor, development pilot and training entry point. The dashboard currently displays offline replays.

## Observation and decision contracts

Each replay uses the SHA-256 of the uncompressed capture and original frame numbers. PCAP records must parse completely. Exact complete packet records including timestamps are deduplicated within the recording. Observations are ordered by timestamp then frame within each VLAN. Recorded frame truncation excludes that packet. TCP sequence-loss indications or truncation exclude the affected TCP stream from handshake and MQTT analysis. Capture-drop counts are unknown. Traffic missing outside the selected capture point can affect any decision.

| Rule | Observation, key and decision |
|---|---|
| Reconnaissance | First observed connection outcome per source and distinct destination IP/port within the recording and VLAN. A complete handshake counts as success, a reverse reset before completion as refusal. A pending attempt may count as timeout only on an explicitly verified bidirectional capture with sufficient trailing time. Update a log likelihood ratio using the two configured failure probabilities. Floor at zero and reset after crossing the upper threshold. This is a service-level TRW adaptation. |
| Communication policy | Compare outbound TCP SYNs and UDP datagrams with the configured source endpoint's explicit destination, protocol and port list for the segment/VLAN. Missing source policies are unevaluated. The example applies the existing hospital pump-to-EHR TCP/2575 rule to the untagged hospital segment. |
| Single-source UDP | Count datagrams by source and target in complete UTC seconds. Update the specified one-sided CUSUM. |
| Multi-source UDP | Count at the target. Require two distinct sources in the triggering second and preserve their addresses. |
| MQTT | Count every decoded PUBLISH occurrence on reassembled TCP, grouped by client and broker address. Encrypted or undecoded MQTT provides no message count. |
| ARP conflict | Compare nonzero sender-IP claims in requests and replies by segment/VLAN. Alert on a different sender MAC within the configured interval, except for an explicitly approved old-to-new MAC change. |
| SMB | The existing extractor produces three raw measurements per second. Clean windows join to labels for training and evaluation by digest, stream, index and time. Transition windows are excluded. Independent sessions and feature compatibility with the published model remain outstanding. |

CUSUM bins use the blueprint recurrence. Elapsed empty seconds reduce the accumulated score by baseline plus tolerance per second. A truncated second breaks accumulation. Only seconds wholly covered by the recording's observed interval are scored. Rate and sequential settings in development.json are examples for development. The policy operates independently of Module 4. Optional matching Module 4 endpoint handoffs supply category, score when available, assessment state and reason alongside each event.

The alert store groups by recording, method/configuration, VLAN, type, source and target with at most 60 seconds between consecutive events. It retains each event, packet references, measurements and the original configuration. The initial severity mapping prioritizes policy and ARP reviews. Asset-specific severity, calibrated thresholds, independent metrics and live ingestion remain open.

## Reproduce from the repository root in PowerShell

Use Python with the repository root and Module 5 on its import path. The following uses the existing pump recording. The replay does not contact GNS3.

```powershell
$env:PYTHONPATH='.;Module 5'
$py='C:\Users\Ibrahim Khan\AppData\Local\Programs\Python\Python313\python.exe'
$env:TSHARK='C:\Program Files\Wireshark\tshark.exe'
& $py 'Module 5/replay.py' runs/20260928-190548/pump.pcap --segment hospital --config 'Module 5/development.json' --tshark $env:TSHARK | Set-Content -Encoding utf8 runs/module5-pump-replay.json
if ($LASTEXITCODE) { throw 'Replay failed' }
& $py 'Module 5/dashboard.py' --database runs/module5-offline.sqlite --import-report runs/module5-pump-replay.json --serve
```

Open http://127.0.0.1:8765 and select Alerts. The saved pump capture has 235 frames. Eight outbound attempts to PACS TCP/11112 group into one alert. Open its first event and inspect frame 77 in the original recording. The acknowledgement and resolution controls persist in the selected local database. Resolution requires a reason.

For the SMB baseline, install the project's scikit-learn dependency and run `python "Module 5/train_smb.py" manifest.csv recording-root` after independently allocating recordings. Each recording ID names its folder under recording-root. The tool validates the split manifest, selects among three tree depths by validation window F1 (ties favor shallower trees), and reports positive counts separately for backups, bulk copy and the remaining scenarios. It skips all final-test folders. The current pilot alone cannot supply the partitions.

## Scoring and the November development rehearsal

The archived session `20261113-003614-scenarios-1794512174756495900` contains three completed episodes per core detector. All links belong to one run group. The replay engine sees only the capture, segment and development configuration. After replay, review_rehearsal.py reads the independent scenario controller times and packet corroboration. The expected ARP endpoint is the claimed IP. Reconnaissance may target either named service host.

On core-replay-3, all 18 episodes matched a grouped alert on the reviewed link. The initial replay missed two later reconnaissance episodes and also counted broker-to-subscriber forwards. Development settings now count MQTT PUBLISH toward configured broker ports and restart a source's reconnaissance state after 60 seconds without a newly counted destination service. These choices used this rehearsal. Three additional single-source UDP alert openings outside the reviewed single-source periods remained unscored. The review labeled no benign hours. Offline delay measures packet-clock time from episode onset to alert opening. Live delivery latency remains unmeasured.

To reproduce the offline demonstration, use the Python path and TShark variables above:

```powershell
$folder='runs/module5-archived-development'
& $py 'Module 5/review_rehearsal.py' runs/20261113-003614-scenarios-1794512174756495900 runs/scenario-verified-20261113 $folder 'Module 5/development.json' --tshark $env:TSHARK
& $py 'Module 5/dashboard.py' --database "$folder/alerts.sqlite" --import-report "$folder/workstation.replay.json" --import-report "$folder/arp_observer.replay.json" --import-report "$folder/pump.replay.json" --import-report "$folder/scenario_service.replay.json" --evaluation "$folder/evaluation.json" --serve
```

For independent scoring, each recording ID in the split CSV names a directory containing replay.json and review.json. The review has schema hiot.reviewed-intervals.v1, capture_sha256, segment, and intervals. Each interval specifies detector, start and end epoch seconds, and state (episode, benign or insufficient). An episode also supplies source, target (or targets), and vlan. A reviewed insufficient period may declare expected_episode=true. Labels must cover the intended link and relate to the detector being scored. Benign periods require independent confirmation. Record the configuration digest and method version before opening the test set.

```
python "Module 5/evaluate_core.py" manifest.csv recording-root --split test --config-sha256 FROZEN_DIGEST --method-version core-replay-3
```

The scorer uses the dashboard grouping code and scores alert openings within half-open intervals. It matches the first correctly attributed alert to each episode, counts additional openings or wrong endpoints as false alerts, and counts uncovered expected episodes in reviewed good periods as misses. Unreviewed time and insufficient intervals contribute neither hits nor benign exposure. Counts for exclusions and unscored alerts are reported alongside metrics. A denominator of zero produces null. All six core detectors have a scorer; SMB evaluation remains separate.
