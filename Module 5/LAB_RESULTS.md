# Module 5 laboratory evaluation

## Live registry integration — 4 December 2026

The [registry integration verification](REGISTRY_INTEGRATION_RESULTS.md) passed a fresh original six-scenario session with the registry wired into the actual live Module 3 inventory. Fourteen hospital address records matched before and after attacks, other addresses stayed unregistered, and all twelve clinical checks passed. Same-capture controls with no registry and deliberately conflicting registry metadata produced identical classification outputs. This supersedes the missing-registry finding in the earlier 4 December recheck, while preserving its historical evidence.

## Original six-scenario runtime verification — 3 December 2026

All six original Module 1 scenarios now passed in each of two fresh hospital recording sessions through Modules 2–5. Both Module 1 and Module 2 packet cross-checks passed for all twelve executions. All involved endpoints had current, capture-matched Module 3/4 context, and all twelve clinical service checks passed after each session. Device categories remained unknown where workflow evidence was insufficient.

The [runtime report](RUNTIME_SIX_RESULTS.md) records the successful processing configuration, alert delivery measurements, packet evidence checks, retained failed attempt and stream shutdown fix. The [numerical proof](results/original-six-live.json) preserves both sessions. This closes the previously pending fresh runtime test of the original six scenarios; it does not establish reliable encrypted-SMB detection or complete IoT-DIAD evaluation.

## Independent encrypted SMB recordings — 2 December 2026

The [independent results](results/encrypted-independent.json) preserve the precollection model hashes, initial test allocation, capture-quality retry amendment, per-recording results and window decisions. The original tree and the summary tree used their existing training and validation recordings. These new sessions were reserved for testing.

Three sessions varied dummy-file sizes and pacing. Each ran document access, bulk copy, backup, batch rename and simulated modification for one minute apiece, in an independently seeded order over one encrypted SMB connection. The compact profile used 1–4 KiB files, the medium profile used 4–16 KiB files, and the demanding profile used 16–64 KiB files. A fresh demanding retry was allocated after its first capture failed the existing clock check. The initial allocation is preserved alongside the amendment.

| Recording | Clean windows | Excluded complete windows | Modification outcome | False positive benign windows |
|---|---:|---:|---|---:|
| compact-01 | 5 | 0 | Missed by both models | 0 of 4 |
| medium-01 | 5 | 0 | Missed by both models | 0 of 4 |
| demanding-01 | 0 | 10 | Excluded | Unmeasured |
| demanding-retry-01 | 0 | 10 | Excluded | Unmeasured |

Both demanding captures completed all workloads and verified encrypted SMB traffic. Their maximum backward timestamp steps were 14.451 ms and 6.011 ms. Both failed the existing optional 5 ms clock-equivalence check. Their feature windows remain excluded. The medium capture passed that proof with a 1.466 ms maximum inversion. Sequence, truncation and window checks continued to apply.

Across the two admissible sessions, both models recorded zero hits, two missed clean modification windows and eight true negative benign windows. Each model's recall and F1 were 0.00. Precision was undefined because neither model predicted a positive clean window. The eight benign windows supply 240 seconds of reviewed benign exposure. There were zero observed false positive windows and zero grouped benign alert openings during that exposure. The resulting observed rate is zero per reviewed benign hour over four minutes. These measurements provide no reliable low-false-alarm claim for longer or more varied deployments.

The report separately counts positive windows and alert openings using the dashboard's existing 60-second grouping. Openings whose contributing windows cross scenario transitions are unscored. Ten transition windows were outside clean-window scoring, and twenty complete windows were excluded by capture health. No detection delay is available because neither admissible modification episode was detected.

These are independent simulated sessions on one lab client and server. Encrypted SMB discrimination remains experimental. The new observations demonstrate missed simulated modification and a capture-quality limitation during the demanding workloads.

The updated dashboard is available at http://127.0.0.1:8800/#evaluation while its local server is running. Its evidence package is runs/module5-encrypted-panel-20261202. The standalone RESULTS.md in that folder explains the exposure and alert-opening definitions.

To reproduce the measurement on retained completed recordings, use the existing evaluation folder. A new folder creates a fresh precollection allocation.

```powershell
$env:PYTHONPATH='.;Module 5'
& ./.venv/Scripts/python.exe 'Module 5/encrypted_evaluation.py' runs/module5-encrypted-independent-20261202
& ./.venv/Scripts/python.exe 'Module 5/package_encrypted.py' runs/module5-encrypted-independent-20261202 runs/module5-encrypted-panel-reproduced
```

## Follow-up evaluation — 2 December 2026

The saved follow-up results are in [results/followup.json](results/followup.json). The original results below remain the historical baseline.

All six core rules have now produced alerts through the connected processing path. The hospital pump policy proof is joined by fresh isolated controls for unavailable services, single-source UDP, two-source UDP, MQTT publishing and a legitimate IP handover. The five additional controls exercised the deployed Zeek/TShark sensor, inventory synchronization, current classification assessment, alert API and checksum-verified packet download. The classifier may return an unknown device category on these short observations. That result retains its current capture provenance.

The first handover attempt missed the original owner's ARP claim because the neighbor cache was already populated. A fresh repeated run flushed the fixture's neighbor caches and recorded both owners. The failed attempt remains retained. These controls demonstrate behavior rules through the live integration. Each alert's intent still requires review.

The frozen rules also processed the complete local IoT Sentinel archive. Its 550 recordings represent 29 observed device MAC groups and 10.4755 summed capture-hours. Ten grouped UDP alerts arose in eight device setup captures, an observed rate of 0.9546 per capture-hour. Exposure sums recording durations and related sessions repeat. This covers consumer-device setup traffic. The hospital communication policy has no configured sources in that dataset. [Publisher paper](https://arxiv.org/abs/1611.04880)

The signed SMB branch now corroborates completed reads followed by successful writes to the same path within the same session, share and admitted 30-second window. It requires three distinct files. Copies and backups to different paths remain distinguishable in this workload. Unsigned asynchronous STATUS_PENDING replies wait for their later signed final responses. Encrypted traffic uses the frozen packet-volume tree. A regression test exercises successful, failed and cross-share I/O.

The first two compact clinical sessions each completed five scenarios with concurrent Module 1 HL7 acknowledgments and DICOM exchanges on the same capture link. Both supplied five clean windows and five transition windows. The volume tree missed modification in both. Signed operation corroboration recovered the signed modification with zero false positives among its four clean benign windows. Those recordings informed the pending-reply fix and serve as development evidence. A subsequent fresh signed session exercises live delivery and remains separately identified in the dashboard.

The fresh signed session clinical-signed-03 detected its one clean modification window and produced zero positive decisions in its four clean benign windows. All five phases had successful HL7 and DICOM receipts corroborated by packet observations. Two SMB event windows reached the API. The clean modification event retained 32 supporting frames, a matching capture hash and current Module 4 assessments for both endpoints. It arrived during the workload, between 70.10 and 73.29 seconds after modification onset. This interval uses controller receipt bounds around the first workload-state observation. Packet-clock delay to the clean window's end was 59.21 seconds. The 30-second stride, boundary placement and processing contribute to the delay.

On the larger signed transfer-01 recording, the volume tree flagged modification plus two benign windows. Signed operation corroboration detected modification and eliminated those two false positive decisions. All three method scores, including the unchanged baseline and the summary-tree comparison, are retained per recording.

A time-shift-invariant summary-tree comparison used only the original training and validation split. Its validation F1 remained 0.50. The original encrypted test capture and original frozen tree remain preserved. Larger encrypted transfer attempts failed the existing timestamp equivalence check and have zero scored windows. These exclusions contribute no detection-accuracy claims.

CIC IoT-DIAD remains pending acquisition. Its official download destination requires a registration form and returned a server error during this check. The published CSV feature tables do not supply all packet evidence required by the current rules. The UDP rules need ordered complete one-second counts, reconnaissance needs connection outcomes, and SMB needs sequence continuity and complete windows. A compatible PCAP release or a verified equivalent mapping is still required. [Dataset description](https://www.unb.ca/cic/datasets/iot-diad-2024.html), [publisher download](https://cicresearch.ca/IOTDataset/CIC-IoT-IDAD-Dataset-2024/)

The six-rule live integration and external setup evaluation are completed follow-up deliverables. Encrypted SMB discrimination and real ransomware validation remain open research work.

To assemble and serve the follow-up evidence, after transfer scoring has completed, use a new output folder.

```powershell
$env:PYTHONPATH='.;Module 5'
& ./.venv/Scripts/python.exe 'Module 5/panel_study.py' runs/module5-panel-results
& ./.venv/Scripts/python.exe 'Module 5/dashboard.py' --serve --port 8799 --database runs/module5-panel-results/alerts.sqlite --evaluation runs/module5-panel-results/evaluation.json --evidence runs/module5-panel-results/evidence
```

Open http://127.0.0.1:8799/#evaluation and select an alert to inspect its current device assessment and packet download.

## Original evaluation — 1 December 2026

The six core rules ran with their settings frozen before the fresh tests. The separate SMB decision tree ran on ordinary file operations and controlled edits of dummy files. The saved [scorecard](results/scorecard.json) and [training artifact](results/smb-training.json) contain the numerical results and the decision tree.

## Core rules

Each fresh recording had one labeled behavior episode. Over reviewed intervals, each rule recorded one true positive, zero misses and zero false positives (per-rule precision, recall and F1 each 1.00 for this small test). The two single-source UDP alerts during other intervals remain unscored. Replay delay uses each detector's specified onset and the alert-opening packet clock.

| Rule | Fresh behavior exercised | Delay |
|---|---|---:|
| Reconnaissance | Failed connections to four local socket addresses reserved by the test | 2.002 s |
| Policy | GNS3 pump initiated an unapproved PACS connection | 0.000 s |
| UDP | Single loopback telemetry source exceeded the configured baseline | 1.715 s |
| Multi-source UDP | Two loopback telemetry sources contributed together | 1.813 s |
| MQTT | Decoded PUBLISH messages toward the local test receiver | 1.020 s |
| ARP | A replacement node legitimately took over an address on an isolated Ethernet LAN | 0.000 s |

The two zero delays refer to the first qualifying packet and the event attributed to that same packet. Wall-clock delivery was measured separately. Local socket failures and an address handover demonstrate the potential for benign operations to trigger security review. These tests establish detection of the specified network behaviors. All nine corroborated episodes in a separate archived hospital scenario session also matched; two other alert openings were outside its reviewed intervals.

The normal clinical controls produced zero grouped alerts in 60.24 seconds of new pump traffic with acknowledged HL7 messages and zero in a separate 906.72-second archived pump interval. That gives an observed rate of zero alerts per benign hour in each interval. The combined observed time is about 16 minutes. Each interval is counted once regardless of how many rules inspected it. Longer and more varied normal traffic is needed for a hospital-wide false-alarm estimate.

## SMB decision tree

Four independent encrypted SMB sessions used seeded scenario order, file sizes and pacing. Two were allocated to training, one to validation, one to testing. Strict clock-order checks excluded all four. An optional check allowed bounded clock inversions only when timestamp order preserved burst membership, stream endpoints and per-second positions; sequence continuity and other existing exclusions still applied. This admitted sessions 01, 03 and 04. Session 02 remained excluded. Strict and checked window files are preserved separately.

The resulting development data were five clean training windows and five clean validation windows. Depths 1–3 tied on validation F1 (0.50); the shallower tree was selected. In the pilot holdout, one clean window existed for each scenario. The tree flagged both simulated modification and backup, and correctly left bulk copy, ordinary document access and batch rename unflagged. Window-level precision was 0.50, recall 1.00, F1 0.67. Five transition windows were outside clean-window scoring. The dashboard can show events from such windows because the detector runs without scenario labels. Packet timestamps identify window ends; live SMB detection latency has not been established.

The holdout result is evidence for this encrypted lab workload only. Real ransomware performance, the published model's packet-to-row transform, independent family testing, signed-SMB transfer, and concurrent SMB plus clinical traffic on the same monitored link remain unverified. Two further sessions were allocated for a transport check. Server package installation timed out during setup before either recording started. No transfer metrics are reported.

## Live demonstration

A Module 2 capture spool fed the alert store while a GNS3 pump sent approved HL7 traffic, then connected to PACS. Severity increased from high to critical because the lab registry identifies the pump as critical. The registry and classifier have separate roles. The device category remained unassessed.

On the first run the API exposed the alert 1.40 seconds after scenario onset (frame 377). In a repeat observed from Chrome, the API showed it at 1.43 seconds and the browser showed it at 2.81 seconds (frame 385). The packet download checksum matched the alert. Host time measured onset and delivery; the VM's packet clock has a different offset. The live observer reads complete PCAP records and pins digest-named evidence. It treats rotations as separate segments, so connections and windows spanning a rotation may be missed. Replay of the other six detectors and the live pump path are separately evidenced.

## Present or reproduce

From the repository root, use the existing environment and evidence package:

```powershell
$env:PYTHONPATH='.;Module 5'
$env:TSHARK='C:\Program Files\Wireshark\tshark.exe'
$py='.\.venv\Scripts\python.exe'
$root='runs/module5-independent'
& $py 'Module 5/dashboard.py' --serve --port 8785 --database "$root/dashboard/alerts.sqlite" --evaluation "$root/dashboard/evaluation.json" --evidence "$root/dashboard/evidence"
```

Open http://127.0.0.1:8785/#evaluation. Show the fresh and archived results. In Alerts select **Unexpected device communication**, expand the first event, and download the packet evidence. Frame 385 shows the outbound connection. Then open an SMB alert to inspect the tree's measured value and threshold. The evaluation tab identifies the false backup prediction.

To recompute the core scorecard, SMB holdout, and review database:

```powershell
& $py 'Module 5/acceptance.py' $root --tshark $env:TSHARK
& $py 'Module 5/smb_detector.py' "$root/training.json" --manifest "$root/smb-splits.csv" --recordings "$root/smb"
& $py 'Module 5/package_study.py' $root runs/module5-gns3-pilot --smb-score "$root/smb-test.json" --publish-lab-results 'Module 5/results'
```

For a new live pump demonstration, run the following with an unused folder name and port. The runner requires the existing hospital project to be closed, starts the four required nodes, retains the evidence and restores the project's closed state. Open the indicated port during the run to watch the alert arrive.

```powershell
& $py 'Module 5/live_demo.py' runs/gns3-hospital-v2-manifest.json "$root/new-demo" --tshark $env:TSHARK --port 8777
```

For other monitoring sessions, start live_capture.py on a growing classic PCAP or one Module 2 source spool directory, and point dashboard.py at the same local database and evidence directory with --follow. The live reader supports the frozen SMB model via --smb-server and --smb-training-report. An SMB stream needs a complete window in one segment; a spool configured for 30-second rotations is unsuitable for reliable 30-second SMB coverage.
