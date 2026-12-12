# Fresh GNS3 rate-response and clinical continuity study

The frozen UDP guard detected single-source and two-source bursts at requested
rates of 300 and 600 packets per second per sender. It missed the 25 and 100
packet-per-second cases. Successful HL7 acknowledgements and DICOM storage
exchanges continued during all eight burst cases. The normal recording contained
zero alerts across 62.32 seconds of captured traffic.

| Requested PPS per sender | Single-source detected / packet-clock delay | Two-source detected / packet-clock delay |
|---|---|---|
| 25 | Missed | Missed |
| 100 | Missed | Missed |
| 300 | Yes / 3.625 s | Yes / 3.250 s |
| 600 | Yes / 3.227 s | Yes / 3.105 s |

All four detected cases also reached live ingestion's event store during the
recording. The polling observer checks the same live-capture path used by Module
5. HTTP dashboard delivery latency was unmeasured. Packet-clock delay starts at
the first original packet containing the independently generated run ID and ends
at the detector event timestamp. This avoids comparing Windows and VM clocks.

## Recording design

One new isolated GNS3 project contained a primary sender/clinical client,
secondary sender and receiver on a three-node LAN using iomt-hospital:2. The
primary continuously initiated a synthetic HL7 observation and a small CT DICOM
C-STORE exchange about once per second. The receiver returned matching HL7 AA
acknowledgements and successful storage responses. No external network or NAT
link was attached to the experiment's traffic network.

The plan and profile digest were saved before starting traffic. After a roughly
one-minute normal control, each single-source and two-source rate received a
separate capture with eight seconds of scheduled UDP sending and quiet leading
and trailing observation. The senders bound only the test LAN addresses and
targeted the local receiver on UDP/19000. Receiver-link capture supplies both
clinical and UDP evidence. Requested rate and measured packet counts remain
separate because scheduling can reduce achieved rate. Every case's captured UDP
run count matched the sender receipts exactly, including the higher-rate cases.

The profile SHA-256 remained
`12e35fe78cbfb4c4bf9b9df48d975cbc38f4c9f4ddf917ca90528c3f425f58d2`.
It retained 250 PPS per source, 500 PPS for distributed contributors, a 50 PPS
and 5% minimum per contributor, and three consecutive seconds of persistence.
The experiment changed traffic rate without adjusting detector parameters.

## Clinical continuity

The normal capture contains 59 packet-corroborated HL7 exchanges and 59
packet-corroborated successful DICOM transfers. Each burst recording contains
17 of each protocol across its full observation interval. Seven or eight
successful exchanges of each protocol completed during every UDP sending
interval. Across the complete study, 195 acknowledged HL7 exchanges and 195
successful DICOM transfers are retained with capture identities and original
packet references. Completed worker-side clinical receipts record zero failed
exchanges. Boundary timing can make receipt and capture totals differ.

The captures use synthetic values and very small images. Successful completion
under these bounded loads supports a controlled demonstration. Clinical latency,
large image-transfer performance and operational safety require separate
measurements. The one-minute normal control cannot establish a deployment-wide
false-alert rate. These nine recordings share one three-node capture group.

## Demonstration decision

### Open the panel dashboard

From the repository root on the presentation machine, run the offline demo with the original completed GNS3 study under `runs/udp-guard-gns3-20261207-02/`.

```powershell
$env:PYTHONPATH = '.;Module 4;Module 5'
& '.\.venv\Scripts\python.exe' 'Module 5/udp_guard_demo.py'
```

When the terminal prints the verified URL, open [Module 5 evaluation](http://127.0.0.1:8815/#evaluation). Each launch reprocesses the normal and two 300 PPS captures with the tested profile. It checks their hashes, compares the new events with the original study and decodes the clinical exchanges before serving the dashboard. Alert review actions apply to this temporary demo session.

1. Show the active profile and normal medical traffic. The clinical capture contains 59 HL7 acknowledgements and 59 successful CT DICOM stores in 62.32 seconds. Show HL7 frames 4 and 6 and DICOM frames 19 and 23 in the linked capture.
2. Open the single-source 300 PPS alert. Select **Inspect supporting packets** from the case card to see the original sender, ports and frame 978. Return to the evaluation and open the two-source case. Frames 1507 and 1508 identify the two contributors. Both cases link to their own original capture.
3. Show the external comparison. The original profile opened 34 grouped alerts on the reviewed benign file. The guard opened one over the same 3.946 hours. Expand **Settings used for each result** for the profile digests.
4. Show the GNS3 rate table. At 300 PPS per sender the packet-clock delays were 3.625 seconds (single) and 3.250 seconds (two-source). The 3.10–3.63 second range includes the detected 600 PPS cases. Both modes missed 25 and 100 PPS.

Use the frozen guard profile for the revised higher-rate UDP demonstration at
300 or 600 PPS per sender, presenting the 25/100 PPS misses alongside the
positive results. This provides a measured operating range and clinical
continuity evidence. The original fixed 25 PPS six-scenario demonstration uses
its earlier development profile. A low-volume clinical service requires a
separately calibrated service-specific profile before the revised high-rate
guard can replace that behavior. The external CICIoMT comparison still contains
one benign false alert.

## Infrastructure retry and retained evidence

The first attempt completed its normal and four single-source recordings before
the GNS3 HTTP console truncated a growing management reply during the two-source
test. Its incomplete results remain in `runs/udp-guard-gns3-20261207-01/`.
Management status now returns a bounded snapshot and clinical receipts are
retrieved in pages of 20. A complete second study ran with the identical detector
configuration. The scorecard uses all nine recordings from that completed run.
Both isolated projects were verified closed after cleanup. The existing hospital
project was outside this experiment.

The compact scorecard is `results/udp-guard-gns3-scorecard.json`. Full case
receipts, packet references, clinical examples, replay reports and live-event
stores are retained under `runs/udp-guard-gns3-20261207-02/`. Each case's `spool/`
directory contains its original recording. Files under `runs/` remain outside Git.

## Reproduce

From the repository root in PowerShell, use a fresh output directory. The GNS3
server and the existing iomt-hospital:2 image must be available. The runner
creates its own project, saves a precollection plan, and closes that project
after the experiment.

```powershell
$env:PYTHONPATH='.;Module 3;Module 4;Module 5'
$py='.\.venv\Scripts\python.exe'
& $py 'Module 5/gns3_udp_guard_study.py' --out runs/udp-guard-gns3-reproduction
if ($LASTEXITCODE) { throw 'Inspect retained results before retrying' }
& $py 'Module 5/gns3_udp_guard_study.py' --summarize --out runs/udp-guard-gns3-reproduction
```

The worker management API is restricted to fixed clinical controls and bounded
UDP sends on the isolated LAN, protected by a per-run management token. Detailed
results identify the generated worker source and frozen detector profile.
