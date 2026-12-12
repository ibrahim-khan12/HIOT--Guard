# HIoT-Guard evaluation demonstration
Prepared 9 December 2026 for the 10 December evaluation.

## 1. Access and responsibilities

Presenter URL on the host computer: http://127.0.0.1:8935/

Team viewing URL: https://a670ed34dc3110.app.lhr.life

The teammate signs in with the username and password supplied separately. The shared URL provides viewing and evidence downloads. The presenter runs the lab and reviews alerts locally. Keep the host awake, connected to the Internet, and running the console, viewing gateway and tunnel. A temporary tunnel gets a different hostname after restart. On another computer, 127.0.0.1 refers to that computer.

The demo follows these responsibilities.

| Module | Responsibility |
| --- | --- |
| 1 | Hospital testbed, clinical workloads and controlled scenarios |
| 2 | Passive collection, protocol parsing, connection records and packet evidence |
| 3 | Endpoint discovery, inventory and configured registry associations |
| 4 | Medical-device category assessment from supported clinical evidence |
| 5 | Behaviour detectors, grouped alerts and experimental SMB analysis |

Allow 15–20 minutes for the panel demonstration. Allow additional preparation time for a new recording or the full six-scenario runner.

## 2. Start the host before the panel arrives

1. Power on the existing GNS3 VM in VMware using `D:\FYP\GNS3 VM\GNS3 VM.vmx`.
2. Confirm the verified hospital project is reachable through the console's GNS3 topology page. Its last configured management address is `http://192.168.209.142`. A changed VM address needs host-side configuration recovery.
3. Open PowerShell and start the console if it is not already running.

```powershell
Set-Location 'D:\FYP\iomt-live'
.\.venv\Scripts\python.exe -m panel_console
```

4. Open the presenter URL. Select **Live hospital testbed**, then **Hospital testbed**.
5. If the lab is idle, choose **Start normal clinical traffic** once. Startup requires the dedicated hospital project to be closed and the rehearsal ports free. If an active session is already running, inspect it.
6. Wait for the passive capture and the 120-second clinical evidence window. Total preparation can take several minutes.
7. Confirm Module 1 is reachable, Module 2 capture is running, Module 3 inventory is reachable, Module 4 has current assessments, and Module 5 has an active verified profile.
8. Check that packet counters increase. API availability alone is insufficient to establish fresh traffic.
9. Open Wireshark. Leave three tabs available for an HL7 capture, a DICOM capture and an alert capture.

The console's practice mode removes the former ten-minute idle timeout. Use **End practice session** to release the lab. If a module becomes unavailable, inspect service readiness and the session log. Saved recordings remain selectable.

Prerequisites include the existing Python environment, TShark at `C:\Program Files\Wireshark\tshark.exe`, the original controller checkout at `D:\FYP\module1-live-test`, the local sensor manifest and the fitted Module 4 artifact. These are local dependencies.

## 3. Show normal GNS3 hospital traffic

1. Keep **Live hospital testbed** selected.
2. In Hospital testbed show captured frames, observed medical devices and healthy capture streams.
3. Show the packet activity chart and its protocol legend.
4. Show the medical generators, then HL7 and DICOM counters and service receipts.
5. Show the topology's staff, medical and services segments. Explain that cross-subnet traffic traverses the gateway and endpoint links capture local paths.
6. State whether the topology is live or a configured reference.

| Endpoint | Address / service |
| --- | --- |
| Nurses workstation | 10.77.10.10 |
| Pump | 10.77.20.20 |
| CT modality | 10.77.20.30 |
| PACS | 10.77.30.30 TCP/11112 |
| EHR | 10.77.30.40 TCP/2575 |
| Scenario sender A | 10.77.90.11 |
| Scenario sender B | 10.77.90.12 |
| Scenario UDP/MQTT service | 10.77.90.20 UDP/19000 and TCP/1883 |
| ARP observer | 10.77.90.30 |

Suggested explanation: “The testbed generates synthetic clinical traffic. The pump sends measurements to the EHR and imaging emulators send studies to PACS.”

## 4. Module 2 and successful clinical packets

1. Open **Passive monitoring → Connections**.
2. Select the current scope when several scopes are available.
3. Find the pump and show the source, destination, transport and service.
4. Open **Communication summary**, then capture and sensor health.
5. Return to Hospital testbed and choose **Inspect normal clinical exchanges** once its normal snapshot is available.
6. Open an HL7 exchange and note its capture identity and request/reply frames.
7. Download the original PCAP. In Wireshark choose **File → Open**.
8. Filter with the frame numbers displayed in that recording.

```wireshark
frame.number == 9 || frame.number == 11
```

The example above belongs to the verified `clinical-0484e925bf404484b6d769b8aa8aaf0e` recording. Frame 9 contains ORU (R01); frame 11 contains its ACK. Right-click the request and choose **Follow → TCP Stream**. Show the clinical measurement and `MSA|AA|` acceptance. A fresh recording will have its own frame references.

9. Open the DICOM exchange and download its separate capture.
10. Show its C-STORE-RQ and matching C-STORE-RSP with Success. In the same verified recording these are frames 17 and 21.
11. Explain that successful clinical exchanges and false-alert measurements have different evidence requirements.

Useful clinical filters:

```wireshark
ip.addr == 10.77.20.20 && tcp.port == 2575
```

```wireshark
ip.addr == 10.77.20.30 && tcp.port == 11112
```

If Wireshark does not decode an application on its port, use **Analyze → Decode As** with the relevant protocol where available. TCP Stream remains available for readable HL7 payloads.

## 5. Modules 3 and 4

1. Return to the live selection and open **Asset inventory**.
2. Search for `10.77.20.20` and open the endpoint.
3. Show observed protocols and communication peers.
4. Show configured registry identity separately. Its lab name comes from operator configuration.
5. Open **Device classification**, either in the sidebar or the module tabs.
6. In **Live clinical assessments**, show the pump's category, state, reason and evidence capture.
7. Use the actual returned category. A supported pump result is `infusion_pump`.
8. Show another medical category and explain any unknown or unavailable result using its reason.
9. The **Labeled evaluation results** panel requires a loaded evaluation report. An absent report does not by itself describe the current live assessment table.

Suggested explanation: “The registry gives configured identity. Module 4 uses supported clinical observations to infer a lab category. Unknown means the available evidence did not support a category.”

An IP address can recur across recordings. Preserve the selected recording, scope and asset identity when navigating.

## 6. Main live Module 1–5 demonstration

1. Return to **Live hospital testbed → Hospital testbed**.
2. Verify the selected project, capture readiness and active detector profile.
3. Explain the pump policy before starting the scenario.
4. Click **Run pump-to-PACS check** once.
5. Wait for controller completion and packet processing.
6. Open **Open pump-to-PACS evidence** when the verified association is available.
7. Show controller completion, both packet corroborations and detector outcome individually.
8. Choose **View alert**.

| Item | Value |
| --- | --- |
| Source | Pump 10.77.20.20 |
| Permitted destination | EHR 10.77.30.40 TCP/2575 |
| Observed destination | PACS 10.77.30.30 TCP/11112 |
| Expected detector | Communication policy |

9. Show why the alert opened, its event time, scope, severity and measurements.
10. Open **Detector settings** and show the stored profile name and digest.
11. Open the pump asset link and show **Assessment attached to this alert**. Read the clinical timestamp and age from that event.
12. Choose **Inspect supporting packets → Download original capture**.
13. Open the file in Wireshark and filter using the alert's frame references.
14. Expand IP and TCP. Show the pump address, PACS address, destination port 11112 and SYN flag.

```wireshark
ip.src == 10.77.20.20 && ip.dst == 10.77.30.30 && tcp.dstport == 11112
```

In the verified `clinical-0484e925bf404484b6d769b8aa8aaf0e` run, the alert uses frame 899 and its historical pump assessment was 48.19 seconds old. Read current values for a new run.

The alert demonstrates an attempted communication outside the enrolled policy. If the outcome says no matching alert or insufficient evidence, show that result and the capture status.

## 7. Present the six original Module 1 scenarios

In **Evaluation → Six-scenario hospital run**, select each scenario, inspect its controller receipt and packet corroboration, then open its alert and supporting PCAP.

This saved study is `module5-registry-recheck-20261205-01`. All six scenarios ran sequentially with normal hospital traffic using `development-example-2`. It contains seven grouped alerts. Different detector rules may open on one scenario.

| Scenario ID | Show | Useful Wireshark display filter |
| --- | --- | --- |
| workstation-recon | Workstation connection attempts and sequential service-outcome evidence | `ip.src == 10.77.10.10 && tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| pump-to-pacs | Observed PACS connection against the EHR policy | `ip.src == 10.77.20.20 && ip.dst == 10.77.30.30 && tcp.dstport == 11112` |
| udp-single | One sender's UDP count/CUSUM crossing and target | `ip.src == 10.77.90.11 && ip.dst == 10.77.90.20 && udp.dstport == 19000` |
| udp-dual | Both contributors, combined destination count and decision | `(ip.src == 10.77.90.11 || ip.src == 10.77.90.12) && ip.dst == 10.77.90.20 && udp.dstport == 19000` |
| mqtt-burst | Decoded PUBLISH activity and MQTT rule measurements | `tcp.port == 1883 && mqtt.msgtype == 3` |
| arp-conflict | Conflicting sender-IP claims with different MACs | `arp && arp.src.proto_ipv4 == 10.77.90.20` |

Use the original PCAP linked by each event. In ARP evidence compare sender MAC fields, frame numbers and timestamps. In MQTT evidence use Decode As if necessary, and show only observations actually decoded.

The original UDP cases used 25 PPS. They used the original profile. The revised guard's higher rate floor missed these rates in the separate rate study.

The recorded study's ECG assessment was unavailable. Bedside monitor and portable X-ray assessments can remain unknown under the evaluated category policy. Explain those findings while showing the successful behaviour detections.

## 8. Run all six scenarios again locally

The integrated console currently offers the live normal workload and pump check. To collect all six together through the established runner, use the following local workflow. Plan this before the panel session because setup and collection take time.

1. End the current practice session and wait for cleanup.
2. Confirm the dedicated hospital project is closed and ports 8890, 8891, 8905 and 8803 are free.
3. In PowerShell, use a new output name on every attempt.

```powershell
Set-Location 'D:\FYP\iomt-live'
$env:PYTHONPATH='.;Module 3;Module 4;Module 5'
$env:TSHARK='C:\Program Files\Wireshark\tshark.exe'
$env:HIOT_SIX_OUT='module5-panel-six-20261210-01'
.\.venv\Scripts\python.exe 'Module 5/runtime_six_classification.py'
```

4. The runner starts the original controller, collector, inventory/classifier and alert observer. It first checks the normal clinical classification gate and then dispatches the six fixed lab scenarios in order.
5. During the run, the full-run Module 5 dashboard is at http://127.0.0.1:8803/ . The original local controller is at http://127.0.0.1:8890/ . The six-scenario dashboard port differs from the console practice observer's 8835.
6. Monitor the terminal. Read actual completion and live detection outcomes.
7. After exit, inspect `runs/module5-panel-six-20261210-01/results.json`, each scenario's `.run.json`, `.module1.json` and `.module2.json`, the alert database and evidence PCAPs.
8. Check `passed`, `errors`, controller completion, `detected_live` and both proof flags. Preserve failed attempts.
9. The runner restores its project and closes its services at completion. Start normal practice again through the console afterward.
10. A new collection is not automatically substituted for the console's previously verified six-scenario scorecard. Identify the new output explicitly when presenting its findings.

These commands invoke existing fixed scenarios in the isolated hospital testbed. Keep the configured lab addresses.

## 9. Separate GNS3 UDP rate study

Open **Evaluation → GNS3 UDP rate study**.

1. Show the frozen `udp-guard-1` profile and its digest.
2. Show the normal case and successful synthetic HL7/DICOM exchanges.
3. Open the single-source 300 PPS result and its alert.
4. Choose **Inspect supporting packets** and open the original capture.
5. Return to the study and repeat for the two-source 300 PPS result.
6. Show the lower-rate misses in the same table.

| PPS per sender | Single-source | Two-source |
| --- | --- | --- |
| 25 | Missed | Missed |
| 100 | Missed | Missed |
| 300 | Detected, 3.625 s | Detected, 3.250 s |
| 600 | Detected, 3.227 s | Detected, 3.105 s |

The 3.10–3.63 second range is packet-clock delay across the detected cases. HTTP/browser delivery latency has a different denominator. The nine captures share one three-node synthetic lab group.

For a reproducible offline packet recheck on the presenter machine:

```powershell
Set-Location 'D:\FYP\iomt-live'
$env:PYTHONPATH='.;Module 4;Module 5'
.\.venv\Scripts\python.exe 'Module 5/udp_guard_demo.py'
```

Open the verified URL printed by the script, normally http://127.0.0.1:8815/#evaluation . It replays the normal and two 300 PPS captures, checks event equivalence and clinical exchanges, and starts a temporary demo dashboard.

## 10. External CICIoMT2024 UDP comparison

Open **Evaluation → External UDP comparison**.

1. Show the three recording names and both profile identities.
2. Show the common reviewed benign exposure.
3. Compare grouped counts by detector and false alerts per hour.
4. Open a revised event and download its original capture where available.
5. Read the event's source set, target, time and supporting frame references.

| Recording | Original grouped alerts | Revised grouped alerts |
| --- | --- | --- |
| Benign_test.pcap | 16 single + 18 multi = 34 | 1 single |
| TCP_IP-DoS-UDP_test.pcap | 2 single + 1 multi = 3 | 2 single |
| TCP_IP-DDoS-UDP1_test.pcap | 10 single + 19 multi = 29 | 8 single + 13 multi = 21 |

The same 14,205 reviewed benign seconds equal 3.9458 hours. False alerts fell from 34 to 1, approximately 8.62 to 0.25 per reviewed hour. Both expected file-level attack behaviours were detected under the revised profile. Allow both rules to fire in the DDoS file.

These are three previously inspected external recordings, used for a retrospective comparison. File labels supply scenario context. Independently established onset is unavailable for external detection-delay reporting. One benign false alert remains.

The originals are expected in `C:\Users\Ibrahim Khan\Downloads\`. The scorecards are in `Module 5/results/`; revised event reports are under `runs/udp-guard-20261207-final/`. Local large captures and databases stay outside Git.

## 11. Suggested 15-minute order and statements

| Time | Presenter action |
| --- | --- |
| 0–2 min | Introduce Modules 1–5 and the hospital topology |
| 2–4 min | Show normal generators, packet graph and clinical receipts |
| 4–6 min | Verify HL7 and successful DICOM request/reply in Wireshark |
| 6–8 min | Show pump inventory, registry association and clinical category |
| 8–11 min | Run the live pump check and follow its verified alert to packets |
| 11–13 min | Show the saved six-scenario results and representative evidence |
| 13–15 min | Show 300 PPS results, lower-rate misses and external comparison |

Use these claims accurately.

- “Controller completion, capture corroboration and detector outcome are checked individually.”
- “This event retains its profile, scope, original frame references and device context.”
- “The pre-scenario zero-alert snapshot is a measured observation from that run.”
- “The revised UDP profile reduced benign openings in this retrospective external comparison, with one remaining.”
- “Encrypted SMB discrimination and real ransomware performance remain unvalidated.”

## 12. Troubleshooting and evidence for a teammate

- Service unavailable: confirm the host console and GNS3 VM are running, then check live readiness. The saved run selector can still open retained evidence.
- Category table empty: use Device classification or the classification tab in Asset inventory. Wait for Live clinical assessments. A missing labeled evaluation report is reported in its own panel.
- Category unknown: show the returned reason and evidence age. Do not derive the category solely from the configured name.
- Scenario button disabled: check the current project, running capture, clinical preparation, frozen profile and whether a scenario was already requested.
- Alert absent: report completed/no matching alert or insufficient evidence according to the actual capture coverage.
- Wireshark frames disagree: confirm the exact capture hash and selected recording. Frame numbers are local to each PCAP.
- Shared link offline: keep the host, viewing gateway and tunnel running. Restarting a temporary tunnel changes its hostname. Send the current link again.
- Remote action disabled: the shared link is for viewing. The presenter uses the local console to start/stop traffic, run scenarios and review alerts.

Keep retained run folders with their databases, clinical prefixes, packet proofs and captures. A teammate who only clones Git will need these local artifacts to reproduce saved evidence.

Compact reference paths:
- `panel_console/README.md`
- `runs/integrated-panel/clinical-walkthrough.json`
- `Module 5/results/runtime-evaluation-20261205.json`
- `Module 5/results/udp-guard-comparison.json`
- `Module 5/results/udp-guard-gns3-scorecard.json`
- `Module 5/results/udp-guard-profile.json`

## 13. Restart the teammate link on the host

The password-protected viewing gateway and its credentials are under ignored runs/team-share/. Start the local console first, then run these in separate PowerShell terminals.

```powershell
Set-Location 'D:\FYP\iomt-live'
.\.venv\Scripts\python.exe 'runs/team-share/share_view.py'
```

```powershell
Set-Location 'D:\FYP\iomt-live'
ssh -T -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes -R 80:127.0.0.1:8945 nokey@localhost.run
```

On the first manual connection, review SSH's host prompt and accept the service host if expected. Share the HTTPS app.lhr.life URL printed by SSH. Give the teammate the username/password from runs/team-share/access.json separately. The tunnel uses the existing SSH client.

Keep the SSH process, viewing gateway and presenter console running. Free domains can rotate, and service bandwidth can vary. If SSH prints a different hostname, send that new URL. Ctrl+C in the SSH terminal stops that tunnel. The previous Cloudflare link is a separate temporary tunnel.

Service documentation: https://localhost.run/docs
Free hostname and connection behaviour: https://localhost.run/docs/faq
