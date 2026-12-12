# HIoT-Guard: evaluation demo and Wireshark walkthrough

Prepared 9 December 2026. Follow this guide on the presentation computer. Allow 20–25 minutes after lab startup. All scenarios are bounded tests inside the owned GNS3 lab.

## 1. Prepare the console and evidence

1. Power on the existing GNS3 VM in VMware. Use `D:\FYP\GNS3 VM\GNS3 VM.vmx`.
2. Open the running console at **http://127.0.0.1:8936/**. Use the URL printed by the actual running process if different. Do not start a second console over an active practice session.
3. If the console is stopped, run:

   ```powershell
   Set-Location 'D:\FYP\iomt-live'
   .\.venv\Scripts\python.exe -m panel_console --port 8936
   ```

4. Select **Live hospital testbed → Hospital testbed**. Choose **Start normal clinical traffic** once if no practice session is active. Wait for capture startup and at least the 120-second clinical assessment window.
5. Check that captured frames increase, capture streams are healthy, clinical exchanges complete, and the alert observer has an active verified profile. An API-reachable label alone does not prove fresh packet processing.
6. Show **GNS3 topology** and identify the **staff**, **medical**, and **services** segments. Identify the separate scenario actors. Say whether the displayed topology is a live observation or a configured reference.
7. Leave normal clinical traffic running while demonstrating individual scenarios. The detailed normal clinical packet demonstration is in Section 7.
8. Open Wireshark before the panel arrives. Pre-open the saved files listed below so that an unavailable live service does not prevent a clearly labelled replay demonstration.

### Keep the two UDP profiles separate

| Demonstration | Profile and meaning |
| --- | --- |
| Original six hospital scenarios | `development-example-2`; original UDP scenario requests 25 PPS per sender. Demonstrates the original detector behaviour. |
| Revised UDP study and external comparison | `udp-guard-1`; 250 PPS per source, 500 PPS distributed total, contributing sources at least 50 PPS and 5% share, three consecutive seconds. Show the dashboard's complete settings and digest. |

Do not expect the revised guard to detect the original 25 PPS cases. The guard missed the tested 25 and 100 PPS cases. Never change thresholds during the demonstration to obtain a positive result.

### Evidence availability

Raw PCAPs, generated databases, session manifests and most `runs` artifacts are **local-only**, outside the Git evidence package. A teammate needs copies of the selected captures and the matching reports, or access to the host's evidence downloads. A cloned repository alone does not reproduce this demo. Share no management tokens or passwords in a report.

The six saved examples below come from one completed historical six-scenario run. **Their frame numbers apply only to those exact capture files.** Fresh captures have different hashes, frames and timestamps. For a fresh run, download the capture linked to its own alert and use that alert's references.

## 1A. Present the complete Module 1–5 dashboard pipeline

Use this sequence before the detailed attack and Wireshark sections. Keep the same selected run throughout. Allow approximately 8–10 minutes for this tour, then demonstrate the six cases individually using Section 3. Values below are things to inspect, not guaranteed live results.

### Opening — explain the system

1. Open **Overview**. Point to the selected run and say whether this is a fresh live session or a saved recording.
2. Show **Live service readiness**, latest response/observation timestamps and the active detector profile. Explain any stale or unavailable component before continuing.
3. Say: “Our pipeline generates controlled hospital traffic, observes it passively, discovers endpoints, assesses supported medical categories, and detects suspicious network behaviour with packet-backed alerts.”

### Module 1 — Hospital testbed: show where traffic originates

1. Open **GNS3 topology**. Identify the staff workstation, medical-device segment, services segment, gateway, PACS, EHR and scenario actors.
2. Open **Hospital testbed**. If already active, keep the current normal session. Otherwise start it as described in Section 1.
3. Show **Captured frames**, **Medical devices observed**, **Healthy capture streams**, **Clinical paths checked**, and the **Live packet activity** chart. Watch counters change to establish freshness.
4. In **Medical traffic generators**, show the configured HL7 and DICOM paths. Point to the pump-to-EHR and CT-to-PACS examples. Show successful application exchange receipts, not just running container status.
5. Open **Inspect normal clinical exchanges** when available. Identify whether it shows a saved snapshot. Keep its capture ready for the normal Wireshark demonstration in Section 7.
6. Point to **Run one scenario** and the six independent controls. Explain that you will run one bounded case at a time while preserving the normal clinical background.

Say: “Module 1 supplies the test environment and scenario receipts. A successful workload receipt is checked against captured traffic downstream.”

**Evidence to capture for the report:** topology with segment labels, current session identity, packet activity chart, clinical exchange receipts and scenario control/status.

### Module 2 — Passive monitoring: show the observed packets

1. Open **Passive monitoring** without changing the selected run.
2. Show **Connections**, **Communication summary**, **Sensor health**, and **Capture evidence**. Explain any dropped, truncated, incomplete or unhealthy capture status shown.
3. Search **Address, port or capture source** for `10.77.20.20`. Find the pump's normal connection to EHR `10.77.30.40 TCP/2575`.
4. Show source/destination, transport/application protocol, timestamps, packet/byte measurements and capture identity where displayed. Explain the scope of each counter; a connection total is not packets per second.
5. Open the connection's packet evidence/download. In Wireshark use the normal pump filter in Section 7 and show a request plus its matching application acknowledgement.
6. Repeat briefly for the CT-to-PACS path if time permits. Return to the dashboard and show that the record belongs to the same session/capture you opened.

Say: “Module 2 observes communication and retains traceable packet references. It does not infer successful clinical processing merely from an open TCP connection.”

**Evidence to capture:** filtered connection row, sensor health, capture identity and matching Wireshark exchange.

### Module 3 — Asset inventory: show discovery and registry context

1. Open **Asset inventory → Inventory**. Show discovered endpoints, addresses, protocols and last-observed times using the currently selected run.
2. Search for `10.77.20.20` and open its **Endpoint details**.
3. Show the observed addresses and communication evidence, then the configured registry/device information. Identify which name, role or criticality comes from configuration rather than packet-derived proof.
4. Open **Communications** and show the pump-to-EHR relationship. Open **Evidence and health** to show the supporting capture and any evidence limitations.
5. Search for scenario sender `10.77.90.11` after its scenario runs. If it is identified by a configured scenario role, describe it as a test actor. Do not call it a registered medical device.

Say: “Module 3 joins discovered network observations with configured inventory context, preserving the distinction between observed identity and registry information.”

**Evidence to capture:** inventory row, endpoint detail, registry association/criticality and communication relationship.

### Module 4 — Device classification: show the decision and its evidence

1. Open **Device classification** for the same run. Start with **Live clinical assessments**, where available; distinguish these from **Labeled evaluation results** for GNS3 or CICIoMT2024.
2. Select a clinical endpoint with a qualified assessment. The pump endpoint detail is a useful example when it has accepted HL7 evidence.
3. Show its predicted category, assessment state/reason, clinical workflow, evidence window, model/version and score/acceptance threshold if displayed. Explain that a model score is not guaranteed real-world accuracy.
4. Open the supporting clinical evidence and connect the assessment to the acknowledged exchange shown in Module 2.
5. Show a generic UDP test actor if useful. Explain why **unknown** can be appropriate when no supported acknowledged medical workflow exists. Module 4 classifies medical-device categories, not attack names.
6. For a labeled evaluation tab, state the loaded dataset, sample scope and measured result. If it says no labeled recording loaded, say that the evaluation artifact is absent from this view; do not present an empty tab as a new test result.
7. If the summary and endpoint assessment disagree, disclose the inconsistency. The previously observed disagreement described in Section 4 must be rechecked before claiming it is resolved.

Say: “Module 4 needs qualified clinical evidence for supported categories and can abstain. Module 5 can still detect suspicious behaviour from an endpoint whose medical category is unknown.”

**Evidence to capture:** a qualified assessment with its supporting exchange, an explained unknown result and the actual loaded evaluation report if available.

### Module 5 — Security alerts: show a complete causal chain

1. Open **Detection methods**. Show which detectors are enabled for this run, the profile name/settings digest, actual thresholds and their validation status. Explain detector assumptions and evidence requirements using the displayed research references.
2. Open **Security alerts**. First inspect the normal observation interval and state its actual grouped alert count and duration. Separate historical alerts from the current session.
3. Return to **Hospital testbed** and run one scenario from Section 3. Start with pump-to-PACS for a simple source/destination explanation. Wait for its completion and verification status.
4. Follow **View alert**, or locate the new alert by detector, source/target and timestamp. Show **Why this alert opened**, measurements, severity basis, device context and supporting frames.
5. Open its own supporting capture in Wireshark. Show the matching endpoint pair, event time and frame. Then return to the alert to complete the link from scenario to packets to detector decision.
6. Repeat each of the remaining five cases using Section 3. Run them independently so each outcome is clear. Do not substitute a historical alert for a fresh result without saying so.
7. Open **Evaluation**. Present the original six-scenario results separately from the revised UDP external comparison and rate-response study in Sections 5–6. Show the 25/100 PPS misses alongside positive results.
8. Finish with the normal clinical packet demonstration in Section 7 to show successful acknowledged exchanges and the measured normal-period result.

Say: “The alert explains the observed behaviour, the settings used, and the supporting packets. Its severity is separate from the detector measurement and from any future risk score.”

**Evidence to capture:** enabled profile/settings, completed scenario outcome, alert reason and measurements, supporting packet frame, and evaluation table with limitations.

### One short end-to-end story for the panel

Use the pump-to-PACS example to connect all five modules in under two minutes:

1. **M1:** run the pump-to-PACS scenario and show its receipt.
2. **M2:** show observed `10.77.20.20 → 10.77.30.30 TCP/11112` packets from this run.
3. **M3:** open the pump inventory/registry context, distinguishing configured facts from observations.
4. **M4:** show its qualified prior clinical assessment if available, including its evidence age/state; the policy-violating connection itself is not classification evidence.
5. **M5:** show observed versus approved service, the policy alert and its original supporting frame in Wireshark.

Acceptance for a fresh demonstration requires the matching scenario, current capture, verified detector outcome and packet evidence. If any is unavailable, label that part incomplete and demonstrate the saved replay separately.

## 2. Wireshark controls used throughout

1. Choose **File → Open**, then the exact PCAP named in the relevant section.
2. Paste the display filter into the filter bar and press Enter. A green filter bar means valid syntax. This filters the display; it does not modify the PCAP.
3. Keep **No.**, **Time**, **Source**, **Destination**, **Protocol**, **Length**, and **Info** visible. Expand IPv4, UDP/TCP, and the application protocol in Packet Details. Use **View → Time Display Format → UTC Date and Time of Day** when comparing dashboard UTC timestamps.
4. To jump to supporting evidence, use **Go → Go to Packet** and enter the original frame number. Clear a restrictive display filter if that frame is hidden.
5. For rates, open **Statistics → I/O Graphs**, set **Interval = 1 second**, use **Packets** on the Y axis and the scenario's display filter for the graph. Add separate source filters for two-source traffic. A brief boundary second may contain fewer packets.
6. For source attribution, open **Statistics → Endpoints → IPv4** or **Statistics → Conversations**, enabling **Limit to display filter**. Show actual addresses and counts.
7. For clinical or MQTT streams, right-click a relevant packet → **Follow → TCP Stream**. Return to the original display filter afterwards.

Wireshark graph counts are packet observations. Module 5 additionally applies its capture-quality, VLAN, deduplication and complete-second rules. Do not claim a raw graph is an exact reproduction of scored detector bins.

## 3. Run each of the six hospital scenarios independently

For each case: open **Hospital testbed → Run one scenario**, click the named button once, wait for completion, then inspect the controller receipt, capture coverage and detector outcome. Open **View alert** when available, or find the matching source, detector and timestamp in **Security alerts**. Show why the alert opened, the active profile, measured values, supporting frames and device context. Download its supporting capture and inspect it in Wireshark.

If the outcome says **Not yet verified**, or capture coverage is **Not verified**, report that state. An alert elsewhere on the overview does not by itself prove this particular scenario was accepted end to end. Use the saved completed run explicitly as historical evidence if needed.

Saved six-scenario PCAP base folder:

```text
D:\FYP\iomt-live\runs\module5-registry-recheck-20261205-01\evidence\
```

### Attack 1 — workstation reconnaissance

1. Click **Run Workstation reconnaissance**. The source is the staff workstation `10.77.10.10`; the bounded scenario attempts services on the configured servers.
2. Open its **Reconnaissance** alert. Show the accumulated connection-outcome score and distinct services, rather than claiming a single SYN proves reconnaissance.
3. Open this saved example when demonstrating replay:

   ```text
   354aec5fec94c3820fa50465342a619e40fd981901dd2dd825b6c06f5481fc14.pcap
   ```

4. Filter:

   ```wireshark
   ip.addr == 10.77.10.10 && tcp
   ```

5. Show destination ports and connection outcomes. Narrow the initial attempts with `ip.src == 10.77.10.10 && tcp.flags.syn == 1 && tcp.flags.ack == 0`; use `tcp.flags.reset == 1` separately to show refused connections.
6. Jump to supporting frames **664, 665, 678–682, 687–690** in this saved file. The recorded event targets `10.77.30.40`, has six distinct services and score approximately **4.159**, crossing threshold **4**.

Say: “Module 1 creates controlled service probes; Module 2 retains the packets; Module 5 combines the connection outcomes into a reconnaissance alert.”

### Attack 2 — pump-to-PACS communication policy violation

1. Click **Run Pump-to-PACS communication**.
2. Open **Communication policy**. Show observed destination `10.77.30.30 TCP/11112` against approved `10.77.30.40 TCP/2575` for pump `10.77.20.20`.
3. Open:

   ```text
   22d595898b9fc8af93133b1cafc8e6b59e19f4308447052390a88be691d186eb.pcap
   ```

4. Filter:

   ```wireshark
   ip.src == 10.77.20.20 && ip.dst == 10.77.30.30 && tcp.dstport == 11112
   ```

5. Jump to saved supporting frame **24**. Expand IPv4 and TCP to show the source, destination and destination port.
6. Contrast with the normal pump-to-EHR exchange in Section 7. A connection to a DICOM port does not itself prove a successful DICOM exchange or a new medical-device category.

Say: “The alert is caused by a destination/service policy violation, independently of whether the attempted application exchange succeeds.”

### Attack 3 — single-source UDP burst

1. Click **Run Single-source UDP burst** under the original development profile.
2. Open **UDP burst** and show sender `10.77.90.11`, target `10.77.90.20`, counts and CUSUM decision.
3. Open:

   ```text
   8a1404a6e661bc1349d7c677ce07ed80b5909ad9c36b53670dbe4cb914e69055.pcap
   ```

4. Filter:

   ```wireshark
   udp && ip.src == 10.77.90.11 && ip.dst == 10.77.90.20 && udp.dstport == 19000
   ```

5. Show the one-second I/O graph and IPv4 endpoints. Jump to **19–66 and 70**, the saved event's supporting frames. The saved event reports 24 packets in its bin and CUSUM score 25, with baseline 10, allowance 2 and threshold 20.

Say: “This is the original low-rate development case. The requested rate and the observed complete-second count are different quantities.”

### Attack 4 — two-source UDP burst

1. Click **Run Two-source UDP burst**.
2. Open **Multi-source UDP**. Both rules may fire; demonstrate the distributed event and its distinct contributor set.
3. Open:

   ```text
   b26de47a5810d7f9e30a3e524ca9e80d24422e475232e671c4d6fc07181a306a.pcap
   ```

4. Filter:

   ```wireshark
   udp && ip.dst == 10.77.90.20 && udp.dstport == 19000 && (ip.src == 10.77.90.11 || ip.src == 10.77.90.12)
   ```

5. In I/O Graphs add one trace per sender. Show both addresses in Endpoints. Jump to supporting frames **180–187 and 190–279**. The saved distributed event reports count 49, score 50, baseline 20, allowance 4 and threshold 40.

Say: “The distributed detector combines traffic to the same target while retaining both sources. A large packet count alone does not establish multiple contributors.”

### Attack 5 — MQTT publishing burst

1. Click **Run MQTT publishing burst**.
2. Open **MQTT burst**. Show the publishing measurement, source and broker.
3. Open:

   ```text
   69209130c2201796b62ab79c18dc642ab39383e3f90d349b886d6d180fa3a235.pcap
   ```

4. Filter:

   ```wireshark
   mqtt && ip.addr == 10.77.90.11 && ip.addr == 10.77.90.20
   ```

5. Narrow to publishes with `mqtt.msgtype == 3`. Expand MQTT and show the synthetic topic `hiot/lab/synthetic`. If MQTT is not decoded, select the TCP/1883 conversation and use **Analyze → Decode As → MQTT**, then reapply the filter.
6. Jump to **454, 457, 462, 466, 470** as examples from the saved support set. The saved event reports count 10, score 11, baseline 5, allowance 1 and threshold 10.

Say: “This detector measures MQTT publishing activity. TCP retransmissions and the number of transport packets are not automatically equivalent to unique publishes.”

### Attack 6 — conflicting ARP claims

1. Click **Run Conflicting ARP claims**.
2. Open **ARP conflict**. Show the claimed IPv4 address and the two different MAC addresses.
3. Open:

   ```text
   76ea3819fa1d6439932295e7b52bd9d50c562235f803ab1f12958fa656a1f1f7.pcap
   ```

4. Filter:

   ```wireshark
   arp && arp.src.proto_ipv4 == 10.77.90.20
   ```

5. Jump to **148 and 149**. Expand **Address Resolution Protocol**, comparing **Sender IP address** and **Sender MAC address**. The saved pair claims `10.77.90.20` from `02:42:ae:a3:47:00` and `02:42:f9:92:39:00`.

Say: “The observed conflict is one address claimed by different hardware addresses. This is packet evidence of conflicting claims; the packets alone do not establish an attacker's intent.”

## 4. Show Modules 2, 3 and 4 along the same pipeline

1. **Passive monitoring:** search the scenario address, show its connections, capture source and supporting frame references. Explain that connection counts differ from packet-rate measurements.
2. **Asset inventory:** open the affected endpoint and distinguish observed facts from configured registry information. For the pump, show its clinical identity evidence and configured criticality.
3. **Device classification:** explain that Module 4 assigns supported medical categories using qualified clinical evidence. The burst senders and generic UDP/MQTT test service can correctly remain **unknown**. Unknown medical category does not prevent behaviour detection.
4. **Security alerts:** return to the same source/target and event time. Show severity separately from detector measurements. No future risk score should be presented as an implemented measurement.

During inspection, the pump endpoint detail contained an infusion-pump assessment, while the classification summary showed unknown results. Treat that disagreement as an unresolved display/assessment consistency issue; do not claim both views agree. Likewise, a live scenario with unverified coverage is not a completed acceptance result. Saved replay acceptance and fresh live acceptance must be reported separately.

## 5. External CICIoMT2024 UDP recordings

These are **three external recordings**, separate from the six hospital scenarios. Use **Evaluation → external UDP comparison**, showing the profile and comparison before opening Wireshark.

### A. Reviewed benign recording

1. Open `C:\Users\Ibrahim Khan\Downloads\Benign_test.pcap`.
2. Apply `udp`. Show ordinary UDP endpoints and the duration of the capture. Explain that benign labels and reviewed usable exposure underpin the false-alert calculation; the full wall-clock span is not automatically scored exposure.
3. On the evaluation page show **14,205 reviewed usable seconds = 3.9458 capture-hours**. Original grouped false alerts: **34**. Revised guard: **1**, approximately **0.253 grouped false alerts per reviewed capture-hour**.
4. Open the revised benign alert from its report, then use its own capture/frame references. Do not reuse attack frame numbers or an original-profile benign alert as proof of the revised alert.

Say: “False alerts were reduced on this reviewed recording, but one remains. This is a retrospective comparison, not proof of zero false alarms on normal traffic.”

### B. External single-source-labelled UDP DoS

1. Open `C:\Users\Ibrahim Khan\Downloads\TCP_IP-DoS-UDP_test.pcap`.
2. Apply:

   ```wireshark
   udp && ip.dst == 192.168.137.250
   ```

3. Show Endpoints and the one-second packet graph. Identify the source from the actual alert and filtered packets. Do not restrict the filter to lab port 19000: this external dataset has its own ports and addressing.
4. Show the revised report: **677 usable seconds**, **2 single-source grouped alerts**, **0 multi-source grouped alerts**. Open an alert and jump to its reported supporting frame in the original PCAP.

### C. External multi-source-labelled UDP DDoS

1. Open `C:\Users\Ibrahim Khan\Downloads\TCP_IP-DDoS-UDP1_test.pcap`.
2. Apply the same target filter above. Show multiple substantial contributors in Endpoints and individual traces in I/O Graphs.
3. For a concrete saved parsing/source-attribution example, apply:

   ```wireshark
   frame.number == 37094 || frame.number == 37104 || frame.number == 37164 || frame.number == 37335
   ```

4. The four frames show sources `192.168.137.48`, `192.168.137.212`, `192.168.137.156`, and `192.168.137.37` towards `192.168.137.250`. To inspect their shared complete timestamp second, use:

   ```wireshark
   udp && ip.dst == 192.168.137.250 && frame.time_epoch >= 1693937350 && frame.time_epoch < 1693937351
   ```

5. This four-frame example supports source attribution from the original analysis; use a revised alert's own references to demonstrate its revised threshold decision. A stray DNS packet from `8.8.8.8` must not be described as an attack contributor merely because it shares the destination.
6. Show the revised report: **454 usable seconds**, **8 single-source plus 13 multi-source grouped alerts**. Both rules are allowed to fire within one recording.

The external captures contain timestamp disorder. Scoring uses event-time ordering and excludes incomplete boundary seconds as required by the detector. The opening timestamp second may be partial. File-level attack labels are not independently verified attack onset times: **do not quote detection delay for these external files**.

| External recording | Original grouped alerts | Revised grouped alerts |
| --- | ---: | ---: |
| Benign | 34 | 1 single-source |
| UDP DoS | 3 | 2 single-source |
| UDP DDoS | 29 | 8 single-source + 13 multi-source |

## 6. Separate GNS3 revised-profile UDP demonstration

This is the isolated rate-response study, with different addresses from the original hospital scenarios. Its nine recordings share one three-node lab group. The following steps replay completed captures; they do not generate a new live burst.

To launch the verified replay demo if needed:

```powershell
Set-Location 'D:\FYP\iomt-live'
$env:PYTHONPATH = '.;Module 4;Module 5'
.\.venv\Scripts\python.exe 'Module 5/udp_guard_demo.py'
```

Wait for the printed verified URL, normally **http://127.0.0.1:8815/#evaluation**. The launcher reprocesses and verifies the retained captures before serving them.

### A. 300 PPS single source

1. Open the single-source 300 PPS result and **Inspect supporting packets**.
2. In Wireshark open:

   ```text
   D:\FYP\iomt-live\runs\udp-guard-gns3-20261207-02\case-03\spool\segment-000001.pcap
   ```

3. Filter `udp && ip.src == 192.0.2.10 && ip.dst == 192.0.2.30 && udp.dstport == 19000`.
4. Show the one-second graph and original example frame **978**. Show the alert measurement and profile, rather than inferring its decision from that one packet.
5. State the measured packet-clock detection delay: **3.625 seconds**.

### B. 300 PPS per sender, two sources

1. Open the two-source 300 PPS result and its supporting packets.
2. Open:

   ```text
   D:\FYP\iomt-live\runs\udp-guard-gns3-20261207-02\case-07\spool\segment-000001.pcap
   ```

3. Filter `udp && ip.dst == 192.0.2.30 && udp.dstport == 19000`.
4. Show frames **1507 and 1508**, and separate graph traces for `192.0.2.10` and `192.0.2.20`. The requested rate is 300 PPS **per sender**, not 300 total.
5. State the measured delay: **3.250 seconds**.

The **3.10–3.63 second** range includes the successful 600 PPS cases. It is packet-clock detection delay, not measured browser delivery latency. Both modes missed the 25 and 100 PPS cases. Show these misses beside the successful cases.

## 7. Finish by proving normal clinical exchanges

### A. Normal hospital traffic through Modules 1–5

1. Return to **Hospital testbed** and show normal traffic is active. Open **Inspect normal clinical exchanges**. If this opens a retained normal snapshot, identify it as saved evidence from that session.
2. Show successful HL7 and DICOM exchange receipts, increasing packet counters and the normal interval's actual alert count. Do not claim universal zero false alerts from a short normal interval.
3. Open **Passive monitoring**, identify the clinical connection, and download its linked capture. Open the same endpoint in **Asset inventory** and show its Module 4 assessment evidence.
4. For the pump's normal HL7 path use:

   ```wireshark
   ip.addr == 10.77.20.20 && ip.addr == 10.77.30.40 && tcp.port == 2575
   ```

5. Follow its TCP stream. Show an HL7 observation/message and the matching acknowledgement. Expand or read the ACK fields: `MSA|AA|...` is application acceptance; compare the message-control identifier with the original message. A TCP ACK alone is not an HL7 application acknowledgement.
6. For the CT/PACS DICOM path use:

   ```wireshark
   ip.addr == 10.77.20.30 && ip.addr == 10.77.30.30 && tcp.port == 11112
   ```

7. If necessary use **Decode As → DICOM**. Show association setup and a C-STORE request/response; compare the message identifiers and show response status `0x0000` for success. A connection to port 11112 alone does not prove successful storage.
8. Return to **Security alerts**, inspect the normal period using its real timestamps and report its actual results separately from the attack periods.

### B. Reproducible normal packet examples from the isolated study

Open:

```text
D:\FYP\iomt-live\runs\udp-guard-gns3-20261207-02\case-00\spool\segment-000001.pcap
```

1. Jump to **HL7 frames 4 and 6**. Show the request and matching application acknowledgement between `192.0.2.10` and `192.0.2.30`.
2. Jump to **DICOM frames 19 and 23**. Show the linked storage request and successful response.
3. Show the normal scorecard: **59 acknowledged HL7 exchanges**, **59 successful DICOM stores**, and **0 alerts across 62.32 seconds**.
4. For continuity under the 300 PPS load, reopen case-03: HL7 **4/6**, DICOM **19/23**. In case-07: HL7 **4/6**, DICOM **18/22**. These are example exchanges from each capture; use the report's interval-linked evidence to substantiate exchanges specifically during the burst.

Say: “These synthetic clinical exchanges completed in our controlled lab. This does not establish clinical safety, large-image performance, or a deployment-wide false-alert rate.”

## 8. Closing statement and checklist

“We demonstrated the hospital testbed, passive packet collection, endpoint inventory, qualified clinical category assessment and behaviour alerts. The original six scenarios have retained packet-backed results. The separate UDP guard study detected the tested higher-rate cases and missed the lower-rate cases. On three external recordings, the revised profile reduced reviewed benign grouped alerts from 34 to one and raised expected UDP alerts in the two attack-labelled files. These are bounded laboratory and retrospective results.”

Before presenting, verify:

- The URL, selected run, active profile and timestamps are visible.
- Live and saved evidence are labelled separately.
- Each shown alert opens its matching capture; frame numbers come from that file.
- The normal interval and any remaining false alerts are disclosed.
- Unknown medical categories on generic test actors are explained accurately.
- Any unavailable service, unverified scenario coverage or inconsistent classification view is stated, not hidden.
- Original six-scenario results and revised UDP results are not presented as one unchanged profile.

## 9. Reports behind this walkthrough

- `Module 5/results/runtime-evaluation-20261205.json`: original six-scenario acceptance results.
- `runs/module5-registry-recheck-20261205-01/results.json`: scenario observations and packet references.
- `Module 5/results/udp-guard-comparison.json`: original/revised external comparison.
- `Module 5/results/udp-guard-gns3-scorecard.json`: isolated GNS3 rate-response results.
- `Module 5/UDP_GUARD_GNS3_RESULTS.md`: methods, packet examples, delays and limitations.
- `runs/udp-guard-20261207-final/`: detailed revised external reports, local-only.

This README documents the demonstration; it does not start services, run attacks, or certify the current live session.
