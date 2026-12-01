<div align="center">

# IoMT Guard
**F26-057-HIoT-Guard · Hospital network visibility, device classification and threat detection**

Discover endpoints. Inspect clinical protocol evidence. Classify supported workflows. Investigate suspicious communication.

**Python · GNS3 · Docker · Zeek · TShark · SQLite · scikit-learn**

[Architecture](#system-architecture) · [Modules](#modules-and-functionality) · [Run locally](#run-locally) · [Evaluation](#evaluation-and-evidence)

</div>

## Project overview

IoMT Guard is an FYP for passive monitoring and security analysis of an authorized hospital-network testbed. Independent GNS3 actors generate synthetic imaging, telemetry and supporting hospital traffic. The tool captures that traffic, builds an evidence-backed inventory, classifies supported emulator categories or reports **unknown**, and develops explainable security alerts.

The full-project pipeline adds risk decisions and safety-aware containment: selectively block an offending path, quarantine a noncritical source when justified, and require review before fully isolating a safety-critical device. These response stages remain integration work. Earlier lab gateway controls establish feasibility, not completion of the final detector-to-containment pipeline.

**Repository branches:** this README is published on main. The evaluated Modules 1–4 implementation is on [module-4](https://github.com/ibrahim-khan12/HIOT--Guard/tree/module-4). Module 5 implementation remains local development; publishing this overview does not merge its source.

## System architecture

![IoMT Guard architecture and technology stack](docs/assets/iomt-guard-architecture.svg)

Solid arrows show implemented or local development data paths. Dashed arrows show context interfaces awaiting full integration and planned response. Module 5 has local development code; independent acceptance remains open. Monitoring observes traffic, while the future response controller must authorize and verify gateway changes.

## Modules and functionality

| Module | Purpose | Status |
| --- | --- | --- |
| **1 — Hospital testbed** | Generate reproducible clinical and supporting traffic in an isolated network. | Implemented; routed lab evaluated. |
| **2 — Passive monitoring** | Capture, validate, parse, correlate and retain packet-backed observations. | Implemented; clean-state endurance passed with remaining limitations. |
| **3 — Asset discovery** | Persist observed endpoints, communications, registry context and provenance. | Implemented; offline, live and browser checks recorded. |
| **4 — Device classification** | Infer supported emulator categories and explain uncertainty. | Lab study complete; physical-device generalization unverified. |
| **5 — Attack and behavior detection** | Produce explainable events and grouped alerts using sequential, policy, statistical and SMB analysis. | Local development: core replay, alert UI, live-capture tools and SMB pilot; full acceptance pending. |

These numbers follow the repository's implementation map. The approved proposal uses a different module map and includes vulnerability/advisory objectives. Reconcile scope and numbering with the supervisor using the [requirements-to-evidence matrix](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/EVALUATION_TRACEABILITY.md).

### Module 1 — Hospital traffic testbed

- Runs **16 GNS3 actor containers and three switches**: ten medical-device emulators, nurses/vendor workstations, an unregistered laptop, PACS, EHR and a Linux gateway.
- Separates staff, medical and services networks and independently captures 13 actor links.
- Generates DICOM C-ECHO/C-STORE, synthetic HL7/MLLP telemetry, EHR HTTP and read-only vendor-maintenance traffic.
- Provides independent node controls and service receipts to corroborate traffic outside the monitoring UI. Native Windows capture is a smaller development alternative.

**Stack:** GNS3 2.2.x, VMware-hosted Linux, Docker, Python, pynetdicom, pydicom and lab iptables controls.<br>
**Output:** real lab packets, PCAPs and service receipts.<br>
**Console:** http://127.0.0.1:8877/<br>
**Documentation:** [setup and topology](MODULE1_LAB_GUIDE.md), [evaluation](HOSPITAL_EVALUATION.md), [portable GNS3 project](HIoT-Mini-Hospital-Expanded.gns3project).

Same-subnet traffic may bypass the routed gateway. Emulated roles do not establish physical-device identity.

### Module 2 — Passive monitoring and protocol processing

- Accepts saved PCAPs or live GNS3 streams; validates complete records and maintains a bounded capture spool.
- Uses a pinned Linux sensor for Zeek connection logs and TShark decoding.
- Extracts DICOM association and reassembled HL7/MLLP evidence with supporting capture/frame references.
- Normalizes observations as **hiot.monitoring.v1**, correlates overlapping TCP captures without summing duplicate counters, and persists canonical history.
- Exposes processing/capture health, summaries, JSONL export and a local browser/API.

**Stack:** Python, Zeek 8.0.10, sensor TShark 4.4.19, Docker, Paramiko/SSH, SQLite WAL and HTML/JavaScript. Exact pins are in [toolchain.json](module2/toolchain.json); local experiments record their own tool versions.<br>
**Output:** canonical flows, protocol evidence, manifests, integrity findings and health records.<br>
**Console:** http://127.0.0.1:8878/<br>
**Documentation:** [guide and API](MODULE2.md), [evaluation](MODULE2_EVALUATION.md), [endurance follow-up](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/MODULE2_SUSTAINED_FOLLOWUP.md).

Live analysis uses periodic PCAP snapshots. The fresh-state 15-minute run passed; historical large-state degradation and sustained downstream-assessment freshness remain open. Capture-drop counters were unavailable.

### Module 3 — Asset discovery and inventory

- Discovers endpoints from actual observations and distinguishes transmitters from addressed-only entries.
- Persists peers, ports, protocols, last-seen activity and an audit timeline.
- Separates configured registry roles/criticality from observed facts and unresolved identity.
- Displays evidence, MAC limitations, synchronization health and filtered inventory exports.
- Hosts the endpoint view and revision-bound Module 4 context interface.

**Stack:** Python service/API, SQLite, HTML, CSS and JavaScript; HTTP synchronization with Module 2.<br>
**Output:** asset profiles, communication relationships, change history and inventory export.<br>
**Console:** http://127.0.0.1:8879/<br>
**Documentation:** [README](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%203/README.md), [architecture/API](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%203/docs/MODULE3.md), [evaluation](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%203/docs/MODULE3_EVALUATION.md).

An IP-based registry match is configured context, not authenticated identity. Passive discovery cannot establish the presence of a silent endpoint.

### Module 4 — Device category classification

- Assesses ten configured categories: infusion pump, CT, MRI, ultrasound, portable X-ray, bedside monitor, lab analyzer, ventilator, dialysis machine and ECG monitor.
- Uses protocol/transaction evidence and rules; compares a Random Forest fallback with histogram gradient boosting in the final study.
- Retains **unknown** for unsupported or insufficient evidence and does not infer manufacturer, firmware or clinical criticality.
- Displays workflow, method/version, observation coverage, explanation and packet references in Module 3.
- Exposes the revision-bound endpoint context at <code>/api/assets/{asset_id}/module4-handoff</code>.

**Stack:** Python, scikit-learn 1.7.2, joblib 1.6.0, Zeek/TShark evidence; Python and HAPI/DCMTK experiment stacks.<br>
**Output:** category or unknown, workflow, supporting evidence, method/version and assessment state.<br>
**Documentation:** [README](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%204/README.md), [final results](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%204/docs/FINAL_EVALUATION_RESULTS.md), [evaluation protocol](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%204/docs/FINAL_EVALUATION_PROTOCOL.md).

The 90-session study reported **0.700 ten-category macro F1** in both familiar and transfer cohorts at 120 seconds. The selected ML fallback added zero correct decisions at that primary window. These are emulator-study results. The conservative live workflow assessment is a separate view.

### Module 5 — Attack and behavior detection

The local implementation has six core replay detectors plus a separate SMB research branch.

| Detection objective | Method and observed evidence |
| --- | --- |
| Suspected reconnaissance | TRW-inspired sequential likelihood updates from connection outcomes across destination services. |
| Unexpected device communication | Check TCP SYNs/UDP datagrams against explicit segment/VLAN source policies. |
| Single-source UDP burst | CUSUM over complete one-second source/target counts. |
| Multi-source UDP burst | Destination-level CUSUM with contributing-source correlation. |
| Abnormal MQTT publishing | CUSUM over decoded PUBLISH messages after TCP reassembly. |
| ARP address conflict | Compare IP-to-MAC claims within a segment/VLAN and account for approved changes. |
| Suspected ransomware-like SMB activity | Separate 30-second packet-feature extraction and decision-tree training/inference tools; validated detection performance pending. |

- Replay records capture hashes, timestamps, frames, measurements and detector configuration.
- SQLite alert storage groups related events and supports open, acknowledged and resolved states; resolution requires a reason.
- A local security dashboard displays alerts and evidence.
- <code>live_capture.py</code> follows an append-only Module 2 capture/spool segment, pins evidence snapshots and deduplicates events. <code>live_demo.py</code> orchestrates a bounded policy-alert demonstration; complete live acceptance is still required.
- Optional Module 4 handoffs enrich replay events. The live development path currently uses configured lab-registry context; complete Module 3/4 context integration remains pending.
- SMB tools validate recording splits and exclude incomplete/transition windows. The encrypted-SMB dummy-file pilot establishes extraction feasibility, not ransomware accuracy.

**Stack:** Python, TShark, Module 2 PCAP utilities, SQLite and HTML/JavaScript; scikit-learn decision trees for SMB; Samba/smbclient and GNS3 for the pilot. BigML is used only for an optional published-model compatibility check.<br>
**Output:** events, grouped alerts, packet provenance and separate SMB feature/evaluation artifacts.<br>
**Development dashboard:** http://127.0.0.1:8765/ when explicitly started.<br>
**Documentation:** README (local Module 5 document), contracts and replay (local Module 5 document), implementation blueprint (local Module 5 document), SMB pilot (local Module 5 document).

Module 5 source and the local documents named above have not been committed to GitHub. They will be linked after review and publication. Thresholds are development examples. Independent held-out evaluation, benign-hour false-alert measurements, continuous live integration and validated SMB discrimination remain open. Alert severity is not the final safety-aware risk decision.

## Full-project response roadmap

The intended decision layer combines **threat evidence, identity confidence, approved communication policy and configured criticality**. It selects an explainable alert, selective path block, noncritical-source quarantine, or approval request for full critical-device isolation.

The planned response adapter applies scoped gateway policy, verifies both blocked paths and preserved clinical flows, and records approval, expiry and rollback. The existing lab uses **iptables**; **nftables is a proposed future backend**. Final detector-to-response integration and vulnerability/recall correlation remain open scope items.

## Technology stack

| Layer | Technologies | Boundary |
| --- | --- | --- |
| Testbed | GNS3 2.2.x, VMware Workstation, Linux, Docker | Private synthetic lab. |
| Clinical traffic | Python, pynetdicom, pydicom; DICOM, HL7/MLLP, HTTP | Invented data and emulated workflows. |
| Capture/analysis | GNS3 PCAP streams, Zeek, TShark; Npcap in native Windows mode | Versions recorded with evidence. |
| Backend/storage | Python, standard-library HTTP services, SQLite/WAL, JSON/JSONL | Separate local services. |
| Classification | scikit-learn, Random Forest, histogram gradient boosting, joblib | Emulator study and live workflow assessment. |
| Detection | TRW-inspired logic, explicit policies, CUSUM, ARP consistency; SMB tree tools | Module 5 development. |
| UI | HTML, CSS, JavaScript | Module consoles and evidence views. |
| Verification | unittest, Node.js, Playwright, GitHub Actions | Modules 1–4 CI; Module 5 local tests separately. |
| Response | Linux iptables lab controls; planned nftables adapter | Final integration pending. |

## Run locally

Use the [lab guide](MODULE1_LAB_GUIDE.md) to prepare GNS3 and build **iomt-hospital:2**. Importing a topology does not supply its Docker image. For the Modules 1–4 setup below, use the module-4 branch in a separate checkout first:

    git clone --branch module-4 https://github.com/ibrahim-khan12/HIOT--Guard.git iomt-guard
    cd iomt-guard
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt -r "Module 4/requirements-module4.txt"

| Component | Entry point | Prerequisite |
| --- | --- | --- |
| Module 1 | <code>run-live-iomt.cmd</code> | GNS3 compute/image or native capture setup. |
| Module 2 | <code>run-module2.cmd</code> | Pinned sensor setup; Module 1 captures for live operation. |
| Module 3 | <code>Module 3/run-module3.cmd</code> | Module 2 service or explicit offline inventory import. |
| Module 4 | Integrated assessment in Module 3; <code>python -m module4 --help</code> | Recorded evidence and trusted local artifacts for experiments. |
| Module 5 | Commands in REPLAY.md (local Module 5 document) | Local Module 5 files, PCAP/TShark and explicit configuration. |

Use the VM's actual private address. Set up/authenticate the sensor through the Module 2 guide. A fresh checkout contains source, not populated inventory, saved captures or trained models.

## Evaluation and evidence

- [Requirements, tests, results and limitations](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/EVALUATION_TRACEABILITY.md)
- [Connected GNS3 Modules 1–4 demo](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/EVALUATION_DEMO.md)
- [30 November 2026 rehearsal](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/EVALUATION_REHEARSAL_20261130.md)
- [Module 2 sustained-health follow-up](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/MODULE2_SUSTAINED_FOLLOWUP.md)
- [Module 4 final results](https://github.com/ibrahim-khan12/HIOT--Guard/blob/module-4/Module%204/docs/FINAL_EVALUATION_RESULTS.md)
- Module 5 replay and scoring contract (local Module 5 document)

The Modules 1–4 revision **9d70772** passed [hosted Python and browser checks](https://github.com/ibrahim-khan12/HIOT--Guard/actions/runs/46481615950). This is not Module 5 acceptance.

From the repository root, run:

    .\.venv\Scripts\python.exe -m unittest test_live test_module2 -v
    .\.venv\Scripts\python.exe -m unittest discover -s "Module 3/tests" -v
    .\.venv\Scripts\python.exe -m unittest discover -s "Module 4/tests" -v

Module 5's local test setup is in its README. Captures, databases, runtime/model artifacts, virtual environments and caches are excluded from the source checkout. Keep failed results alongside successful evidence.

## Safety and scope

Use authorized lab networks and synthetic data. No patient data, live medical-device control or ransomware payload is required. Protocol evidence does not authenticate a device; suspicious communication does not prove malware; unknown endpoints are not automatically malicious. Containment must account for gateway bypass paths and verify preservation of approved clinical communication.
