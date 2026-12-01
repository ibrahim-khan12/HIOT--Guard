# IoMT Guard — Module 2
## Passive monitoring and protocol evidence

Convert real captured traffic into normalized flow observations and inspectable medical-protocol evidence, while preserving capture integrity, scope and provenance.

This is the **module-2** branch. The diagram and descriptions below reflect its committed implementation boundary. Earlier-module dependencies may also be present in this checkout.

## Architecture

![Module 2 architecture](docs/assets/module-2-architecture.svg)

**Input:** Live GNS3 actor-link streams or saved classic PCAP files, plus source identity and recording scope.

**Output:** Canonical flow records, protocol/frame evidence, capture manifests, integrity findings and capture/analysis health; JSONL and snapshot interfaces for discovery.

## Functionality and evidence

| Stage | What happens | Result / evidence |
| --- | --- | --- |
| Validate and spool | Check complete PCAP records, maintain bounded capture segments and create consistent analysis snapshots. | Reader state, capture bytes/hashes, reconnect history and integrity findings. |
| Pinned sensor | Analyze snapshots using Zeek connection logs and two-pass TShark fields inside the configured Linux Docker sensor. | Tool versions/image identity and parsed transport/protocol records. |
| Medical parsing | Extract DICOM association metadata and reassembled HL7/MLLP metadata. | Parser status and exact supporting capture/frame references. |
| Canonical correlation | Match overlapping observations using supported packet/SYN evidence and select the canonical record. | Preserved provenance without blindly adding counters from overlapping links. |
| Persistence and export | Commit history in SQLite WAL, retain raw evidence under explicit limits and expose queries/exports. | Monitoring API, browser view, canonical JSONL and health records. |

## Technology stack

Python, Zeek 8.0.10, sensor TShark 4.4.19, Docker, Paramiko/SSH, SQLite WAL and HTML/JavaScript. Exact image/package pins are in [module2/toolchain.json](module2/toolchain.json).

## Setup and run

Run commands from the repository root in the project Python environment. If no environment exists, create it and install the dependencies required by this module:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt

    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt
    .\run-module2.cmd

Open http://127.0.0.1:8878/. First complete the pinned-sensor setup and SSH host verification in [MODULE2.md](MODULE2.md). Live monitoring attaches to the prepared Module 1 capture session; it does not generate traffic.

The [earlier lab setup reference](LAB_SETUP_REFERENCE.md) preserves GNS3 image/topology instructions and historical development details. Verify the VM's current private address instead of assuming an address from an old report.

## Source map

| Path | Responsibility |
| --- | --- |
| module2/live.py / pcap.py | Live readers, bounded spool, validation and snapshot handling. |
| module2/sensor.py / parsing.py / pipeline.py | Pinned analysis, protocol evidence and canonical processing. |
| module2/store.py / retention.py | SQLite persistence and retained-evidence lifecycle. |
| module2/server.py / index.html | Monitoring API and operator view. |

## Verification

    .\.venv\Scripts\python.exe -m unittest test_module2 -v

See [MODULE2_EVALUATION.md](MODULE2_EVALUATION.md) for saved/live acceptance and required infrastructure. Reader recovery, integrity checks and sustained processing must be evaluated separately.

This README update does not represent a new test run. Use the linked evaluation records for their dates, tested revisions, results and infrastructure assumptions. Keep fresh acceptance evidence with the revision actually presented.

## Boundaries and limitations

- Live operation uses periodic PCAP snapshot analysis, not guaranteed per-packet instantaneous processing.
- Capture-reader connectivity and analysis freshness are separate health signals. Unavailable packet-drop counters remain unknown.
- A 60-captured-second flow summary is not an exact per-second packet-rate measurement.
- Missing/truncated evidence and unsupported correlation remain explicit; observed protocols do not identify a physical device.
- Historical large-state sustained-health degradation remains an open limitation. A later clean-state pass recorded on module-4 does not establish that this branch has a general endurance fix.

Raw captures, databases, credentials, runtime manifests and local artifacts under runs/ are not supplied by a source checkout. Use authorized lab traffic and synthetic clinical data.

## Detailed documentation

[Setup, schemas and API](MODULE2.md) · [Evaluation](MODULE2_EVALUATION.md)
