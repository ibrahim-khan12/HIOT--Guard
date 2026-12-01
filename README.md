# IoMT Guard — Module 1
## Hospital testbed and controlled traffic

Generate real, reproducible hospital-network traffic so monitoring and detection can be evaluated against independent packet and application evidence.

This is the **module-1** branch. The diagram and descriptions below reflect its committed implementation boundary. Earlier-module dependencies may also be present in this checkout.

## Architecture

![Module 1 architecture](docs/assets/module-1-architecture.svg)

**Input:** An authorized GNS3 controller, prepared Docker images, the selected lab profile and bounded operator commands.

**Output:** Actor-link PCAP streams for Module 2; separate service receipts and scenario ground-truth logs for evaluation.

## Functionality and evidence

| Stage | What happens | Result / evidence |
| --- | --- | --- |
| Operator control | Choose native capture, routed hospital or controlled-scenario runtime; connect the lab, start normal traffic and run/cancel a bounded scenario. | Lab console and Python controller. |
| Normal workflows | Generate imaging DICOM C-ECHO/C-STORE, synthetic HL7/MLLP telemetry, EHR HTTP and read-only vendor maintenance. | Independent actor processes and application receipts. |
| Controlled scenarios | Run reconnaissance, unexpected pump-to-PACS connections, single-source UDP, two-source UDP, MQTT publishing and conflicting ARP claims. | Bounded packets plus independently recorded scenario timing/results. |
| Network and captures | Route hospital zones through the gateway and capture actor links. The scenario profile adds an isolated actor subnet. | The hospital profile has 13 capture readers; the scenario profile has 17. |
| Evaluation handoff | Preserve run timing, source/target information, actor results, service receipts and capture references. | Ground truth stays in the evaluation harness, outside detector features. |

## Technology stack

GNS3 2.2.x, VMware-hosted Linux, Docker, Python, pynetdicom, pydicom, HTML/JavaScript and Linux routing. Existing routed-lab verification uses iptables.

## Setup and run

Run commands from the repository root in the project Python environment. If no environment exists, create it and install the dependencies required by this module:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt

    .\run-live-iomt.cmd

Open http://127.0.0.1:8877/. Select the intended runtime and use the current private GNS3 controller address. Build the hospital and scenario images on the GNS3 Linux compute before selecting those profiles.

The [earlier lab setup reference](LAB_SETUP_REFERENCE.md) preserves GNS3 image/topology instructions and historical development details. Verify the VM's current private address instead of assuming an address from an old report.

## Source map

| Path | Responsibility |
| --- | --- |
| agent.py / scenario_actor.py | Disposable actor services and traffic generation. |
| gns3.py / scenario_profile.py / scenario_runs.py | GNS3 topology and bounded scenario orchestration. |
| server.py / index.html | Local lab API and operator console. |
| verify_gns3.py / verify_scenarios.py | Routed-lab and scenario acceptance runners. |

## Verification

    .\.venv\Scripts\python.exe -m unittest test_live test_scenarios -v

The live scenario acceptance runner in [SCENARIOS.md](SCENARIOS.md) requires the prepared lab, Module 2 monitoring and a new evidence directory. Run it deliberately; it generates bounded lab traffic.

This README update does not represent a new test run. Use the linked evaluation records for their dates, tested revisions, results and infrastructure assumptions. Keep fresh acceptance evidence with the revision actually presented.

## Boundaries and limitations

- Synthetic actors are medical-workflow emulators, not physical devices.
- The controlled-scenario profile is observe-only. Existing routed-lab containment is a separate verifier and is not the final detector-to-response system.
- Same-zone communication can bypass the gateway. Quarantine claims must match the tested routed paths.
- UDP/MQTT bursts demonstrate traffic-rate changes; they do not establish service denial. ARP scenarios preserve the observer’s legitimate mapping.
- SMB workload development is not part of the six scenarios committed on this branch.

Raw captures, databases, credentials, runtime manifests and local artifacts under runs/ are not supplied by a source checkout. Use authorized lab traffic and synthetic clinical data.

## Detailed documentation

[Controlled scenarios and verification](SCENARIOS.md) · [Hospital evaluation](HOSPITAL_EVALUATION.md) · [Portable GNS3 topology](HIoT-Mini-Hospital-Expanded.gns3project)
