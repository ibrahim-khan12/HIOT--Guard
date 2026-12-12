# Registry-aware runtime recheck — 5 December 2026

The [dashboard evaluation report](results/runtime-evaluation-20261205.json) is available in the [Evaluation tab](http://127.0.0.1:8803/#evaluation), including a JSON download. It reports detection and registry passes separately from the failed full classification-availability check. To regenerate it, run `runtime_evaluation.py runs/module5-registry-recheck-20261205-01` with the repository and Module 5 on PYTHONPATH, then start dashboard.py with `--evaluation runs/module5-registry-recheck-20261205-01/evaluation.json`.

Fresh recording: `module5-registry-recheck-20261205-01`. The original Module 1 controller executed all six scenarios sequentially in a single session with normal hospital traffic. The integration used the current workspace code, the frozen category model and an explicit hospital registry for inventory association.

## Six attack scenarios

| Scenario | Live alert | Module 1 packet proof | Module 2 packet proof |
|---|---|---|---|
| workstation-recon | True | True | True |
| pump-to-pacs | True | True | True |
| udp-single | True | True | True |
| udp-dual | True | True | True |
| mqtt-burst | True | True | True |
| arp-conflict | True | True | True |

All twelve clinical service checks passed afterward. The independent verifier re-extracted device categories from retained clinical packets, verified checksums and frame references, and checked that bounded historical context preceded its attack event.

## Module 4 categories

| Device | Normal phase | After attacks |
|---|---|---|
| Infusion pump | infusion_pump | infusion_pump |
| CT | ct | ct |
| Ultrasound | ultrasound | ultrasound |
| MRI | mri | mri |
| Lab analyzer | lab_analyzer | lab_analyzer |
| Ventilator | ventilator | ventilator |
| Dialysis | dialysis_machine | dialysis_machine |
| Bedside monitor | unknown | unknown |
| ECG monitor | unknown | unavailable: no_verified_capture_for_endpoint |
| Portable X-ray | unknown | unknown |

The pump policy alert retained `infusion_pump` as explicitly historical clinical context. The all-unknown integration failure is resolved for the seven supported medical profiles. Bedside monitor and X-ray retained unknown. ECG was unknown for shared heart-rate evidence in preceding samples, but the final sample was unavailable with no_verified_capture_for_endpoint. Therefore full post-attack classification availability did not pass; no missing value was treated as a supported category. Services, workstations and synthetic scenario senders are outside these exact medical categories.

## Module 3 configured device association

The actual live inventory API matched all fourteen observed registry-known hospital addresses before and after attacks. This verifies the integrated registry wiring that was missing in the earlier recheck.

| Address | Configured device |
|---|---|
| 10.77.10.10 | Nurses workstation |
| 10.77.20.20 | Infusion pump emulator |
| 10.77.20.30 | CT imaging emulator |
| 10.77.20.40 | Ultrasound emulator |
| 10.77.20.50 | Bedside monitor emulator |
| 10.77.20.60 | Laboratory analyzer emulator |
| 10.77.20.70 | MRI scanner emulator |
| 10.77.20.80 | Portable X-ray emulator |
| 10.77.20.90 | Ventilator emulator |
| 10.77.20.100 | Dialysis machine emulator |
| 10.77.20.110 | ECG monitor emulator |
| 10.77.10.20 | Vendor maintenance workstation |
| 10.77.30.30 | PACS DICOM service |
| 10.77.30.40 | EHR telemetry service |

Unconfigured scenario senders, IPv6 link-local addresses and multicast addresses remained unregistered. The explicitly unregistered laptop does not become a registered hospital device merely by being observed. The verified fourteen are the twelve normal hospital actors plus PACS and EHR. IP registry association is operator-provided context, not proof of physical identity; its device name and the packet-derived category are separate fields.

## Evidence and limits

The local run contains results.json, normal_inventory and final_inventory API snapshots, classification-verification.json, registry-verification.json, clinical-samples.json, both original packet cross-checks for each scenario, alert and clinical PCAPs, and service logs. The fresh run does not establish classification accuracy beyond these lab profiles, uninterrupted category availability between samples, simultaneous six-attack performance, or reliable encrypted-SMB detection. The earlier failed registry recheck is preserved in RUNTIME_RECHECK_20261204.md.

Earlier attempts were preserved: module5-registry-recheck-20261204-01 had an incomplete sender completion record; attempt 02 failed during startup; attempt 03 passed four scenarios before a connection reset prevented the next start. The original controller now allows bounded completion polling after recovery, and the runner logs bounded idempotent start retries. The successful six-scenario execution used those fixes. ECG capture availability remains a separate unresolved result.
