# Fresh pipeline and identity recheck — 4 December 2026

A new runtime session exercised the original six Module 1 scenarios with the corrected 120-second Module 4 integration. Evidence is retained in `runs/module5-classification-identity-20261204-01`.

## Module 5 attack detection

| Original scenario | Completed and detected live | Module 1 packet proof | Module 2 packet proof |
|---|---|---|---|
| workstation-recon | True | True | True |
| pump-to-pacs | True | True | True |
| udp-single | True | True | True |
| udp-dual | True | True | True |
| mqtt-burst | True | True | True |
| arp-conflict | True | True | True |

The independent verifier re-extracted normal and post-attack category decisions, checked evidence digests and supporting frames, and checked that retained clinical observations preceded their attached attack events. All twelve clinical path checks passed afterward.

## Module 4 unknown issue

| Device | Before attacks | After attacks |
|---|---|---|
| Pump | infusion_pump | infusion_pump |
| CT | ct | ct |
| Ultrasound | ultrasound | ultrasound |
| MRI | mri | mri |
| Lab analyzer | lab_analyzer | lab_analyzer |
| Ventilator | ventilator | ventilator |
| Dialysis | dialysis_machine | dialysis_machine |
| Bedside monitor | unknown | unknown |
| ECG | unknown | unknown |
| Portable X-ray | unknown | unknown |

Seven supported categories were recovered. The three shared-evidence profiles correctly retain unknown under the evaluated policy. Services, workstations and scenario senders are outside the ten exact medical categories. Pump policy alerts retain the earlier infusion-pump decision with its own clinical capture evidence. This run verifies integration behavior, not a new independent classification benchmark.

## Module 3 unregistered endpoint issue

The actual integration inventory still marked all 14 observed, registry-known hospital endpoints as unregistered (0 registry matches). `ClinicalContext` passes direct observation links to `Store` but supplies no registry. This is an integration configuration omission. The inventory UI uses an address as its fallback display label; that does not resolve its registry membership.

A separate inventory created from the same live Module 2 discovery input with `config.registry("gns3")` matched fourteen hospital addresses to their expected configured names, including pump, imaging emulators, monitors, PACS and EHR. That comparison did not change the live test inventory and is not presented as an integrated fix. Scenario senders, IPv6 link-local endpoints and multicast addresses must not be assigned hospital device names without configured evidence.

The registry needs to be explicitly wired into the integrated inventory and verified in a subsequent test. Registry names must remain separate from packet/model-derived categories and must not enter the inference features. No registry or category labels were forced in this check.
