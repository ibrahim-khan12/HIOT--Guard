# Module 4 classification integration verification, 3 December 2026

The corrected six-scenario integration passed in `runs/module5-classification-six-20261203-04`. The [packet verification](results/classification-live-20261203.json) re-extracts the normal and post-attack decisions using the frozen model, reconciles their capture SHA-256 values and cited frames, checks the earlier observation time for each alert attachment, and requires independent Module 1 and Module 2 packet proofs for all six original scenarios.

## Diagnosis

The two earlier six-scenario runs called `LiveClassification` with `window=10` and omitted `model_root`. That selects the conservative workflow path, which intentionally withholds exact categories. The evaluated category predictor requires a 120-second window. The observer also invoked enrichment only after an alert and passed an individual short alert segment, losing normal clinical evidence from other observation links. The scenario actor's local HL7 observation identifiers omitted `99HIOT`, so the evaluated allowlist could not recognize those codes.

The connected pump demo now loads the frozen model with a 120-second window and runs approximately 132 seconds of normal clinical probes. The six-scenario runner continuously synchronizes Module 3 from Module 2 and assesses the normal clinical links before attacks. It uses 180-second capture segments and the previous segment's context, and attaches a bounded prior assessment when the alert link lacks clinical exchanges. Its [integration guide](CLASSIFICATION_INTEGRATION.md) describes the record fields and reproduction commands.

## Verified classifications

All ten medical endpoints had current, fully observed assessments before attacks and again afterward. The seven uniquely supported categories were recovered at both points.

| Endpoint | Before attacks | After attacks |
|---|---|---|
| Pump, 10.77.20.20 | infusion_pump | infusion_pump |
| CT, 10.77.20.30 | ct | ct |
| Ultrasound, 10.77.20.40 | ultrasound | ultrasound |
| MRI, 10.77.20.70 | mri | mri |
| Lab analyzer, 10.77.20.60 | lab_analyzer | lab_analyzer |
| Ventilator, 10.77.20.90 | ventilator | ventilator |
| Dialysis, 10.77.20.100 | dialysis_machine | dialysis_machine |
| Bedside monitor, 10.77.20.50 | unknown, shared heart-rate evidence | unknown, shared heart-rate evidence |
| ECG monitor, 10.77.20.110 | unknown, shared heart-rate evidence | unknown, shared heart-rate evidence |
| Portable X-ray, 10.77.20.80 | unknown, shared DX evidence | unknown, shared DX evidence |

All six original scenarios completed with live alerts and independently corroborated packets. The pump-to-PACS event retained `infusion_pump`. Its clinical observation ended 79.69 seconds before the event. It retained its own clinical capture digest and frames, and separately identified the alert capture. PACS/EHR receiving services, the workstation, and scenario test senders remained unknown at the exact medical-category level. Their traffic does not establish membership in the ten medical categories.

The frozen histogram gradient boosting model was invoked. Seven medical assignments used the strong evidence rules in the selected fallback policy. This integration run establishes correct invocation and evidence handling. The earlier benchmark measures the incremental value of ML.

## Evidence, failure behavior and limits

The full local run contains `normal_classification` and `final_classification` in `results.json`, periodic `clinical-samples.json`, `classification-verification.json`, raw alert and clinical evidence, the original controller run records, separate Module 1/2 packet proofs, and a sealed-inventory HTTP check in `dashboard-api.json`. The inventory HTTP endpoint and the saved pump attack record both expose `infusion_pump`. A prior HTTP sample captured a pending revision transition and is preserved as `revision-transition-api.json`. Periodic sampling does not establish uninterrupted current status, and some ten-second active intervals fall between samples.

Historical context is limited to the same source/session and five minutes after its clinical observation window ends. It is explicitly marked historical. New or expired evidence, later conflicting evidence, missing or altered retained captures and insufficient clinical observations cannot supply a supported category. Unit checks exercise those cases and prevent future-event evidence from entering an earlier batch. A packet-derived lab category does not authenticate a physical device or rule out address reassignment.

Existing regression suites passed 83 Module 1/2 tests with one environment skip, 38 Module 3 tests, 73 Module 4 tests and 25 Module 5 tests. Added checks passed for scenario source/stream identity (two tests), scenario-preserving deployment (two tests) and context history (five tests, extending the four cases already included in the 25-test Module 5 run). The independent verifier replayed the final context code on all saved live events and reproduced the attached categories. The final live project was closed with zero running nodes and zero active captures. The twelve original clinical path checks passed after attacks.

Earlier attempts remain recorded. Attempt 01 exposed the capture-context API mismatch. Attempt 02 established normal categories but encountered a transient analysis-transport failure before scenario dispatch. Attempt 03 exposed an implementation mistake: deploying the general hospital actor removed the scenario API. The corrected deployment uses the scenario controller's actor sources and changes only the HL7 coding-system field. Its scenario dependencies match the original source bytes, and a regression rejects the incompatible actor. Attempt 04 passed all six scenarios. The deployment retains prior startup commands. Unrelated workspace changes were preserved.
