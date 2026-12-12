# Live lab classification

The live inventory can run the final study's selected fallback policy alongside the conservative workflow assessment. Predictions describe an inferred category within the evaluated lab scope. Physical identity remains unverified. The registry's configured role is shown separately.

From the repository root, start Module 3 against the current Module 2 scope and retained captures:

```powershell
.\.venv\Scripts\python.exe -m module3 --state runs/demo/module3 --direct-links runs/demo/direct-links.json serve --upstream http://127.0.0.1:8878 --scope <current-scope> --port 8879 --interval 15 --live-assessment-root runs/demo/module2 --assessment-interval 1 --assessment-window 120 --assessment-model runs/module4-final-20261126/fitted --assessment-tshark 'C:\Program Files\Wireshark\tshark.exe'
```

`direct-links.json` maps observation-source names to the IPs of their directly attached endpoints. This selects the preferred observation view; it does not supply labels or model features. The optional `--assessment-model` enables category inference. Without it, the existing conservative workflow mode remains available, including the short 10-second workflow demonstration. Frozen category inference requires the evaluated 120-second window.

Before loading the local model, the adapter checks its SHA-256, inference-source digest, final-study version and scikit-learn version against its saved metadata. It uses the original feature order, selected model, temperature, threshold and evidence safeguards. It performs no fitting and reads no holdout data. The original study sources and artifacts are unchanged.

The dashboard's endpoint profile displays the final category, workflow, reason, observation coverage, decision basis, model top category and score, threshold, guarded model decision, version and supporting packet references. A rule decision can assign a category while the guarded model abstains; the model score always belongs to the model's top category. PACS/EHR receiver services and configured roles remain distinct from medical-category inference. The downstream handoff carries the same provenance only when current.

Inventory polling and assessment refresh have separate intervals. The 13-source live acceptance setup polls inventory every 15 seconds and refreshes assessments every second. Identical verified packet prefixes reuse bounded analysis caches. During a revision change, results can briefly be pending. At the end of the acceptance workload the collector seals its snapshot so all endpoints can be inspected consistently; this is recorded explicitly rather than described as continuing live traffic.

The assessment retains up to 64 MiB of verified raw capture copies beneath the selected capture root in `.module4-evidence`. This covers the period between Module 2 replacing a raw revision and Module 3 receiving the next inventory snapshot. Each result exposes the assessment copy path and original capture digest. Explicit `raw_retained: false` metadata still disables assessment. These copies preserve packet references without holding back monitoring ingestion.

The actor emits local measurement codes with the `99HIOT` coding system. `deploy_hospital_agent.py` deploys the reviewed actor/config source through stopped GNS3 node startup configuration and saves the previous startup commands. Every actor reports its source digest so an acceptance run can reject stale deployments.

```powershell
.\.venv\Scripts\python.exe 'Module 4/tools/deploy_hospital_agent.py' --output runs/<new-deployment-folder>
.\.venv\Scripts\python.exe 'Module 4/tools/verify_live_categories.py' --output runs/<new-test-folder> --seconds 300 --port 8904 --hold 300
```

The acceptance runner requires unoccupied captures. It runs the actual live Module 2 collector, Zeek/TShark processing, Module 3 HTTP synchronization, frozen category assessment and dashboard. Its dedicated GNS3 analysis transport compresses responses and checks full response lengths. It preserves captures and failures under the new run folder and restores the previous node/generator/project runtime state. The reviewed actor deployment persists.

For the current signals, the expected distinguishable categories are pump, CT, MRI, ultrasound, analyzer, ventilator and dialysis. Bedside/ECG heart-rate evidence is shared. Existing training examples also include ECG waveform reporting from both monitor categories. Digital X-ray storage is shared with a supporting fixed X-ray sender. These three categories retain explained abstentions. Adding ECG waveform or generic DICOM acquisition traffic alone does not establish unique identity. New distinguishing features require representative independent recordings and a new evaluation; the frozen model is not retuned for the demonstration.

The live assessment and Module 5 alert handoff also expose an optional `observed_roles` list. With a qualified observation window, repeated acknowledged DX storage can identify a digital X-ray image sender. Two successful `GET /health` exchanges on separate client-initiated TCP connections can identify an HTTP health-check client. Both roles refer to activity in the cited packets. Fixed X-ray systems can send the same images, and other clients can issue the same HTTP requests. Exact-category metrics use the separate `category` field. Archived assessments created before this change require replay to produce role evidence.
