# Clinical device context in attack alerts

The connected pump demo loads `runs/module4-final-20261126/fitted` and requests the evaluated 120-second window. Its normal phase sends 66 clinical probes over roughly 132 seconds before introducing the unexpected connection. The model validates its saved artifact, source digest and scikit-learn version when loaded.

The six-scenario acceptance runner is `runtime_six_classification.py`. It uses the original Module 1 controller in `D:/FYP/module1-live-test`, the scenario-profile manifest and all 17 observation links. Module 2 exposes its recording instance and stream epochs to the original controller. Its 180-second segments allow a complete 120-second classification prefix before rotation. The previous segment also remains available to the monitoring pipeline during rotation.

Module 3 synchronizes continuously from the Module 2 HTTP discovery export. `ClinicalContext` runs the frozen Module 4 predictor through `LiveClassification`, with direct-link mappings used to select observation views. Registry names and roles are absent from the inference input. The runner waits until all ten medical endpoints have qualified observation windows before starting attacks. Seven categories are distinguishable in the evaluated profiles. Bedside monitor, ECG monitor and portable X-ray have shared evidence and retain `unknown`.

The live runner explicitly passes `config.registry("gns3")` through the `ClinicalContext(registry=...)` keyword to the same Module 3 inventory used by its HTTP API. Known hospital addresses therefore receive their configured names during the live session, without a temporary panel inventory. Unconfigured addresses retain `unregistered`. Omitting the keyword remains an explicit registry-free control. The frozen predictor and downstream classification handoff do not receive registry names or roles. The runner saves actual inventory API snapshots before and after attacks and rejects missing or incorrect name associations.

An alert on a quiet service link can lack the medical exchanges visible at the device's clinical link. `ClinicalContext.for_events` supplies the most recent qualified assessment whose observation window ended before every event in the batch. It accepts evidence only from the same sensor/session and for at most 300 seconds after the window ended. This five-minute bound is an explicit integration policy. It describes recent network-endpoint context and does not authenticate physical identity or guarantee an address has not been reassigned. New sessions cannot inherit it. A later qualified unknown assessment supersedes an earlier category. Expired or absent evidence returns unknown.

The attached record uses `assessment_state: historical` and `context_relation: prior_observation`. It retains the clinical capture SHA-256, observation interval, inventory revision, model metadata and frame references. `alert_capture_sha256` links it to the separate alert recording. Both captures are retained in the evidence directory and are downloadable through the Module 5 dashboard. The dashboard displays the prior evidence age. The original Module 3 assessment can remain current for its inventory revision while the alert attachment describes the earlier observation explicitly.

The Module 2 sensor adapter in `clinical_monitor.py` uses the existing isolated GNS3 Zeek worker and local TShark. It retries interrupted read-only analysis requests up to three times. The controller still requires healthy capture streams when it starts and checks each scenario. It cancels a scenario if those conditions fail.

## Run and verify

From the repository root, with the existing scenario controller, isolated sensor manifest, fitted artifact, project dependencies and local GNS3 server available, deploy the qualified normal actor messages while their project is stopped. The deployment saves prior startup commands and updates the 16 hospital actors. Scenario generator nodes keep their existing startup commands.

```powershell
.\.venv\Scripts\python.exe 'Module 4/tools/deploy_hospital_agent.py' --manifest runs/gns3-hospital-scenarios-v1-manifest.json --source-root D:/FYP/module1-live-test --output runs/<new-deployment>
$env:PYTHONPATH='.;Module 5'
$env:HIOT_SIX_OUT='<new-run-folder-name>'
.\.venv\Scripts\python.exe -u 'Module 5/runtime_six_classification.py'
.\.venv\Scripts\python.exe 'Module 5/verify_classification_runtime.py' runs/<new-run-folder-name>
.\.venv\Scripts\python.exe 'Module 5/verify_registry_runtime.py' runs/<new-run-folder-name>
```

Ports 8890, 8891, 8803 and 8905 must be available. The runner preserves the earlier failed runs, writes classifications before and throughout attacks, checks the original clinical paths afterward, and restores the initially closed scenario project. The dashboard processes retained alert evidence. The separate inventory dashboard at port 8905 shows actual Module 3/4 results during the run. A completed run and its packet verification provide live integration evidence for the lab profiles. They do not replace the independent classification benchmark.
