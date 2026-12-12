# Connected Modules 1–4 evaluation demonstration

For the corrected 120-second lab-category path, follow [Module 4 live classification](Module%204/docs/live-classification.md). The short workflow-only sequence below remains a narrower demonstration and does not invoke the frozen category model.

This is a rehearsal script for the **implemented milestone**, not a claim that threat detection or containment is integrated. The live path is: GNS3-generated traffic → current Module 2 captured/parsed evidence → current Module 3 observed asset → current Module 4 conservative workflow/category assessment. The final 90-session classification scorecard is a separately recorded evaluation, not a prediction on every newly generated packet. The revised proposal uses a different module numbering and additionally promises vulnerability/recall correlation; use `EVALUATION_TRACEABILITY.md` to explain that open scope decision.

## Preflight (record pass/fail before the panel)

1. Record `git rev-parse HEAD` and `git status --short`; use a named, tested revision. Keep unrelated local changes out of the presentation claim.
2. Start the imported GNS3 VM and confirm its current private controller URL. Open the hospital topology and verify its actors and monitored links. The last recorded `192.168.209.142` address can change.
3. Confirm at least 13 lab readers can connect, the pinned Module 2 sensor/toolchain works, Wireshark TShark is installed, and D: has enough space for new captures. Confirm the Module 1 manifest points to this controller.
4. Run the current regression suites and record their results. Keep historical acceptance reports available separately. Do not claim the 15-minute Module 2 sustained test passed unless a new full report does.

## Live sequence

Open separate PowerShell terminals in the repository root. Use the repository's `.venv` Python and the **current private VM address**. First stop any active Module 1/2 capture readers. In GNS3, show the prepared actor nodes. Create a unique demo folder and rotate the 13 actor-link captures to new PCAP filenames; the old files remain intact. This prevents a newly connected reader from replaying a previous session's packets as if they were generated now:

```powershell
$labUrl = 'http://<current-VM-IP>'
$demo = 'runs/demo-<unique-date-and-time>'
New-Item -ItemType Directory -Path "$demo/module2" -Force
Copy-Item 'runs/module2/known_hosts' "$demo/module2/known_hosts"
Copy-Item 'runs/module2/sensor-lock.json' "$demo/module2/sensor-lock.json"
.\.venv\Scripts\python.exe evaluation_lab_traffic.py pause-normal --server $labUrl
.\.venv\Scripts\python.exe fresh_gns3_captures.py --server $labUrl --output "$demo/capture-rotation.json"
```

The trusted sensor SSH credential belongs in the **process environment**, never in this document or Git. In terminal A, start Module 2 with the newly prepared state, replacing the address placeholder:

```powershell
.\.venv\Scripts\python.exe -m module2 --state "$demo/module2" --sensor-host <current-VM-IP> serve --manifest runs/gns3-hospital-v2-manifest.json --port 8878
```

In terminal B, enable capture and require 13 active readers and zero initial flows before sending a clinical request:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8878/api/live' -Method Post -ContentType 'application/json' -Body '{"enabled":true}'
$monitor = Invoke-RestMethod 'http://127.0.0.1:8878/api/status'
$monitor | Select-Object scope,canonical_flows,collector
```

Open `http://127.0.0.1:8878/`. The monitoring view must show an advancing capture only **after** GNS3 generates traffic. A protocol name alone does not identify the physical device.

Get the current recording scope in another terminal:

```powershell
$scope = $monitor.scope
$scope
```

In terminal C, start Module 3 with the explicit scope and the new Module 2 capture root. The 10-second window is for this short live workflow demo; the final classifier's primary study window remains 120 seconds. Set the TShark path if it is not on `PATH`:

```powershell
.\.venv\Scripts\python.exe -m module3 --state "$demo/module3" serve --upstream http://127.0.0.1:8878 --scope $scope --port 8879 --live-assessment-root "$demo/module2" --assessment-window 10 --assessment-tshark 'C:\Program Files\Wireshark\tshark.exe' --module4-evaluation 'Module 4/docs/final-evaluation-scorecard.json'
```

With the normal generators paused, issue one synthetic pump request and one CT request. Their receiver replies are saved with timestamps. Wait for Module 2 to parse them, then run the trace check while the new raw capture is still retained:

```powershell
.\.venv\Scripts\python.exe evaluation_lab_traffic.py probe --server $labUrl --output "$demo/probes.json"
.\.venv\Scripts\python.exe evaluation_trace.py --probes "$demo/probes.json" --output "$demo/connected-trace.json"
```

Open `http://127.0.0.1:8879/`. Find the same pump and CT addresses. Show their observed presence and protocol/frame evidence; then show the current Module 4 category or explained `unknown`. In the 30 November clean rehearsal, two probes produced five observed flows and both decisions were current `unknown` because a short capture could not establish a physical device category. Show the final scorecard **separately**: both 120-second test cohorts reached 0.700 macro F1, and the ML fallback added no correct decisions beyond the rules. For additional normal activity, run `evaluation_lab_traffic.py start-normal --server $labUrl` and pause it afterward; do this **after** saving the clean trace because continuous updates can cause a pending assessment.

Finish by showing `EVALUATION_TRACEABILITY.md`: the passed functional checks, both historical and new sustained-health evidence, and the pending detection/response and vulnerability-context requirements. Do not trigger the old PoC attack/containment controls as evidence of a finished detector pipeline. Pause normal traffic, stop Module 2 capture through `/api/live`, and stop the local services when done.

## Rehearsal record

For the actual rehearsal, save a dated report under ignored `runs/` with: Git revision and dirty-file list; VM/controller and GNS3 project; Module 1 request and receiver receipt; Module 2 capture ID/frame/flow and timestamp; matching Module 3 asset ID; Module 4 assessment state/category/reason; scorecard path; API health; exceptions; screenshots; start/end times. A full connected rehearsal passes only if **one fresh generated request can be traced through all four stages** and the saved study remains clearly separated from that request. Stop traffic and services at the end and preserve the evidence.

If GNS3 is unavailable, use `Module 3/tools/verify_live_assessment.py` and the saved Module 4 evaluation for an **offline integration check**. Label it recorded playback, never live traffic. The existing `runs/module4-final-20261126/live-handoff-verification.json` records that narrower check; its consumer is a fixture rather than Module 5.

## Presentation timing

- 1–2 minutes: project goal and the Modules 1–4 milestone.
- 1–2 minutes: previous feedback and the now explicit implementation pipeline.
- 2–4 minutes: new module work, test plan, measured results and honest limits.
- Remaining time: the connected demonstration, then the classification scorecard and open gates.
