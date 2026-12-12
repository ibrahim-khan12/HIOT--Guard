# HIoT-Guard integrated evaluation console

## Presentation improvements (9 December)

The default presentation was subsequently condensed: the persistent status strip is removed; Module 1 keeps one visible packet activity graph and the original service receipts; topology is reached through its dedicated page. Module 2 combines its metrics in one fixed group, retains its live-update stability fix, and collapses measurement explanations. Module 3 applies the hospital segment filter to its original inventory table (including pagination and existing query filters), rather than displaying a duplicate endpoint list. Silent-node and recording checks remain under Evidence and health. Module 4 uses separate Current assessments and Labeled evaluation tabs and omits empty group cards. Module 5 shows a compact profile/enabled-count row, with methods on the dedicated page and an expandable SMB limitation. Technical evidence and original module controls remain accessible.

The updated presentation at `http://127.0.0.1:8936/?run=live&page=testbed` shares the active practice session with its existing owner at port 8935. This avoids restarting the lab while the console presentation is updated. For this deployment start the presentation with `HIOT_CONSOLE_OWNER_PORT=8935` and `python -m panel_console --port 8936`; keep the original owner running. Without that environment variable the console owns its own rehearsal as before. The forwarding destination is fixed to loopback port 8935 and preserves same-origin action validation.

Shared presentation code lives in `presentation.js`, `enhancements.js` and `native-insights.js`. The changes retain the module entry points and polling controls. Live/saved status, session identity, retained packet time and profile are shown persistently. Medical candidates are grouped separately from services and other addresses; classification coverage is explicitly not accuracy. Assessment details retain the technical reason and supporting frame references. Unknown and unverified states use uncertainty colours. Silent-node summaries distinguish configured registry entries from address observations.

Module 1 adds selectable packet-sample ranges and controller onset/end annotations when those times are supplied, plus compact hospital segment details. These are samples retained by the display buffer, not a whole-capture PPS or completeness claim. Module 2 shows protocol participation and connection-start rate for the labelled observation window, with scoped SHA-256-checked original-flow capture downloads when retained. Capture health is separate from measured loss. Module 5 shows enabled methods and experimental SMB status; recorded alert views graph retained count, CUSUM, threshold and distinct-source snapshots. Continuous non-triggering CUSUM bins are not stored by the present event reports and are not reconstructed by the UI. Selecting a scenario restricts its graph to the recorded scenario interval. A grouped alert without scenario selection can span multiple episodes. Evaluation summaries retain the recording counts, profile identity, false-alert exposure and study limitations.

Validation: `python -m unittest panel_console.test_scenarios panel_console.test_flow_evidence` (9 tests), `node --test panel_console/test_presentation.cjs` (3 tests), plus JavaScript/Python syntax checks. Chrome checks covered live module pages, all six enabled buttons, segment filtering (10 medical and 2 services addresses), silent registry visibility, saved/live classification, retained UDP decision charts and the three-recording external scorecard. These presentation checks do not replace fresh acceptance of all six runtime scenarios; the fresh practice recording has separately recorded its single-source UDP detection.

Open [the local presenter console](http://127.0.0.1:8935/). From `D:\FYP\iomt-live` start it with one PowerShell command.

```powershell
.\.venv\Scripts\python.exe -m panel_console
```

The initial selection is the saved six-scenario hospital run. Select **Live hospital testbed** to see current service availability and operate the clinical rehearsal. The topology can show a configured reference when the VM is offline. Selecting an external study keeps that study visible above the hospital reference topology.

## Individual scenario cards

On **Live hospital testbed → Hospital testbed**, start normal clinical traffic and wait for the owned capture and frozen observer profile to become ready. Six cards each provide a separate Run button: workstation reconnaissance, pump-to-PACS, single-source UDP, two-source UDP, MQTT publishing, and ARP conflict. Only one request is accepted at a time. The original controller retains its fixed targets, isolation checks and bounded workloads (UDP: 25 PPS per sender). These controls do not activate the revised UDP guard profile or its 300 PPS rate-study workload.

Cards show dispatch/running/packet-verification progress, controller completion, packet coverage and detector outcome. A completed controller run alone does not establish detection. After both packet proofs and a matching event are indexed, the card exposes **View alert**, **Inspect packets**, and **Open endpoint context**. The context link opens the registry and clinical handoff attached to that event. Nonmedical actors may retain an unknown medical category.

Each repeat has its own request ID, controller run ID and proof files. Completed request IDs are retained to prevent retry dispatch. Normal traffic and observation continue between selections; End practice session restores the lab after the bounded operation finishes. Starting another operation does not reset the native module charts. Old results remain explicitly labelled as the last saved session when no owned practice is active.

Run `python -m unittest panel_console.test_scenarios` for queue, repeat-request and evidence-gating regressions. Live validation requires the dedicated project to be closed before starting the owned session and all rehearsal ports free. UI and mocked control tests are separate from a fresh GNS3 acceptance run.

## Presenter walkthrough

Select **Live hospital testbed** in the run selector to use the original dashboards inside the console. **Overview → Modules 1–5** and the sidebar both lead directly to each module. Hospital testbed shows the packet-activity chart, medical generators, protocol counters and service receipts. Passive monitoring shows the connection history, protocol summary and capture health. Asset inventory and Device classification open separate views of the shared asset service. Security alerts shows the native timeline, detector coverage and endpoint evidence. The local `/module/1/` through `/module/5/` routes mount these views and forward read-only telemetry requests to their respective services. Session actions use the console's clinical controls. Saved-run pages show recording-specific distributions and packet evidence.

The live shell updates status in place while each module refreshes its own observations. A normal session started through the console stays available for practice until the presenter chooses End practice session. Normal observation resumes after the pump check. Use `node panel_console/verify_module_views.cjs` during a running session to check the five module pages and chart continuity in Chrome.

1. **Overview → Clinical exchanges → Inspect exchange.** Open the successful HL7 acknowledgement and DICOM C-STORE response. Read the sender, receiver and original request/reply frame numbers. Use **Download original capture** to open the matching PCAP in Wireshark. Each frame number is local to that capture.
2. **Hospital testbed → Recorded scenario → pump-to-pacs.** Read the controller receipt and expand both packet corroborations. Select **View alert**. The pump contacted PACS at `10.77.30.30 TCP/11112`. Its enrolled outbound policy permits the EHR at `10.77.30.40 TCP/2575`. Open **Inspect supporting packets**, then return to the alert. Open the pump asset link. The registry association and clinical category have separate sources. **Assessment attached to this alert** reports the age and capture used at decision time. **Detector settings** opens the rule for this recording.
3. **Evaluation → GNS3 UDP rate study.** In the two 300 PPS rows open **View alert**, then **Inspect supporting packets**. Expand the supporting frames and download the case capture. Browser Back twice returns to the selected study. Compare 3.625 s single-source and 3.250 s two-source. Across 300 and 600 PPS cases the range was 3.10–3.63 s on the packet clock. The 25 and 100 PPS cases missed in both configurations. The nine recordings share one three-node lab group.
4. **Evaluation → External UDP comparison.** Read the two profile digests and their detector counts on the same files. The reviewed benign exposure was 14,205 seconds (3.946 hours). Grouped alerts fell from 34 (16 single-source, 18 multi-source) to one single-source alert, or 8.62 to 0.25 per reviewed hour. Three previously inspected external recordings support a retrospective comparison. A file-level attack label supplies no independent onset for a delay measurement.
5. **Evaluation → Six-scenario hospital run.** Six sequential scenarios have both packet proofs and the expected detector. The run has seven grouped alerts. The two UDP rules can both trigger in a scenario. The pre-scenario alert snapshot had zero entries. The separate archived benign pump recording carries its own reviewed exposure. The source report also records an unavailable ECG assessment. Category availability and behavior detection have different acceptance criteria.
6. **Live hospital testbed → Hospital testbed → Start normal clinical traffic.** The dedicated project must be reachable and closed and the rehearsal ports free. Allow time for the passive collector and clinical sample. Once available, choose **Inspect normal clinical exchanges**. Return to the live hospital page and select **Run pump-to-PACS check**. The controller issues the bounded lab communication check while the observer evaluates the captured packets. After completion use **Open pump-to-PACS evidence**. The integrated live controls cover these two clinical actions. The six previously executed scenarios are available through the recorded scenario selector.

## Evidence needed on the presenter machine

The console reads the primary checkout's working files, including the current Module 3 theme. The original captures, databases, trained model, run manifests and generated verification output are local-only. Preserve directory structure when transferring evidence. Keep management credentials on the presenter machine. The **Presenter evidence** section gives the availability and path for each selected study.

| Selection | Required inputs relative to the primary checkout unless indicated |
| --- | --- |
| Main hospital recording | `runs/module5-registry-recheck-20261205-01/` including results, per-scenario receipts and proofs, `evidence/`, `corroboration-captures/`, `module2-service/` and `clinical-context/`. The runtime scorecard, freeze and reviewed benign scorecard are in `Module 5/results/`. |
| Separate GNS3 rate study | `runs/udp-guard-gns3-20261207-02/case-00` through `case-08`, each with its local result, replay and spool PCAP. The compact scorecard and guarded profile are in `Module 5/results/`. |
| CICIoMT2024 | Comparison and freeze artifacts in `Module 5/results/`. Revised event reports in `runs/udp-guard-20261207-final/`. The three original test PCAPs remain in the current user's Downloads folder. The scorecard is readable when an original capture is absent. |
| New clinical recording | `runs/integrated-panel/clinical-<session>/` including the normal or final index, results, packet proofs, clinical assessment prefixes, alert DB and evidence. Each session gets its own stable URL. |
| Live prerequisites | GNS3 VM from `D:\FYP\GNS3 VM\GNS3 VM.vmx`, verified hospital manifest in the Module 1 checkout, existing sensor manifest in `runs/module4-stage2-pilot-20261124/`, fitted classifier in `runs/module4-final-20261126/fitted/`, local TShark, the project Python environment and available service ports. |

## Service architecture and provenance

| Responsibility | Observed source / entry point | Local rehearsal port |
| --- | --- | --- |
| Module 1 controller | `D:\FYP\module1-live-test` · `module-1` at `459462a` · `server.py` | 8890 |
| Module 2 passive collection and parsing | Primary checkout · `Module 5/clinical_monitor.py` wraps the Module 2 collector and the existing analysis sensor | 8891 |
| Module 3 registry / Module 4 category assessment | Primary checkout · `classification_context.ClinicalContext` with Module 3 inventory HTTP handler and the Module 4 fitted artifact | 8905 |
| Module 5 observer and alert API | Primary checkout · `live_capture.poll` with `dashboard.py --serve --follow` | 8835 |
| Integrated local console | `D:\FYP\iomt-live` · `module-5` at `d75d876` plus working-tree changes · `python -m panel_console` | 8935 |

The historical worktrees inspected were `module2-docs` at `0e3cb89`, `module3-docs` at `a3dedc4`, `module4-docs` at `cf60a17` and `readme-main` at `0892aa4`. Existing module entry points remain available. Each alert links to the profile stored with its recording. Sources on the methods page establish algorithm or protocol provenance. Project thresholds, deployment assumptions and empirical validation are identified there.

## Console API

| Route | Meaning |
| --- | --- |
| `GET /api/runs` | Named studies, live controls and session-specific clinical recordings. |
| `GET /api/run?run=…` | Scoped clinical, flow, inventory, alert, scenario, capture and evaluation records. |
| `GET /api/methods?run=…&profile=…` | The selected profile's enabled rules, assumptions, equations, local threshold values, references and validation. |
| `GET /api/evidence?run=…&id=…` | Allowlisted original capture. The server checks SHA-256 before delivery. |
| `GET /api/topology`, `GET /api/live` | Allowlisted project summary, segment and link observations, current service probes, last data, capture state, controls and receipts. |
| `POST /api/action?run=live` | Same-origin normal clinical session and scoped pump-to-PACS check. |
| `POST /api/review?run=…` | Acknowledge or resolve the selected grouped alert. Resolution requires a reason. Reviewer edits persist in `runs/integrated-panel/reviews.sqlite`. Original study results remain reproducible. |

The recording, controller run, scope, endpoints, event interval, capture digest and original frames bind the clinical scenario to its alert. The asset join additionally uses the recorded asset ID and scoped classification handoff. For unknown or missing clinical evidence the display retains the reason when available. An unavailable original capture or incomplete proof yields an explicit evidence limitation. A successful controller receipt alone does not establish a detection.

## Acceptance and reproducibility

- **Fresh browser rehearsal, 8 December 2026.** Chrome drove the normal and pump-to-PACS controls in session `clinical-0484e925bf404484b6d769b8aa8aaf0e`. The presenter opened normal clinical evidence before requesting the policy check. HL7 request frame 9 received its acknowledgement in frame 11. DICOM request frame 17 received its successful response in frame 21 in a separate capture. The normal snapshot had zero grouped alerts. Module 5 opened the expected pump policy alert with supporting frame 899. Modules 1 and 2 independently corroborated the packets in their captures. The Module 4 handoff recorded `infusion_pump` from a clinical window ending 48.19 seconds before the event. All 12 post-scenario receipts succeeded and the hospital project returned to its closed state. The compact evidence record is in `runs/integrated-panel/clinical-walkthrough.json`.
- **Saved evidence.** Run `node panel_console/verify_browser.cjs` with local Chrome and the Module 3 Playwright dependency. It starts a separate loopback server with a temporary review database. The report and desktop/mobile screenshots are in `runs/integrated-panel/browser/`. Checks cover all eight pages, clinical pairs, verified PCAP downloads, both 300 PPS cases, hospital packet-to-asset navigation, profile selection, isolated review state, duplicate endpoint IPs, invalid capture joins, an unavailable live backend, browser back and a 390-pixel viewport.
- **Live evidence.** The clinical session `clinical-4c4a152c2fb54dc2a1828c428aa62067` exercised the original controller and connected collectors. The normal sample contained an accepted HL7 exchange at frames 10 → 12 and successful DICOM storage at frames 17 → 21 in separate captures. The pre-scenario alert count was zero. Pump policy evidence included frame 922. The pump's clinical category was `infusion_pump` from a 53.67-second-old assessment. Both packet proofs and all 12 post-scenario clinical receipts passed. The original six-scenario results come from the separately identified hospital recording.
- **Repeat the live browser check** with the presenter console running and the dedicated project idle using `node panel_console/verify_clinical.cjs`. This starts one clinical session, observes both successful protocols, requests the pump policy check and saves `runs/integrated-panel/clinical-walkthrough.json` after checking the final event, packet corroboration and clinical receipts. The helper restores the testbed project after the rehearsal.
- **Regression suite.** From the primary checkout, set `PYTHONPATH` to the root and Modules 3, 4 and 5, set `TSHARK` to the installed analyzer, and run `.\.venv\Scripts\python.exe -m unittest discover -s "Module 5" -p "test_*.py"`. The run passed 39 tests. Python reported an unclosed SQLite connection warning during the existing test suite.
- **Scope.** The three studies measure different outcomes. One successful clinical run cannot establish a deployment-wide false-alert rate. Packet-clock delay measures traffic onset to detector decision. HTTP/dashboard delivery latency is a separate measurement. Encrypted SMB discrimination and real ransomware performance remain unvalidated. No containment or risk scoring is part of this console.


The unified module layout uses one visible application sidebar and a continuous page scroll. Module 3 and Module 4 view buttons are horizontal tabs inside the console. Module 5 uses the shared blue-teal palette, typography, cards and tables while retaining its timeline and detector charts. The original module scripts run in isolated documents with automatic height adjustment, preserving their event handlers and telemetry. Alert acknowledgement and resolution forward to the existing Module 5 service with same-origin validation. The standalone module dashboards retain their original entry points. Run node panel_console/verify_unified.cjs to check the five module layouts at desktop and mobile sizes. Screenshots are saved under runs/integrated-panel/browser/module-*-unified.png.

Display verification on 9 December 2026 corrected Module 1's inherited two-column shell, moved session details into a collapsible full-width row, and replaced viewport-based height measurement with the content wrapper's measured height. Waiting and unavailable Module 1 telemetry now has explicit text rather than displaying its initial zero counters as a measurement. Module 4 includes a live assessment table populated from registered inventory records and each asset's classification API. The labeled evaluation panel remains independently identified.

The strengthened unified browser check covers all five modules at desktop and mobile sizes, hidden secondary sidebars, Module 1's single-column container, stable content height, and simulated service failure. The separate live-display check verifies actual service responses, positive Module 1 packet counts, graph-document continuity, inventory records, live classification rows and browser errors. Reports and screenshots remain under runs/integrated-panel/browser/.





## Fresh-checkout live prerequisites

The integrated console intentionally uses the separate original Module 1 controller checkout. Create it with `git fetch origin` then `git worktree add ../module1-live-test origin/module-1`, or set `HIOT_MODULE1_ROOT` to an existing trusted Module 1 checkout before starting the console. The default is the sibling `module1-live-test` directory; no fixed drive is required. The child rehearsal inherits this setting. This is a dependency, not a bundled cloud lab.

Provision that checkout's authorized scenarios-v1 hospital lab following its Module 1 instructions. Its local `runs/gns3-hospital-scenarios-v1-manifest.json`, VM, images and management credentials are not delivered in Git. Keep the separate original services/ports described above. Saved studies additionally require their identified local `runs/` evidence; a source-only clone must show unavailable evidence until the presenter provides those files. Vercel sharing requires the local services, authenticated gateway and active tunnel; see REMOTE_SHARING.md for viewer and presenter access.
