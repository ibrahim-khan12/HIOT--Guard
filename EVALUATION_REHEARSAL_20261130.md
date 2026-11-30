# Modules 1–4 rehearsal record — 30 November 2026

Repository: `D:\FYP\iomt-live`, branch `module-4`, base commit `9e84427362c0c95d39094515d1274380861ca90e`. This was a **dirty working tree** containing earlier local Module 2 and Module 5 work plus the evaluation documents/scripts in this review. It is not a tagged release or a hosted CI result. All `runs/evaluation-readiness-20261130/` evidence is local and ignored by Git.

## Connected short demonstration — passed

The prepared GNS3 2.2.61 hospital project ran on the private VM. `fresh-capture-rotation.json` records 13 new uniquely named actor-link PCAP files, leaving the earlier filenames intact. With normal generators paused, two fresh clinical requests were sent from GNS3 and succeeded. Module 2 had 13 active readers and five initial observed flows on the new capture scope. `connected-trace-clean.json` returned `passed: true` for both paths:

| GNS3 request | Module 2 packet-backed flow | Module 3 asset | Module 4 live result |
| --- | --- | --- | --- |
| Pump `10.77.20.20` → EHR `10.77.30.40` | Confirmed HL7/MLLP; flow `66cf86deb0e0cf66dba9a290e4164bfff5d76f31338d7d483778311ee00c0bcf`; cited frames 4 and 6 | Observed transmitting; last-seen advanced after probe | `current`, category `unknown`, reason `insufficient_observation_coverage` |
| CT emulator `10.77.20.30` → PACS `10.77.30.30` | Confirmed DICOM; flow `e27223efe7d41c5ea08c2a3efdcde0ac35b06ac79a320dfe04b1aed3186c110d`; cited frames 4 and 6 | Observed transmitting; last-seen advanced after probe | `current`, category `unknown`, reason `insufficient_observation_coverage` |

The demo's live assessment window was 10 seconds; one short request cannot establish a physical medical-device category. The final Module 4 study uses a **different 120-second endpoint-session window** and its saved scorecard must be presented separately. `connected-trace-clean.json` includes exact capture IDs, asset IDs, timestamps, reasons and limitations. `clean-isolated-probes.json` contains the service replies.

An earlier attempt with continuous 12-source traffic and older GNS3 capture filenames reached Module 2 and Module 3 but left Module 4 `pending` within the trace deadline; `connected-trace-long.json` preserves `passed: false`. Later endpoint views showed unavailable retained raw evidence. This is a real freshness/retention limitation for a long-lived concurrent pipeline, not a result to hide.

## Module 2 endurance — clean-capture pass with a remaining large-state risk

`sustained-clean-captures.json` records a **906.7-second** normal workload on the uniquely named GNS3 PCAPs, with two analysis workers and 30-second rolling windows. All **120/120** collector samples were `running`, all **13/13** readers remained connected, and the 12 normal sources produced analyzed observations; the unregistered link was quiet. Latest-packet-to-committed-record snapshot freshness was **3.52 seconds p95**, **9.18 seconds maximum**, below the provisional 60-second p95 target. Maximum sampled service working memory was **93.8 MiB**. The report's `passed` and `freshness_passed` flags are both true. `clinical-probes-clean-post.json` records **12/12** successful fresh application probes after the endurance run.

The historical `runs/module2-hardening-20261018/sustained-steady-state.json` remains a **failed** 905.6-second check with 10/90 degraded samples. The clean pass used a fresh state and no simultaneous Module 3 live assessment; it does not explain the older large-state problem. The first 30 November retry against the old state was interrupted after five samples by a sensor SSH reset and remains incomplete. A separate new-database run on old GNS3 capture filenames passed 902.8 seconds, but it cannot establish an uncontaminated packet source because those filenames were already in use. GNS3 capture-drop counts were unavailable in all these runs; no zero-loss claim is made.

## Regression and handoff checks

| Current local check | Result | Evidence |
| --- | --- | --- |
| Modules 1–2, including hardening | 114 ran; 113 passed; one environment-dependent skip | `module1-module2-tests.txt` |
| Module 3 | 32 tests passed | `module3-tests.txt` |
| Module 4 | 64 tests passed | `module4-tests.txt` |
| Saved-capture Module 2→3→4 handoff | Seven playback endpoints and current/pending/unavailable/restored contract checks passed | `handoff.json` |

The Module 4 unit discovery and optional Module 2 hardening suite were committed as `33809ef` and exercised by GitHub Actions. The hosted Python job passed. The first hosted browser job failed because its synthetic Module 3 fixture does not provide a Module 4 category, but its assertion expected one. The corrected check verifies observed protocol facts, the configured IP-based registry association, and explicitly unverified physical identity. All 16 checks passed locally in Chrome; `browser-ci-fix/report.json` retains that result. A new hosted run is required to close the browser gate.

## End state and presentation limits

All normal generators were paused, Module 2 capture and local services were stopped, the 13 GNS3 link captures were stopped, and the VM started for this work was shut down. The saved PCAPs, JSON reports and test transcripts remain on disk. To repeat the live sequence, follow `EVALUATION_DEMO.md` and choose a new demo folder/capture prefix.

This rehearsal verifies a lab-only Modules 1–4 path. It does not verify a physical medical device, zero packet loss, the proposed CVE/DRAP work, a completed Module 5 detector, final safety-policy enforcement, or hospital deployment. The revised proposal's module numbering and the current implementation map must be settled with the supervisor using `EVALUATION_TRACEABILITY.md`.
