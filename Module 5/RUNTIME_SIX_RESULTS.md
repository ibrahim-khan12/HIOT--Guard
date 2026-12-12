# Original six-scenario runtime verification — 3 December 2026

The subsequent [classification integration verification](CLASSIFICATION_FIX_RESULTS.md) establishes seven supported medical categories before and after attacks, and retains the pump category in its policy alert. The two sessions below remain the earlier transport and alerting evidence with unknown categories.

All six original Module 1 scenarios passed in each of two new recording sessions. The second session used the stream shutdown fix. Both ran the original controller, with all 12 normal hospital generators active. The controller serializes scenarios; this was not a simultaneous six-attack load test.

The [machine-readable proof](results/original-six-live.json) records both sessions, packet cross-checks, endpoint provenance, timing, configuration and exclusions. The final alerts are available at [the saved-results dashboard](http://127.0.0.1:8802/#alerts) while its local server runs.

| Original scenario | Final live alert | Scheduled active start to API observation |
|---|---|---:|
| Reconnaissance | Passed | 12.54 s |
| Pump to PACS policy | Passed | 5.20 s |
| Single-source UDP | Passed | 13.41 s |
| Dual-source UDP | Passed | 9.70 s |
| MQTT publishing | Passed | 11.50 s |
| ARP conflict | Passed | 11.64 s |

Each result requires a completed controller run, independent packet corroboration from Module 1 and Module 2, a live alert matching the expected source/target and active interval, matching packet SHA-256, existing supporting frames, and current Module 3/4 endpoint context from that same capture. All 12 clinical path checks passed after each session. The final dashboard exposes 7 grouped alerts and 14 supporting events. All 8 downloadable PCAPs passed SHA-256 verification.

The first complete session exposed a shutdown race: closing HTTPResponse while its reader unwound could print a traceback after monitoring stopped. The stream now wakes the socket, waits for the active read to finish under a lock, then closes the response. Three focused regressions, including 20 quiet chunked-HTTP closures, two existing stream tests, and six original scenario controller tests passed. The final full runtime session also completed with clean Module 1/2 logs and a closed project with no running nodes.

The earlier two-CPU attempt fell behind in Module 2 and correctly cancelled a scenario. It is retained as failed evidence. The successful sessions used four VM CPUs, unchanged 4 GiB RAM, four Module 2 workers, five-second analysis scheduling and 60-second segments. The original VM configuration is retained at runs/gns3-before-six-runtime.vmx. The dashboard port conflict in repeat setup was corrected before baseline collection; the runner now rejects occupied ports.

Raw evidence, databases, controller run logs, capture-matched inventory/classification traces and local reproduction scripts remain in runs/module5-original-six-live-20261203-05 and runs/module5-original-six-live-20261203-06. The runner is runs/runtime_six.py; independent verification is runs/verify_runtime_six.py. These run folders are git-ignored. Start the local runner with a fresh HIOT_SIX_OUT name, an authenticated sensor environment, and ports 8890/8891/8802 free. It uses the separate original Module 1 worktree at D:/FYP/module1-live-test.

The four Module 5 observation links cover all six scenarios; Module 2 collected all 17 scenario-profile links. Module 4 returned current assessments with unknown categories because workflow evidence was insufficient. These tests verify transport, inventory/context handoff and six rule behaviors. They establish neither category classification accuracy nor reliable encrypted-SMB/ransomware detection. The short normal baseline is not a general false-alarm estimate. API timing includes collection, processing, enrichment and polling; browser rendering was not timed.
