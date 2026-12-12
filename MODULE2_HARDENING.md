# Module 2 Operational Hardening

Date: 18 October 2026. Existing local changes and recordings are preserved. No commit or push is part of this task.

## Implemented Changes

- Bounded rolling capture windows with previous-window context, two analysis workers, persistent SSH connections and leased isolated sensor containers. Combined snapshots acknowledge both byte watermarks instead of processing the same previous segment twice.
- Indexed endpoint/time lookups for exact replay matching. A 3,128,028-byte, 17,864-frame retained capture took 55.8642 seconds to normalize before this change and 1.6991 seconds afterward in isolated profiler runs. This is one sample, not an end-to-end guarantee.
- Rate-limited receiving telemetry: all chunks enter the capture spool while ordinary health writes occur at most once per source per second. Errors and completed analyses remain explicit.
- A serialized SQLite writer with a bounded page cache, transactional canonical view, keyset flow pages, capture pages and streamed JSONL. Unchanged completed flows avoid rebuilding unchanged evidence groups.
- Verified raw archival under pressure: copy, check SHA-256, publish the reference, then remove the previous copy. Pending/offline evidence stays protected. Full budgets remain visible and retryable instead of permanently stopping the supervisor.
- Explicit analytical-history archival verifies a SQLite backup before pruning eligible closed live scopes. This is opt-in maintenance; historical analytical data was not automatically deleted.
- SSH channel polling drains stdout/stderr under a deadline and output cap without detached reader threads. Tool results transfer as one bounded, validated tar bundle. Owned leased containers renew and close normally.
- Bounded persistent health-transition and analysis-timing journals, per-stage timing and stale-source reporting.
- Exact full-packet replay matching covers identical UDP, ICMP or midstream TCP observations. Truncated packets cannot establish replay identity. Ambiguous observations remain separate.
- Empty rotated headers no longer trigger reanalysis of already-processed context; a regression test covers this idle-window case.
- Quiet-link health uses a monotonic pending-work timer, reset by committed analysis progress. A packet arriving after a long idle period gets a fresh grace period; pending work without progress for more than 60 seconds still reports stale. The failed preliminary observation is retained in `sustained-idle-timer-failure.json`.
- With the user's approval, only the GNS3 VM was upgraded from 1 CPU / 2 GB to 2 CPUs / 4 GB. Its powered-off configuration was backed up before editing; Linux confirmed 2 CPUs and 3,910 MiB of usable memory. Other VMs were not changed.

## Evidence

Runtime evidence is ignored by Git, under `runs/module2-hardening-20261018/`.

- `acceptance-report.json`: repeated actual-tool capture, provenance, duplicate, malformed-input, browser-independent collection and reader/SSH recovery checks.
- `unit-tests-final.txt` and `module1-regressions.txt`: regression transcripts; use the final summaries for actual counts.
- `browser/browser-report.json`: desktop/mobile checks, pagination, keyboard evidence selection and a real filtered JSONL download.
- `acceptance-final-offline.json`: final saved-capture run, 7/7 checks passed, with 368 TCP connections (152 CT + 216 pump), no offline parser findings, Zeek 8.0.10 and TShark 4.4.19.
- `browser-final/browser-report.json`: 7/7 browser checks passed after restart; the filtered pump HL7 export contained 2,125 records from the retained history.
- `unit-tests-final.txt`: 87 Module 2 regression tests passed. `module1-regressions.txt`: 27 Module 1 tests passed.
- `independent-byte-checks-final.json`: 3 retained hashes verified, 608 DICOM events and 282 HL7 events checked independently against saved packet bytes; SQLite integrity passed.
- `warmup-after-resource-upgrade.json`: the original live scope recovered to 13/13 readers, with no stale sources or collector errors, without deleting the preserved backlog.
- `profile-baseline-transcribed.json`: baseline timings transcribed from the completed original profiler output. `profile-result.json` contains the indexed repeat's complete metadata and timings.
- Preliminary `sustained-service.json`, `sustained-service-v2.json` and warm-up files preserve unsuccessful observations. They must not be described as successful sustained evaluation.

## Final Sustained Observation

`sustained-steady-state.json` records 905.6 seconds of the normal 13-link hospital workload after restart recovery, with no browser required by the collector. The VM had 2 CPUs / 4 GB, with two analysis workers and 30-second rolling windows.

| Check | Measured result |
| --- | --- |
| Reader availability | 13/13 throughout all 90 samples |
| Unexpected tool / capture errors | 0 sampled |
| Snapshot latest-packet to committed-record freshness | 316 samples; median 3.76 s; p95 20.54 s; maximum 73.08 s |
| Provisional p95 <= 60 s target | Passed |
| Sampled service working memory | Maximum 101.99 MiB |
| Uninterrupted collector health | Failed: 10/90 samples contained pending-source stale warnings |
| Overall strict sustained check | Failed; not accepted as complete operational sign-off |

Snapshot freshness does not measure every packet's waiting time or the full inter-analysis gap. All readers staying connected does not prove that no packets were lost. Intermittent queued-source delays beyond the 60-second engineering threshold remain a performance issue to resolve before final Module 2 acceptance. Do not raise the threshold or omit these samples merely to obtain a pass.

`final-environment.json` records source hashes and resource/window settings. `clinical-paths-final.json` records all 12 normal clinical-path probes succeeding after the upgrade, including synthetic DICOM C-ECHO/C-STORE and HL7 ACKs. The last disk check showed about 2.3 GiB free on D:, so longer recording sessions require more storage headroom. No historical recording or unrelated VM was deleted.

Short lab tests do not establish hospital-scale or multi-hour reliability. The corrective work is substantial, but this result does not justify claiming that every Module 2 issue is resolved.

## Reproduce

```powershell
.\.venv\Scripts\python.exe -m unittest test_module2 test_module2_hardening -v
$env:IOMT_INTEGRATION='1'
.\.venv\Scripts\python.exe -m unittest test_live -v
.\.venv\Scripts\python.exe verify_module2.py --captures <saved-capture-folder> --state <separate-test-state> --live --sensor-recovery --output <new-report.json>
.\.venv\Scripts\python.exe evaluate_module2_service.py --seconds 900 --state runs/module2 --freshness-target 60 --output <new-sustained-report.json>
```

Supply SSH access through the process environment or a configured key, never committed credentials. Separate test states need a verified known-host record and pinned sensor lock.

## Visibility Boundaries

Analysis is still windowed, not continuous stateful Zeek streaming. Retained context is finite; longer exchanges can be incomplete. Exact replay matching requires identical complete captured records, while SYN matching needs TCP evidence. Unmatched counts are not proven unique hospital-wide sessions. GNS3 capture-drop counters remain unavailable. These limits cannot be resolved by inventing missing packet evidence.

Budgets are finite; offered load above analysis capacity can still produce backpressure. Archives require an operator retention policy and adequate disk space. Classification, threat decisions, clinical authorization and firewall enforcement remain outside Module 2.
