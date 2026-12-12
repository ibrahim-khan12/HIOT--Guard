# Module 2 sustained-health follow-up

The saved 905.6-second, 13-link run in `runs/module2-hardening-20261018/sustained-steady-state.json` **failed** the strict uninterrupted-health check. All 13 capture readers remained connected and the snapshot freshness p95 was 20.54 seconds, but pending-source age exceeded 60 seconds in 10 of 90 samples. The degraded periods appeared around 61–68, 223–239, 312–363, and 743–758 seconds after start. Several sources became stale together. This is consistent with analysis backlog, but the report alone does not prove whether tool execution, scheduling, storage, or another resource caused it.

The implementation has two analysis workers for 13 sources. Each worker processes its assigned sources serially and checks pending age from the last committed progress. Do not increase the 60-second threshold just to make the result pass. The previous failed report and the fresh run must both remain available.

## Investigation and acceptance plan

1. Start the authorized GNS3 VM and confirm its current private IP, the prepared hospital topology, 13 readers, disk headroom, pinned sensor versions, and clean clinical paths. Preserve the existing `runs/module2` state and captures.
2. Measure per-source pending age and the already recorded per-stage analysis timings during the normal 13-link workload. Identify where work queues build up before changing worker count, window size, or scheduling. Record CPU, memory, disk, and sensor errors alongside timing.
3. Make the smallest justified scheduling/performance correction, with a regression test for the identified cause. Retain a source hash and an exact configuration record.
4. Repeat the **full 900-second** run, saving to a new report path. Accept only if all 13 readers stay available, every sampled collector state is `running`, there are no unexpected errors, analyzed data advances, and p95 snapshot freshness is at most 60 seconds. Report maximum pending age and any remaining packet-loss visibility limit separately.
5. Recheck all 12 normal clinical paths after the sustained run. If any gate fails, mark Module 2 sustained acceptance failed and explain it in the presentation.

From the repository root, with Module 2 already running on `http://127.0.0.1:8878` and the GNS3 sensor reachable, use a new output name:

```powershell
.\.venv\Scripts\python.exe evaluate_module2_service.py --seconds 900 --state runs/module2 --freshness-target 60 --output runs/module2-evaluation-20261130/sustained-repeat.json
```

The `evaluate_module2_service.py` report tests collector state at sampled intervals and latest-packet-to-committed-record snapshot freshness. It does **not** measure every packet's wait time, prove zero capture loss, or validate a threat detector. A successful rerun is a lab-service result, not hospital deployment readiness.

## 30 November 2026 reruns

The local Module 2 API initially refused connections and the GNS3 VM was off. The existing VM was started; its controller, pinned sensor connection, topology and 13 capture readers were verified. The first rerun against the old `runs/module2` database stopped after five samples when the evaluator's SSH session reset. The partial `runs/evaluation-readiness-20261130/sustained-repeat.json` and console transcript preserve that interruption. The older database contained over 247,000 canonical flows. A concurrent Module 3 live assessment also saw stale pending sources in that run.

| Run and evidence | Duration / health | Freshness and clinical paths | Interpretation |
| --- | --- | --- | --- |
| Historical hardening baseline: `runs/module2-hardening-20261018/sustained-steady-state.json` | 905.6 s; 10/90 degraded samples; failed | p95 20.54 s | Historical large-state/workload failure remains valid. |
| New database on the *existing* GNS3 capture filenames: `runs/evaluation-readiness-20261130/sustained-fresh.json` | 902.8 s; 0/118 degraded samples; 13/13 readers; passed | p95 4.30 s; 12/12 post-run clinical probes passed in `clinical-probes-post.json` | Good service result, but a new reader could replay packets already in the existing GNS3 PCAP files. Do not describe the packet source as a wholly fresh capture. |
| New database on *uniquely named new* GNS3 capture files: `runs/evaluation-readiness-20261130/sustained-clean-captures.json` | 906.7 s; 0/120 degraded samples; 13/13 readers; passed | p95 3.52 s; maximum 9.18 s; 12/12 post-run probes passed in `clinical-probes-clean-post.json` | Clean isolated 13-link normal-workload acceptance. Twelve normal sources produced analyzed flows; the unregistered endpoint's thirteenth reader stayed quiet. `fresh-capture-rotation.json` records the 13 new filenames. |

The final clean run gives a defensible lab-service pass for this configuration: two analysis workers, 30-second rolling windows, a fresh monitoring database, uniquely named GNS3 capture files, and no simultaneous Module 3 live assessment. **It does not explain or erase the historical stale-source failure on a large existing state.** No Module 2 scheduling code was changed in these reruns. Re-test a long-lived state and concurrent downstream assessment before claiming uninterrupted operation at that load. GNS3 capture-drop counters remain unavailable, so neither pass proves zero packet loss.
