# Module 5 — Attack and behavior detection

The [UDP guard panel demo](UDP_GUARD_GNS3_RESULTS.md#open-the-panel-dashboard) replays the clinical control and both 300 PPS captures and opens their original packet evidence in the evaluation dashboard.

The [external UDP flood evaluation](CICIOMT_UDP_EVALUATION.md) measures grouped single-source and multi-source alerts on three CICIoMT2024 test recordings. It includes the reviewed benign alert rate, original packet evidence, frozen settings and reproduction commands.

The [5 December registry-aware runtime recheck](REGISTRY_RUNTIME_RECHECK_20261205.md) passed all six original scenario detections and confirmed all fourteen configured hospital device names before and after attacks. Seven medical categories remained correct. Full post-attack classification availability did not pass: the final ECG assessment lacked a verified capture, although preceding samples reported unknown for shared heart-rate evidence. Earlier failed attempts remain preserved.

The [4 December registry integration fix](REGISTRY_INTEGRATION_RESULTS.md) now wires configured device names into the live inventory. A fresh six-scenario session verified fourteen known hospital address matches, retained unregistered status for other addresses, and reproduced unchanged classification outputs with the registry removed or deliberately mislabeled. The [earlier recheck](RUNTIME_RECHECK_20261204.md) preserves the original omission that led to this fix.

See the [implementation plan](IMPLEMENTATION_PLAN.md) and [core detector contracts and replay demo](REPLAY.md).

Current laboratory results, limitations, and the presentation walkthrough are in [the evaluation report](LAB_RESULTS.md). The feasibility notes below describe the earlier published-model investigation.

The [3 December original-scenario runtime verification](RUNTIME_SIX_RESULTS.md) covers two fresh sessions through Modules 1–5: all six original scenarios generated live alerts in each session, with independently corroborated packets and capture-matched endpoint context. This verifies the six controlled behaviors; encrypted SMB remains experimental.

The 2 December follow-up adds live controls for the five remaining core rules, a complete public IoT Sentinel setup-traffic evaluation, signed SMB read/rewrite corroboration and concurrent clinical SMB recordings. Encrypted SMB discrimination remains experimental.

The [new independent encrypted-SMB measurements](results/encrypted-independent.json) include four new recordings, two admissible sessions, two missed modification episodes and zero false alerts over four reviewed benign minutes. Both demanding recordings failed the existing clock check. The [laboratory report](LAB_RESULTS.md) records the exclusions and frozen comparison.

The [IoT-DIAD compatibility review](DIAD_FEASIBILITY.md) maps the publisher's fields to each detector. CSV integration depends on verified timing and observation equivalence. Dataset access is pending registration.

## Offline SMB feasibility study

## Reproduce from the repository root

Use Python 3 and TShark. The extraction command takes a completed classic PCAP and the address of the designated SMB server. The port defaults to 445. The selector assumes the operator has verified that service. The hand-authored fixture exercises TCP measurements only.

```powershell
$env:PYTHONPATH='.;Module 5'
$env:TSHARK='C:\Program Files\Wireshark\tshark.exe'
python -m unittest discover -s 'Module 5' -v
python 'Module 5/smb_windows.py' recording.pcap --server 192.0.2.1 --tshark $env:TSHARK
curl.exe -fL 'https://data.mendeley.com/public-api/zip/yhg5wk39kf/download/1' -o authors.zip
python 'Module 5/audit_artifacts.py' authors.zip
```

## Stage 1 evidence

Berrueta and colleagues describe passive SMB detection and evaluate different window lengths, models, and alert persistence. This prototype uses 30 seconds with a 30-second stride. The paper reports separate results on unseen families and benign working hours. Its reported effectiveness is external evidence. [Full paper, sections 3–6](https://arxiv.org/pdf/2202.07583)

Eduardo Berrueta's version 1 archive downloaded successfully. The artifact manifest records its SHA-256, member names, checksums of the seven 30-second files, observed label counts, and predictions on six published rows. The authors identify the last column as the binary infection label. The remaining 90 columns have positional identifiers field1 through field90. Figure 6 illustrates three chronological series. Neither the inspected model field names nor that figure establishes the CSV serialization and scaling of the three raw measurements. The CSV includes fractional values for each block of columns. Reproducing that transform requires additional evidence. [Dataset and CC BY 4.0 attribution](https://data.mendeley.com/datasets/yhg5wk39kf/1)

The complete ZIP contains neither the described benign FPtest CSV nor the individual component trees referenced by the ensemble. It contains the decision-tree Python export and three neural-network JSON exports at 30 seconds. The tree smoke test loads only the prediction function from the pinned export. The ZIP has no packet-to-feature source or paired PCAP. Availability of such source elsewhere is unverified.

The university trace catalogue offers 10% packet subsets and reviews requests for full traces using a corporate or institutional email. Each reduced trace needs packet continuity checks before admitting measurement windows. Verify full-trace reuse terms separately from the Mendeley license. [University request form](http://dataset.tlm.unavarra.es/ransomware/)

## Stage 2 feature contract

The offline tool reuses the Module 2 classic-PCAP validator, SHA-256 capture identity and TShark field extraction. Module 2 extracts packet time, TCP stream, sequence, direction and length, then removes its transient packet table. Stored flow totals cannot reconstruct the timing or pairing. The prototype reads a bounded snapshot of the original recording. Its results have no effect on inventory or containment.

* Group by TCP stream in a single capture and determine direction by configured server address and port. A second begins at the observed opening SYN. Each complete half-open window contains 30 consecutive triples in local second-major order. Units are exchange count, server TCP payload bytes, client TCP payload bytes.
* Pair a maximal client payload burst with the next server payload burst. Ignore ACK-only traffic. Count a one-segment exchange on each side in the response second and exclude both payloads from byte counts. For a larger exchange attribute each unique segment's bytes to its own second. A short read or write is indistinguishable from a control exchange with this method.
* Within a connection, simultaneous requests, compound SMB messages, segmentation and capture offload can change the inferred burst shape. Multipacket exchanges have frame ranges for review. Pipelined commands can merge. This is a transport heuristic with no command-ID matching. Separate TCP streams are processed independently.
* Exact sequence-and-length repeats in a direction are counted once. Payload equality is assumed. Partial overlaps, gaps, reordering, resets, truncation and orphan payload exclude windows from the start of the affected exchange onward. Missing SYN or reversed time excludes the stream. An open connection can supply earlier windows when later payload direction changes have resolved their exchanges. Packet loss invisible to TCP sequence checks and missing whole conversations cannot be ruled out.
* Empty seconds inside an observed interval have zero values. Drop the partial final window. Emit capture hash, stream, frame lists and exclusions outside the vector. The standalone prototype accepts classic PCAP and gzip-compressed classic PCAP, validates every record and gzip CRC, and hashes the decompressed capture. Its input bound is 4 GiB decompressed and its stream duration bound is one day. Packet metadata remains in memory and limits scalability. Module 2 retains its existing importer limits. Rotations require future continuity work. The extractor finalizes bursts with later direction changes or connection close. Offline windows cannot establish live detection delay.

### Packet reconciliation

The numbered 14-frame fixture has one complete window. Frames 4–5 contribute one short exchange at second 2. Frame 6 contributes nine client bytes at second 3, and frame 7 repeats it. Frames 8–9 contribute 50 server bytes at second 4. Frames 10–11 contribute 21 client bytes at second 5 and frame 12 contributes seven server bytes at second 6. Every other value is zero. Tests compare all 90 values and the contributing frames. A second fixture places a request in second 29 and its response in second 30 and checks both windows. Tests cover missing segments, unresolved final exchanges, complete windows in open connections, cross-window exchanges and compressed-file integrity.

## Split and integration decision

The published training partition has 14,537 benign and 6,111 infected rows. The separate unseen-family file has 228 infected rows. Neither CSV carries recording, family, timestamp or session IDs. These file memberships are recorded in the artifact manifest. There is no defensible new recording-grouped train/validation/holdout split from these rows alone. The tiny model checks exercise compatibility only. No local held-out performance, detection delay, benign-hour alert rate or affected-file estimate is available.

The next paper-replication input is a complete trace with its window origin, transformation, and corresponding 30-second CSV row. Agreement on that input would permit a faithful comparison to the published model. A separate GNS3 encrypted-SMB pilot now confirms that the local extractor can produce packet-backed, scenario-labeled windows from a persistent connection. See [pilot/README.md](pilot/README.md). Fit acceptance thresholds only after independent recordings are split and before opening the final holdout. Model selection, medical-traffic overlap, and integration remain pending.


## Preparing the recording split

Create a CSV with header `recording_id,capture_sha256,run_group,family,split`. Use one row per recording. Assign related sessions and derivatives of the same source to the same run group. Use a canonical family name when known and leave it blank when unavailable. Run `python "Module 5/check_splits.py" manifest.csv` before generating windows. Every window inherits its recording's split. The check detects repeated IDs and digests, run groups crossing splits, and named test families occurring in development. Missing family names limit any claim of unseen-family performance. Keep these columns outside the feature vector.

## Stage 2 check against the supplied Sodinokibi preview

The 23 March 2020 preview contains 184,428 frames. The TCP/445 connection opens at capture-relative time 206.102701 s. Inspect its initial payloads with:

```powershell
& $env:TSHARK -n -r 'D:/DOWNLOADS/Sodinokibi_23032020.pcap.gz' -c 1320 -Y 'tcp.port==445 && tcp.len>0' -T fields -e frame.number -e frame.time_relative -e tcp.srcport -e tcp.seq -e tcp.len -e smb2.cmd
```

Counting from the opening SYN, frames 1255/1258 and 1259/1261 are two one-packet request/response pairs. Both replies land in second 1. The expected raw triple for that second is [2, 0, 0]. Frames 1300, 1301, 1302, 1304 and 1305 carry 1,460 + 1,460 + 1,460 + 1,460 + 1,266 = 7,106 consecutive client payload bytes. Frame 1310 returns 84 server payload bytes. This exchange contributes [0, 84, 7106] in second 7. This last triple is an exchange contribution, not the total for the second. The visible SMB2 write command (9) provides a cross-check on direction. The extractor uses transport metadata only.

These frame checks establish real examples of both measurement paths. The preview terminates mid-connection. Version 2 checks completed windows before an unresolved tail. On this file, a sequence gap begins within the first candidate window, causing exclusion. Full-window equivalence to the published normalized CSV and detector performance remain unverified.

## Current validation result

The supplied preview decompressed successfully to 242,588,923 bytes containing 184,428 frames. The SMB stream spans 48.228599 seconds and has zero admissible 30-second windows under the documented continuity checks. Frame 13484 ends at server sequence 103282564, while frame 13485 starts at 103415184, leaving 132620 bytes absent in capture order. This first discontinuity occurs in second 19. The extractor records the frame and affected time, and retains the unresolved-tail reason as well.

The synthetic capture suite and split checks pass ten tests. The real trace was processed through the CLI. Its detailed output is in the ignored local run directory at runs/module5-feasibility/preview-windows-v2.json. These checks establish extraction behavior and expose missing evidence. The full capture, matching I/O log, and author transformation details remain needed for the paper replication. Stage 3 has a successful encrypted-SMB GNS3 pilot; the remaining validation gates are open.

## Published neural-network compatibility

BigML 9.8.3 loaded the authors' 30-second three-hidden-layer JSON locally and predicted label 1 for each of the first three rows of zeroDays.csv. All three supplied labels are 1. This smoke check establishes artifact compatibility only. The manifest records these predictions. Reproduce in an isolated Python environment with:

```powershell
python -m pip install bigml==9.8.3
python 'Module 5/audit_artifacts.py' authors.zip --neural
```

The local development dependency directory is runs/module5-feasibility/bigml-runtime. To reuse it, append that directory to PYTHONPATH. Raw packet vectors remain in the local documented layout until the published transformation is verified.


# Classification during the six scenarios

See [verified classification results](CLASSIFICATION_FIX_RESULTS.md) and the [clinical context integration guide](CLASSIFICATION_INTEGRATION.md) for the normal-history gate, frozen classifier invocation and historical evidence attached to alerts.
