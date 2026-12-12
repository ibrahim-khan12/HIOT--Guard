# External evaluation of the two Module 5 UDP flood detectors

**Both attack recordings produced the expected grouped alert at `192.168.137.250` with the original settings. The benign recording produced 34 grouped false alerts in 3.9458 reviewed hours (8.62/hour).** This provides external evidence that the detectors respond to UDP floods and shows a substantial alert burden on ordinary traffic in this testbed.

| External test recording | Usable seconds | Excluded seconds (partial / empty complete) | Observed UDP sources / targets | Single-source alerts | Multi-source alerts | File-level result |
|---|---:|---:|---:|---:|---:|---|
| Benign_test.pcap | 14,205 | 2 / 0 | 71 / 17 | 16 | 18 | Expected quiet behavior failed. Alerts targeted .210 and .234. |
| TCP_IP-DoS-UDP_test.pcap | 677 | 2 / 5,217 | 26 / 24 | 2 | 1 | Expected single-source behavior detected at .250. Both rules also fired at .82. |
| TCP_IP-DDoS-UDP1_test.pcap | 454 | 2 / 119 | 21 / 12 | 10 | 19 | Expected multi-source behavior detected at .250. Multi-source alerts also targeted .105. |

Abbreviated targets are on `192.168.137.0/24`. Source and target totals count distinct addresses with a decoded UDP observation across each file. All observed scopes were untagged. The three recordings had zero truncated frames. In table order, the replay removed 3, 9 and 0 exact duplicates and handled 15, 329 and 2,982 backward timestamp steps. The DoS recording spanned 5,894.414 seconds between its earliest and latest packets. Only 677 complete seconds contained observed traffic.

The 19 multi-source alerts in the DDoS file comprised four groups at .250 and fifteen at .105. Changing contributor sets and the 60-second grouping limit affect that count. A separate single-source alert from .105 to .216 also occurred. That direction's role in the attack is unverified. The recordings have no independent attack-interval or per-packet actor labels for scoring the extra alerts.

**Packet-backed DDoS example.** The partial opening second contained the four expected local UDP sources sending to .250. The first complete triggering second began at 18:09:10 UTC on 5 September 2023. In that second, .156 sent 19,508 datagrams, .212 sent 21,140, .37 sent 5,793 and .48 sent 17,540. A fifth address, `8.8.8.8`, contributed one port-53 packet (original frame 99434). The multi-source CUSUM reached 63,958 on 63,982 datagrams and opened at the end of the second. These counts identify observed contributors; they do not assign intent to the fifth address. The packet example binds sample frames and the complete supporting-frame digest to the input capture. [Packet-backed alert](results/ciciomt-udp-packet-example.json)

**FYP interpretation.** The frozen single-source and multi-source rules detected their expected behavior in one externally collected DoS file and one DDoS file. The benign file showed frequent alerts, including during QUIC traffic. A file-level hit supports detection on that recording. Three recordings from one testbed provide insufficient evidence for a population detection rate, a deployment-wide false-alert rate or detection delay.

The [compact scorecard](results/ciciomt-udp-scorecard.json) contains the per-file results, usable intervals, equivalence checks and reviewed rates. The [address attribution](results/ciciomt-udp-attribution.json) lists all source and target addresses and their alert groups. The [benign opening review](results/ciciomt-udp-benign-openings.json) supplies original packet references for every benign alert opening.

## Question and design

Do the frozen single-source and multi-source rules open the expected grouped alerts on externally collected UDP-flood recordings, and how frequently do they open alerts during reviewed benign traffic? The unit of evaluation is one original recording. CICIoMT2024 supplies separate benign, DoS and DDoS files in the Wi-Fi/MQTT test partition. The three files are external to Module 5 development. Their scenario labels apply to whole recordings. No independently timestamped episode schedule accompanied these files. [Publisher dataset description and split](https://www.unb.ca/cic/datasets/iomt-dataset-2024.html)

The [input manifest](results/ciciomt-udp-inputs.json) records the independent capinfos inspection. The [freeze](results/ciciomt-udp-freeze.json) pins the configuration from the original Module 5 scorecard and records the reference implementation hashes. We fixed the exposure rule before scoring. We used each capture offline and retained its original frame numbering. No labels, registered assets, attack schedules or training data enter the detectors.

## Scoring rules

- Within each VLAN, a second is complete when its beginning and end both lie within the observed timestamp bounds. The detector excludes seconds with truncated frames. A second containing no matching UDP may still provide observation time.
- For each source and target, the single-source rule subtracts 12 from the one-second datagram count and accumulates the excess with a floor of zero. It opens an event when the accumulated score exceeds 20. The target-level rule subtracts 24 and requires a score above 40 and at least two distinct observed source addresses in the triggering second. Crossing resets that key's score. Complete empty seconds decay the score. An intervening truncated second clears it.
- The dashboard groups consecutive events of the same rule, source or source set, destination, VLAN and recording when the gap is at most 60 seconds. A change of source set can open another multi-source alert at the same target. Both rules can fire on the same traffic.
- For exposure, a separate full-file TShark pass reads every original benign frame, counts protocols, and constructs the union of complete, occupied, untruncated UTC seconds across VLANs before consulting alerts. Empty seconds cannot increase the denominator. Alert openings are assigned by their triggering second. We use the publisher's benign file label as ground truth. The audit also checks original sample packets for each contributor at every benign opening. Capture-drop counters and an independent operator activity log are unavailable.
- For each attack file, the file-level result requires the expected rule to fire at the observed UDP destination. We retain all other grouped alerts. The file labels and packet evidence support a recording-level result. Episode recall, attack onset, detection delay, population precision and clinical downtime are unmeasured.

## Large-file replay and equivalence

The original core-replay-3 loads a capture of at most 128 MiB. It already sorts packets by event time within VLANs, but both attack recordings exceed that input limit. The external adapter projects only the two UDP detectors. It validates and hashes every classic PCAP record and uses TShark's original two-pass field settings. For these Ethernet files, standalone, unfragmented IPv4/UDP datagrams with the explicit short format in the adapter can be decoded in bounded slabs. All remaining traffic stays in its original relative order in a separate two-pass context capture, limited to 128 MiB. A recording exceeding that context capacity fails explicitly. This is a verified path for the supplied files.

A file-backed SQLite store resolves exact complete-record duplicates across all slabs, retains the earliest original frame, and computes counts after the entire recording is staged. Timestamps use integer nanoseconds. Aggregation is invariant to arrival order and timestamp ties. Evidence expansion returns sorted original frame numbers. Every stored event contains either the original references or a selector over its retained recording and accumulated evidence interval. Detector state and dashboard grouping span the whole recording. The full databases stay in the ignored work directory.

Before full-file scoring we compared every populated, eligible per-key bin and its CUSUM score, decisions, peers, target, event time, complete supporting-frame lists and grouped opening/latest times against the original replay and dashboard. The four checks covered a benign prefix, a DoS prefix, a DDoS prefix and a shuffled VLAN fixture with duplicates, truncation, multi-second accumulation and group expiry. In the first 100,000 DDoS frames, both paths found four sources in the partial opening second and zero complete scoring bins. Extending the excerpt to 200,000 frames allowed an alert-level comparison without changing any detector setting. Excerpts are verification material from the same recordings.

As a further check, the unmodified replay processed all 377,536 benign frames under its existing file-size limit. The two paths agreed on all 25,933 scored per-key bins, 746 crossing events, their complete supporting-frame lists, and the first and latest event times of all 34 grouped alerts.

## Interpretation of the benign and DoS alerts

The independent benign review found traffic in every complete second from 12:24:15 UTC through the exclusive end at 16:21:00 UTC on 14 September 2023. This gives 14,205 reviewed seconds (3.9458 hours). The single-source rule opened 16 grouped false alerts (4.05/hour), and the multi-source rule opened 18 (4.56/hour). Together they opened 8.62 grouped false alerts/hour under the publisher's benign label. Of the 34 openings, 26 targeted `192.168.137.210` and eight targeted `192.168.137.234`. Original source samples included QUIC, DNS and STUN. For example, frame 148066 was UDP/443 QUIC traffic from `142.251.32.106` to `192.168.137.210` at the opening of a single-source alert.

In the DoS file, `192.168.137.48` triggered the single-source rule against two destinations. The multi-source alert at `192.168.137.82` illustrates a limitation of the distinct-source condition. In its first triggering second, `192.168.137.48` sent 22,502 datagrams and `192.168.137.1` contributed a single DNS packet from port 53. Frames 1858592 and 1862886 identify the two contributors. This qualifies under the frozen rule. It provides no evidence that the DNS sender participated in a coordinated attack.

## Reproduce on Windows

Run in the repository root with Python 3.13, the project environment, Wireshark and a fresh work directory. The equivalence check uses the Python monitoring API to observe the original detector's bin values without changing its code. Full-file decoding of 34.7 million packets can take several minutes. File-backed staging requires several GiB of temporary disk space.

```powershell
$py = '.\.venv\Scripts\python.exe'
$env:PYTHONPATH = '.;Module 5'
$env:TSHARK = 'C:\Program Files\Wireshark\tshark.exe'
$inputs = Join-Path $env:USERPROFILE 'Downloads'
$work = 'runs/ciciomt-udp-reproduction'
$files = 'Benign_test.pcap','TCP_IP-DoS-UDP_test.pcap','TCP_IP-DDoS-UDP1_test.pcap'

& $py 'Module 5/verify_ciciomt_udp.py' $inputs $work --tshark $env:TSHARK
if ($LASTEXITCODE) { throw 'Replay equivalence failed' }
& $py 'Module 5/review_ciciomt_benign.py' (Join-Path $inputs $files[0]) "$work/benign-review.json" --tshark $env:TSHARK
if ($LASTEXITCODE) { throw 'Benign review failed' }
foreach ($file in $files) {
    & $py 'Module 5/ciciomt_udp.py' (Join-Path $inputs $file) --work $work --tshark $env:TSHARK
    if ($LASTEXITCODE) { throw "Replay failed for $file" }
}
& $py 'Module 5/verify_ciciomt_udp.py' $inputs $work --tshark $env:TSHARK --check-full-benign
if ($LASTEXITCODE) { throw 'Full benign reference replay differed' }
& $py 'Module 5/package_ciciomt_udp.py' $inputs $work --output $work --tshark $env:TSHARK
if ($LASTEXITCODE) { throw 'Scorecard or original packet check failed' }
& $py -m unittest discover -s 'Module 5' -v
```
