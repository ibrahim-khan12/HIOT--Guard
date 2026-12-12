# Frozen Module 4 classifier on CICIoMT2024 benign test traffic

The classifier returned `unknown` for every assessed endpoint. This was a correct rejection for 21 verified devices outside the ten lab categories and a missed identification for two verified simulated devices inside them. All results come from one external recording.

| Reviewed population | Denominator | Correct | Wrong medical label | In-scope abstentions |
|---|---:|---:|---:|---:|
| In-scope simulated devices | 2 | 0 | 0 | 2 |
| Verified out-of-scope devices | 21 | 21 returned unknown | 0 | — |

In-scope recall on these two devices was 0/2. Correct rejection was 21/21. Eight medical categories had no verified example. Ten-class external macro F1 is unevaluable. The two in-scope devices were simulated. Physical in-scope device accuracy is also unevaluable. The out-of-scope group comprises 13 documented simulator identities and eight physical testbed endpoints, including four Raspberry Pis and the iPad. These observations do not establish a population-wide rejection rate.

## Capture and prediction path

The supplied `Benign_test.pcap` contains 377,536 frames over 14,205.79 seconds, 98,059,593 bytes, SHA-256 `711da100d96633d18d3d94aec074026bde88a3773e27b291ec81960c0b4aa99a`. The publisher describes the Wi-Fi/MQTT test partition as an attack-detection dataset containing benign captures. The physical and simulated identity sources are Tables 3 and 2 of the authors' paper. [Dataset description](https://www.unb.ca/cic/datasets/iomt-dataset-2024.html) · [Authors’ device tables](https://doi.org/10.20944/preprints202402.0898.v1)

The full capture audit counted 369,315 IPv4, 1,461 IPv6, 6,693 ARP and 131,736 MQTT-bearing frames. It also detected TCP, UDP, TLS, QUIC, DNS, DHCP, HTTP and other protocols. Counts overlap by protocol layer. No frame decoded as HL7 or DICOM, and the prediction windows yielded no qualifying clinical workflow. Encrypted traffic was evaluated as captured.

The frozen model was `module4-final-v1`, candidate `hgb_semantics`, scikit-learn 1.7.2, temperature 1.0, threshold 0.9977699562182192, artifact SHA-256 `2b984d57185fb376b23f5348a9300e71d641339f78718110cc6560488eed30fd`. The evaluator uses the same packet decoder, first 120-second endpoint prefix, workflow analyzer and `FrozenPredictor.predict` called by Module 3 live classification. The observation horizon is the last observed IPv4 packet in the recording, as in the live adapter. It evaluates the original capture offline, bypassing the Module 2 raw-retention size limit and database ingestion. There is one observation link, so there is no cross-link forwarding proof. The evaluator supplies no registry, MQTT topic, device name, MAC, or identity mapping to the estimator. IPs select packets and preserve direction.

Across 198 observed IP addresses, 167 unicast IPv4 endpoints received a prediction. Of those, 23 had verified labels and 144 lacked corroborated identities. Another 15 unicast IPv6 addresses fell outside the classifier input and 16 multicast, broadcast or unspecified addresses were excluded. These are address counts. The machine-readable output retains every address, exclusion reason, first packet reference, protocol inventory and MQTT flow direction. Endpoint aliases, repeated exchanges, TCP streams and windows do not add devices to the scored denominator.

## Identity audit and endpoint results

For the simulated devices, the accepted mapping requires the published endpoint address, outgoing MQTT PUBLISH toward the observed broker at `10.0.0.254:1883`, a matching measurement type, and agreement with the documented reporting interval within 10% on an individual TCP stream. The shared simulator MAC cannot distinguish these logical devices. The identity audit may inspect the complete recording; classification uses only its fixed prefix.

For physical devices, the publisher MAC must uniquely match the transmitting endpoint, using the earlier external pilot binding check. For the receive-only Sense-U IPv4 address, a matching ARP sender claim and destination MAC corroborate the binding. For every device below the final prediction was `unknown`, method `final_study_selected_fallback`, decision basis `guarded_model`, reason `no_supported_acknowledged_workflow`. The table gives original identity-evidence frames; they are separate from classifier evidence.

| Endpoint | Independently verified device | Expected category | Identity evidence |
|---|---|---|---|
| 10.0.0.1 | Withings BPM Connect | Other | Blood pressure, 30 s |
| 10.0.0.2 | Withings thermometer | Other | Temperature, 4 s, frame 14256 |
| 10.0.0.3 | Nasal/mouth airflow sensor | Other | Airflow, 1 s, frame 6534 |
| 10.0.0.4 | Wellue EKG simulator | ECG monitor | EKG, 30 s, frame 32151 |
| 10.0.0.5 | Fall detector | Other | Fall, 180 s, frame 34100 |
| 10.0.0.6 | UASure II meter | Other | Uric acid, 10 s, frame 31966 |
| 10.0.0.7 | Lookee sleep ring | Other | Heart rate and oxygen, 1 s, frame 6540 |
| 10.0.0.8 | Qardio Base 2 | Other | Weight, 5 s, frame 6544 |
| 10.0.0.9 | iHealth glucose meter | Other | Blood glucose, 5 s, frame 6536 |
| 10.0.0.10 | EMG sensor | Other | EMG, 60 s, frame 32834 |
| 10.0.0.11 | Galvanic skin response sensor | Other | GSR, 120 s, frame 34096 |
| 10.0.0.12 | Wellue wrist oximeter | Other | Pulse oximetry, 1 s, frame 6542 |
| 10.0.0.13 | Infusion pump simulator | Infusion pump | Infusion, 240 s, frames 34097, 39206, 44257 |
| 10.0.0.14 | Spirometer | Other | Spirometry, 3 s, frame 6538 |
| 10.0.0.15 | Baby position simulator | Other | Sleep position, 240 s, frame 34098 |
| 192.168.137.11 / .156 / .37 / .48 | Raspberry Pis 7 / 4 / 9 / 1 | Other, four devices | Distinct Table 3 source MACs, frames 58093 / 63766 / 81145 / 88786 |
| 192.168.137.170 | iPad controller | Other | Source MAC, frame 194048 |
| 192.168.137.172 | Sense-U baby monitor | Other | ARP claim 32921, matching destination MAC 5953 |
| 192.168.137.211 | Owltron camera | Other | Source MAC, frame 506 |
| 192.168.137.241 | SOS multifunctional pager | Other | Source MAC, frame 24472 |

The EKG crosswalk uses the publisher's simulated device identity. Its reported signal is a scalar pulse value. This case provides no ECG waveform validation. A stricter pump-only crosswalk still gives 0/1 correct and one abstention. Likewise, glucose meter, sleep ring, infant monitor and airflow sensor have no verified equivalence to the lab analyzer, bedside/ECG monitor or ventilator classes.

**Trace the pump.** Filter the original PCAP to frame 34097. The simulator at `10.0.0.13:36037` sends a PUBLISH carrying `infusion_data` to `10.0.0.254:1883`. Frames 39206 and 44257 corroborate a 240-second cycle on the same connection. The full recording contains 118 infusion publications over two source ports. They contribute one device. The broker receives these publications. On the tablet link, the iPad subscribes to medical topics. Neither the broker nor the tablet inherits a medical category. Unlike the earlier Active capture, this recording exposes the upstream simulator. MQTT is useful for independent attribution here, while the frozen classifier requires acknowledged HL7/DICOM workflow evidence to assign a medical label.

## Reproduce

From the repository root, use the existing project environment and a fresh output filename. TShark and the local frozen model must be available. The command checks the reviewed input hash, validates the model artifact and inference-source digests, and verifies that the GNS3 scorecard and predictions retain their original hashes.

```powershell
.\.venv\Scripts\python.exe -m module4.ciciomt_benign --pcap "$env:USERPROFILE\Downloads\Benign_test.pcap" --output runs/ciciomt-benign-replay/report.json
.\.venv\Scripts\python.exe -m unittest discover -s "Module 4/tests"
```

The completed run is in `runs/ciciomt-benign-20261206/final.json`. The source PCAP remains in Downloads and generated outputs stay under ignored `runs/`. All 79 Module 4 tests passed. Independently rescoring the saved GNS3 familiar and transfer sets reproduced the original predictions byte-for-byte and identical report content apart from elapsed time. Both retained macro F1 0.700.
