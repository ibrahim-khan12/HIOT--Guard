# CIC IoT-DIAD compatibility review

Reviewed on 2 December 2026 against the current Module 5 observation contracts.

The published attack categories overlap with the UDP and reconnaissance rules. Direct evaluation of the existing rules against the advertised CSV release is currently unsupported. The available feature descriptions omit information those rules require. Acquisition and inspection of the actual release remain pending.

The publisher describes 105 IoT devices, 33 attacks and seven attack categories. It lists flow CSVs from CICFlowMeter and packet-feature CSVs. Ransomware is absent from the listed categories. This supports an IoT attack evaluation objective within Module 5. It does not provide ransomware labels or establish medical-device coverage. [Publisher description](https://www.unb.ca/cic/datasets/iot-diad-2024.html)

| Module 5 method | Required observation | Published CSV evidence | Decision |
|---|---|---|---|
| Reconnaissance | Each opening attempt, reverse SYN/ACK or reset, completion and ordered service outcomes | Flow CSV has aggregate flag counts. Packet table has endpoints and stream ID but omits individual TCP flags | Requires raw packets or a separately verified connection-outcome mapping |
| Communication policy | Approved device-to-service policy plus observed endpoints and protocol | Both tables provide endpoint fields. The hospital approved-service policy is specific to our lab | Requires a dataset-specific, independently justified policy |
| Single-source UDP CUSUM | Complete, ordered one-second UDP packet counts for each source and destination | Packet table has UDP and endpoint fields with inter-arrival features. Absolute time, completeness and inter-arrival scope remain unverified | Potentially feasible after inspecting ordered records and feature definitions |
| Multi-source UDP CUSUM | Simultaneous source contributions within each destination's one-second bin | Flow aggregates cannot reconstruct packet timing. Packet ordering and timing remain unverified | Potentially feasible with verified packet timing |
| MQTT PUBLISH CUSUM | Reassembled MQTT message type, direction and message count | Packet table lists highest layer and payload length, with no PUBLISH type or reassembled payload | Requires raw packets or equivalent decoded message evidence |
| ARP conflict | Sender IPv4 and full sender MAC, within the same segment and time interval | Device MAC label and OUIs do not establish per-packet ARP sender claims and segment identity | Requires raw ARP observations |
| SMB classifier | Complete TCP sequence history and the local 30-second burst feature layout | Tables omit sequence/payload history and ransomware labels | Unsuitable for SMB ransomware evaluation from the advertised CSVs |

The flow CSV's Timestamp field locates a flow. Total packet counts and duration do not establish how many packets occurred in each second. The packet CSV's stream_1_count and related aggregates need their calculation scope verified before any comparison with our per-source/destination bins.

## Implementation decision

The current replay and evaluation entry points already accept classic PCAP recordings and independently reviewed intervals. A raw release can use those paths after capture integrity, segment identity, recording groups and labels have been audited. Detector settings must stay frozen for external evaluation.

CSV model training would introduce another feature pipeline and another detector. It would require an equivalent live feature extractor and independent recording-group evaluation before it could drive the existing live alert path. No compatible mapping has yet been established.

No DIAD score is reported. No DIAD detector has been connected to live alerts. The next dependency is the publisher's files and README feature definitions.

## Access

The official download link leads to a registration form requesting name, email, institution, job title and country. The form also returned a server-error message during this review. The user subsequently reached the dataset browser, showing separate flow-feature and packet-feature folders. Initial inspection should use the packet-feature README and small benign, UDP-flood and reconnaissance files. Actual files remain pending. [Registration form](https://cicresearch.ca/IOTDataset/CIC-IoT-IDAD-Dataset-2024/)

## SMB evidence reviewed separately

The authors' version 2 SMB release advertises a scaler, separate benign test rows and SMB2/SMB3/NFS ransomware comparison rows. Its two root PCAP files are only 5,557 and 6,285 bytes. Their size alone does not establish a complete evaluation window. Its feature tables can support published-model reproduction once retrieved and checked. Mapping those transformed rows to the local raw packet extractor still needs verification. [Authors' release, CC BY 4.0](https://data.mendeley.com/datasets/yhg5wk39kf/2)

The ransomware PCAP repository offers reduced previews and requests an institutional email for full recordings. Full trace access remains pending from the earlier user request. The supplied Sodinokibi preview yielded zero admissible windows. [PCAP access instructions](http://dataset.tlm.unavarra.es/ransomware/)

### Version 2 artifact check

The checksum-verified download and restricted tree diagnostic are implemented in fetch_published_smb.py and published_smb_validation.py. The [saved compatibility output](results/published-v2-compatibility.json) covers 25 named protocol-comparison CSVs and zeroDays.csv. The model function is isolated from the rest of the publisher script and validated against an expression whitelist before compilation.

The named comparison files contain 92 columns. The authors' code reads the first 91, using feature columns 1–90 and the label at column 91. The extra column's meaning remains unverified. Their feature values include negatives, while zeroDays.csv contains nonnegative values as large as 26,430,468. Scores from feeding these rows to the tree as stored are diagnostic output. Scaling equivalence has not been established, so these values do not establish a valid common-domain model evaluation.

Both small public PCAPs yielded zero admitted windows under the local extractor. They therefore cannot verify a packet-to-30-second-row mapping. The separate 261 MB benign test download was incomplete and remains a .part file outside the checked manifest. The current check reports neither a benign false-alert rate nor real detection delay. The fetch command supports --include-benign for a later complete acquisition.
