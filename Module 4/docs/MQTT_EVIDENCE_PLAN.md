# MQTT evidence extension

The external benign audit missed two verified medical simulators. Its original
predictions and identity review are in CICIOMT2024-BENIGN.md. This extension audits
whether decoded MQTT messages carry enough information to support device labels.

## December 8 decoder update and blood-pressure/scale replay

Version 2 reads TShark's separate MQTT protocol trees when a frame contains multiple
messages. References use the original frame number and a one-based PDU index.
In the first 120 seconds per endpoint, the decoder admitted 20 blood-pressure
publications and 50 weight publications. Frame 32159 contains two separate
PUBLISH messages carrying 71 and 137. Frame 6544 carries 177 on the weight topic.
The authors document that their numerical MQTT payloads omit units. Their device
profiles describe the simulated devices, ranges and timing. We could not verify
a released wire specification assigning systolic/diastolic order to these
messages or interpreting the external payload as the prototype's stable body-mass
record. Exact categories abstain on these observations.
[Authors' simulator methodology and Table 2](https://doi.org/10.20944/preprints202402.0898.v1)

The default requires observed setup to establish client/broker direction. The
experimental CLI can accept a known broker address and port for midstream
captures. This evidence establishes direction on the observed hop only. A client
can still be an application gateway. Rejected connections cannot use the
configured-broker fallback. Under the default, external MQTT direction for both
reviewed endpoints remains unverified. An additional sensitivity run supplies
the broker from the earlier identity audit. It must be reported as configured
context, not discovery.

The fresh six-endpoint synthetic recording correctly assigned both documented lab
schemas and made zero medical assignments to the two control sensors, broker
and tablet. This is a repeatability test on a new recording using the same
generator and schema. Reproduce from the repository root:

```powershell
$env:PYTHONPATH='.'
$python='.\.venv\Scripts\python.exe'
$trial='Module 4/tools/mqtt_pump_trial.py'
& $python $trial "$env:USERPROFILE/Downloads/Benign_test.pcap" --vital-signs
& $python $trial "$env:USERPROFILE/Downloads/Benign_test.pcap" --vital-signs --broker 10.0.0.254 1883
& $python $trial runs/mqtt-heldout-20261208-v2/trial.pcapng --vital-signs --check-trial runs/mqtt-heldout-20261208-v2/truth.json
```

The sections below describe the earlier v1 experiment, including its historical
single-PDU restriction.

## Plan and acceptance

1. Inspect original pump and ECG publications, including the payload bytes.
2. Extract client-publisher and broker-delivery roles from observed CONNECT and
   successful CONNACK direction. Retain dissection frames and capture hashes.
3. Audit payload structure independently of topic names and device identities.
   Compare the original 120-second prefix with a separate 600-second diagnostic.
4. Admit category rules only after a reviewed measurement schema distinguishes
   the intended category from other devices and forwarded messages.
5. Evaluate any resulting category change on fresh independent recordings and
   rerun the saved GNS3 evaluation. Use this already inspected public recording
   as development/regression evidence for subsequent changes.

## Implementation

`module4.mqtt_evidence` implements steps 1–3 through an offline command. It uses
TShark decoding and TCP reassembly, accepts only single decoded PDUs, excludes
streams with reported sequence gaps or truncation, and skips flagged duplicate
publications. Confirmed direction requires an observed successful MQTT CONNACK.
When connection setup is absent, decoded publications retain an explicitly
unverified direction role. Missing
traffic outside the recording and undetected packet loss remain possible.
References identify the frame where TShark completed dissection. Role counts
describe admitted observations and do not establish unique physical devices.

Topic names are retained as evidence context. Neither names, addresses nor
publisher ground truth enter a medical category decision. The optional baseline
join supplies the previously reviewed identities solely for reporting. Existing
HL7/DICOM inference and frozen model artifacts retain their earlier versions.

## Payload finding and remaining dependency

Original pump frames 34097 and 34120 carry hexadecimal `3639` and `3436`, which
decode to `69` and `46`. ECG frames 32151 and 32161 carry `313139` and `323230`,
which decode to `119` and `220`. These are bare numbers without measurement
names or units. A number alone cannot establish infusion versus ECG semantics.
The publisher's device identity and topic name explain the simulator in the
evaluation manifest, but do not independently establish payload semantics.

Consequently, the new command emits generic MQTT roles with category `unknown`.
Structured JSON is recorded as a payload shape for review. Category support
requires a reviewed device message schema and independent positive/negative
recordings. A schema should distinguish pump measurements from ordinary numeric
sensors and ECG signals from scalar heart-rate observations. More publications
or a longer window cannot supply missing measurement semantics.

This command is an offline evidence audit. The live classifier does not consume
its output. After a schema is available, integrate the reviewed semantic fields
through the normal capture-to-classification path and verify broker and subscriber
negative cases before promoting a category rule.

## Reproduce

From the repository root in PowerShell, choose a fresh output path.

```powershell
$env:PYTHONPATH='Module 3;Module 4'
.\.venv\Scripts\python.exe -m module4.mqtt_evidence `
  --pcap "$env:USERPROFILE\Downloads\Benign_test.pcap" `
  --baseline runs/ciciomt-benign-20261206/final.json `
  --output runs/module4-mqtt-evidence-reproduction/report.json
.\.venv\Scripts\python.exe -m unittest discover -s 'Module 4/tests' -p test_mqtt_evidence.py
```

The baseline argument is optional. Tests cover broker direction, renamed topics,
missing/rejected connections, observation boundaries, duplicate flags, capture
issues, payload decoding and joining the saved audit's identity fields.

## Completed run

The reviewed output is `runs/module4-mqtt-evidence-20261206/reviewed-report.json`.
The original capture hash matched the frozen benign audit. The command observed
13 MQTT publishing endpoints in each prefix. The two reviewed medical simulators
had the following admitted decoded publications, across their observed streams.

| Reviewed endpoint | First 120 seconds | First 600 seconds | Payload shape |
|---|---:|---:|---|
| Infusion pump, 10.0.0.13 | 2 | 6 | Numeric scalars only |
| ECG simulator, 10.0.0.4 | 10 | 42 | Numeric scalars only |

Neither endpoint had admitted MQTT setup evidence, so both receive the
`mqtt_publisher_direction_unverified` role. Their publisher-side attribution
remains available in the earlier independent identity audit. The new diagnostic
leaves their medical categories unknown. It establishes no recall improvement.
Longer observation supplies additional samples without resolving their meaning.

Across the recording, nine TCP streams had reported gaps or truncation and were
excluded. Another 30,279 frames contained multiple decoded MQTT PDUs and were
excluded because field alignment was ambiguous. The counts above cover admitted
messages and are not a full count of every MQTT publication. The command retains
these exclusions in the report. All 85 Module 4 regression tests passed after the
final missing-setup handling change. This run did not rescore the real GNS3 corpus
or fit a new model.
