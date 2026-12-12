**Module 5 will turn observed network behaviour into explainable security alerts.** We will build a hybrid system with seven detectors, a shared alert manager and a dashboard. This is the implementation blueprint; detector thresholds and final performance figures will come from validation.

**1. Module 5 architecture**

```mermaid
flowchart TD
    M1["Module 1: GNS3 hospital testbed<br/>Normal traffic and seven controlled scenarios"]
    M2["Module 2: Passive monitoring<br/>Packets, flows and protocol evidence"]
    M3["Module 3: Asset discovery<br/>Endpoints and communication relationships"]
    M4["Module 4: Device classification<br/>Rules and Random Forest"]
    GT["Scenario logs<br/>Ground truth for evaluation only"]

    M1 --> M2
    M1 -.-> GT
    M2 --> M3
    M3 --> M4

    subgraph M5["Module 5: Detection and alerting"]
        INPUT["Observation input<br/>Validate timestamps, remove duplicates,<br/>check capture health"]
        FEATURES["Feature builder<br/>Connection outcomes, traffic rates,<br/>MQTT messages, ARP mappings, SMB windows"]
        DETECTORS["Seven detectors<br/>Sequential, policy, statistical,<br/>protocol consistency and ML"]
        EVENTS["Detection events<br/>Reason, measurements and evidence"]
        ALERTS["Alert manager<br/>Group repeated events, assign severity,<br/>track open / acknowledged / resolved"]
        STORE["Alert and evidence store"]
        API["Dashboard API"]

        INPUT --> FEATURES
        FEATURES --> DETECTORS
        DETECTORS --> EVENTS
        EVENTS --> ALERTS
        ALERTS --> STORE
        STORE --> API
    end

    M2 --> INPUT
    M3 -->|"Asset context"| DETECTORS
    M4 -->|"Predicted category and uncertainty"| DETECTORS
    POLICY["Approved communication policies<br/>Frozen detector configurations"] --> DETECTORS

    API --> UI["Security dashboard"]
    STORE --> EVAL["Offline evaluation"]
    GT -.-> EVAL
```

**Module 5 receives traffic directly from Module 2.** Modules 3 and 4 supply context, so an endpoint can still generate an alert when its device category is `unknown`.

Scenario logs tell the evaluator what actually happened. They must stay outside the detector inputs.

**2. The seven detection techniques**

| Scenario | Technique we will implement | Measurements and decision | Alert label |
|---|---|---|---|
| **Workstation reconnaissance** | TRW-inspired sequential detection | Track completed, refused and timed-out connections across destination services. Accumulate evidence of scanning and alert when it crosses the selected threshold. | **Suspected reconnaissance** |
| **Unexpected pump-to-PACS traffic** | Communication-policy checking | Compare destination, protocol, service and direction with the approved communication policy. Record a violation when an observed connection is outside that policy. | **Unexpected device communication** |
| **Single-source UDP burst** | CUSUM change detection | Measure UDP traffic per source and destination. Detect accumulated increases above a normal baseline. | **Abnormal UDP burst** |
| **Two-source UDP burst** | Destination-level CUSUM plus source correlation | Detect an aggregate increase at the destination and identify sources contributing during the same period. | **Multi-source UDP burst** |
| **MQTT publish burst** | CUSUM on decoded MQTT messages | Count PUBLISH messages per client/broker and detect abnormal increases. Count messages after stream reassembly, rather than treating each TCP packet as a message. | **Abnormal MQTT publishing** |
| **Conflicting ARP claims** | IP-to-MAC consistency checking | Detect incompatible ownership claims for one IP address within the same network segment. Consider approved address changes when reviewing the conflict. | **ARP address conflict** |
| **Ransomware-like SMB activity** | Separate ML classifier | Analyse 30-second SMB traffic windows. Apply a validated classifier and alert policy to suspicious file-sharing behaviour. | **Suspected ransomware-like SMB activity** |

The research foundations are [TRW reconnaissance detection](https://people.csail.mit.edu/awberger/papers/fastPortscanDetectionUsingSequentialHypothesisTesting_JungPaxsonBergerBalakrishnan_2004.pdf), [MUD communication policies](https://csrc.nist.gov/pubs/sp/1800/15/final), [CUSUM-based flooding detection](https://helios2.mi.parisdescartes.fr/~osalem/Papers/pdf/GIIS09.pdf), [ARP conflict detection](https://www.rfc-editor.org/rfc/rfc5227.html) and [Berrueta’s SMB ransomware study](https://arxiv.org/abs/2202.07583).

Our service-level TRW adaptation, MQTT CUSUM application and passive ARP monitoring will be documented as adaptations. The current bounded bursts support anomaly testing; claiming actual denial of service would also require evidence of service degradation.

**3. Where ML fits**

Module 4’s Random Forest answers **“What type of device is this?”**

Module 5’s SMB model answers **“Does this traffic window resemble suspicious file modification?”** It requires separate training labels and evaluation.

For the SMB branch, the proposed approach is:

- Start with a decision-tree baseline for explainability.
- Compare it with the published neural model only after verifying feature compatibility.
- Select the final model using validation results, including false alerts on backups and bulk copying.

Module 4 predictions will enrich alerts. Approved communication policies must not be assigned solely from an uncertain device prediction.

**4. How alerts will be raised**

Each detector will produce a structured event containing its reason, measurements and evidence. The alert manager will then:

1. **Check evidence quality.** Missing packets or incomplete windows produce an insufficient-evidence state where appropriate.
2. **Apply the detector’s decision rule.** Each detector has its own validated threshold or policy.
3. **Group repeated events.** Related events update one ongoing alert instead of creating a new alert for every packet.
4. **Assign severity.** Consider the detected behaviour, affected service and asset importance.
5. **Store and display the alert.** Preserve its first observation, latest observation and supporting evidence.

For the statistical detectors, our proposed CUSUM calculation is:

\[
S_t=\max(0,\ S_{t-1}+x_t-\mu_0-k)
\]

An event occurs when \(S_t>h\). Here, \(x_t\) is the current count, \(\mu_0\) is the normal baseline, and \(k,h\) control tolerance and sensitivity. These settings will be tuned on development and validation recordings. This follows the [published CUSUM framework](https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc323.htm).

An alert will show:

| Field | Contents |
|---|---|
| Type and status | Suspected reconnaissance — Open |
| Source and target | Endpoint addresses and discovered names |
| Device context | Module 4 category and classification uncertainty |
| Time | First seen, latest seen and alert creation |
| Reason | Which condition triggered |
| Measurements | Observed values and applicable threshold |
| Evidence | Recording, capture and frame references |
| Method | Detector/configuration/model version |
| Severity | Operational priority, kept separate from detection confidence |

**5. Dashboard layout**

```text
MODULE 5 — SECURITY MONITORING
┌───────────────────────────────────────────────────────────┐
│ Monitoring health │ Open alerts │ Affected endpoints       │
├───────────────────────────────────────────────────────────┤
│ Activity timeline              │ Alerts by detection type  │
├───────────────────────────────────────────────────────────┤
│ Filters: time · type · severity · endpoint · status         │
├───────────────────────────────────────────────────────────┤
│ Time │ Alert type │ Source │ Target │ Severity │ Status     │
│ ...                                                       │
└───────────────────────────────────────────────────────────┘
                      Select an alert
                             ↓
┌───────────────────────────────────────────────────────────┐
│ Alert details                                             │
│ Reason and device context                                 │
│ Traffic measurements and timeline                         │
│ Decision threshold / model information                     │
│ Packet evidence                                           │
│ Acknowledge · Resolve with reason                          │
└───────────────────────────────────────────────────────────┘
```

The navigation will contain **Overview**, **Alerts**, **Endpoint security** and **Evaluation**. Evaluation results will be clearly distinguished from current live alerts.

**6. Implementation stages and deliverables**

| Stage | Work | Deliverable |
|---|---|---|
| **1. Contracts** | Define observations, features, alert fields, policies and evidence requirements | Agreed detector specifications |
| **2. Replay and features** | Process saved traffic in time order, deduplicate observations and verify measurements | Repeatable feature pipeline |
| **3. Six core detectors** | Implement reconnaissance, policy, UDP, MQTT and ARP methods | Evidence-backed detection events |
| **4. SMB ML branch** | Finish feature verification, collect suitable recordings and compare models | Evaluated SMB detector |
| **5. Alerting and dashboard** | Add grouping, lifecycle, storage, APIs and pages | Usable security-monitoring interface |
| **6. Independent evaluation** | Freeze settings and test separate recording sessions | Per-detector results and limitations |
| **7. FYP demonstration** | Trigger scenarios and trace resulting alerts to packets | Repeatable end-to-end demonstration |

We will evaluate **precision, recall, F1, false alerts per benign hour and detection delay**, alongside capture health and processing time. Complete recording sessions will stay within one dataset split.

**Module 5 is complete when each supported scenario can produce a justified alert, normal traffic has been tested for false alerts, and the dashboard can explain every decision using recorded evidence.**