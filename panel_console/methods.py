"""Explain the detector profile supplied by a recording, including its study scope."""
import hashlib
import json
import math
from pathlib import Path

RESULTS = Path(__file__).resolve().parents[1] / "Module 5" / "results"
REFERENCES = {
    "trw": ("Jung et al. · sequential hypothesis testing for portscan detection",
            "https://people.csail.mit.edu/awberger/papers/fastPortscanDetectionUsingSequentialHypothesisTesting_JungPaxsonBergerBalakrishnan_2004.pdf"),
    "mud": ("NIST SP 1800-15 · Manufacturer Usage Description",
            "https://csrc.nist.gov/pubs/sp/1800/15/final"),
    "cusum": ("NIST/SEMATECH handbook · CUSUM control charts",
              "https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc323.htm"),
    "flood": ("Salem et al. · flooding detection and victim identification (GIIS 2009)",
              "https://biomedicale.u-paris.fr/~osalem/PublicationYear.html"),
    "mqtt": ("OASIS MQTT 3.1.1 · PUBLISH control packets, §3.3",
             "https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html"),
    "arp": ("RFC 5227 · IPv4 address conflict detection",
            "https://www.rfc-editor.org/rfc/rfc5227.html"),
    "smb": ("Berrueta et al. · ransomware detection in file-sharing traffic",
            "https://arxiv.org/abs/2202.07583"),
}

# The UDP rate study called guarded_replay.run (all six core methods) and
# enabled no SMB model. The external adapter evaluated only the two UDP rules.
NAMES = {"recon": "Reconnaissance", "policy": "Communication policy",
         "udp": "Single-source UDP", "multi_udp": "Multi-source UDP",
         "mqtt": "MQTT publishing", "arp": "ARP conflicts", "smb": "SMB modification"}
SCOPES = {"hospital": "hospital", "external": "ciciomt-test", "udp": "guard-gns3"}


def _result(name):
    """A missing scorecard can suppress validation credit without suppressing the method."""
    try:
        return json.loads((RESULTS / name).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def _row(identifier, why, assumptions, evidence, decision, parameters, thresholds, validation, refs):
    return dict(id=identifier, name=NAMES[identifier], why=why, assumptions=assumptions,
                evidence=evidence, decision=decision, parameters=parameters, thresholds=thresholds,
                validation=validation,
                references=[dict(title=REFERENCES[ref][0], url=REFERENCES[ref][1]) for ref in refs])


def _policies(cfg, scope):
    entries = []
    for vlan, sources in cfg["outbound_policy"].get(scope, {}).items():
        for source, services in sources.items():
            allowed = ", ".join(f"{dst} {proto.upper()}/{port}" for dst, proto, port in services)
            entries.append(f"{scope} · VLAN {vlan or 'untagged'} · {source} outbound → {allowed or 'no approved services'}")
    return " | ".join(entries) or f"No enrolled source policies in segment {scope}."


def _rate(kind, cfg, base_validation, guard_validation):
    mu, k, h = cfg["cusum"][kind]
    guard = cfg.get("udp_guard") if kind != "mqtt" else None
    if kind == "udp":
        why = "A sustained increase from one sender can consume a receiver’s network or processing capacity."
        count = "UDP datagrams from one source to one target"
    elif kind == "multi_udp":
        why = "Several senders can jointly load a target even when their individual volumes are modest."
        count = "UDP datagrams to a common destination"
    else:
        why = "A sudden increase in publications can overwhelm a broker or indicate abnormal telemetry."
        ports = ", ".join(map(str, cfg["mqtt_broker_ports"])) or "none"
        count = f"decoded MQTT PUBLISH messages from one client to one broker on TCP destination port(s) {ports}"

    assumptions = ("Requires complete one-second coverage within the recording, segment and VLAN. "
                   "Exact duplicate frames are removed. Partial and truncated seconds are excluded.")
    evidence = "Original contributing frames, source set, destination, count, CUSUM and decision time at bin end."
    params = f"x = {count} in one second. μ = {mu} baseline, k = {k} allowance, h = {h} alarm boundary."
    decision = f"S = max(0, previous S + x − {mu} − {k}). Alert when S > {h} and reset S to zero."
    threshold = "Baseline, allowance and alarm boundary are project development settings in the stored profile."
    validation = base_validation
    if guard:
        floor = guard[kind + "_pps"]
        seconds = guard["consecutive_seconds"]
        params += f" Rate floor = {floor} packets/s. Persistence = {seconds} consecutive qualifying seconds."
        decision += " Gaps and below-floor seconds break persistence and accumulation. A crossing resets the score while a qualifying streak may continue."
        if kind == "multi_udp":
            params += (f" Each contributor must send ≥{guard['source_pps']} packets/s and "
                       f"≥{100 * guard['source_share']:g}% of all observed target UDP in the current second.")
            decision += (" At least two qualifying sources must persist across the streak. Accumulate x from the "
                         "persistent contributors. Retain excluded source counts separately.")
        decision += f" Emit only with x ≥ {floor} and a streak of at least {seconds} seconds."
        threshold += (" The frozen guard study used 21 IoT Sentinel development groups; the engineering floors "
                      "exceeded 125% of the peak observed development rates. Persistence and contributor cutoffs "
                      "were project design choices.")
        validation = guard_validation
    else:
        decision += " Empty seconds reduce S by μ + k per second. A truncated second breaks accumulation."
        if kind == "multi_udp":
            decision += " Require ≥2 distinct sources in the triggering second. One incidental sender can qualify."
        elif kind == "mqtt":
            assumptions += (" Count each decoded PUBLISH occurrence, including multiple messages in one frame. "
                            "TCP loss, truncation or opaque TLS can leave insufficient application evidence.")
            evidence += " Broker-directed TCP stream and decoded message type 3."
    refs = ["mqtt", "cusum"] if kind == "mqtt" else ["cusum", "flood"]
    return _row(kind, why, assumptions, evidence, decision, params, threshold, validation, refs)


def methods(run_key, config, scope=None):
    """Describe a stored config and the detectors invoked by its recording path.

    scope is the replay segment string, e.g. hospital (distinct from a VLAN).
    A missing profile or an unrecognized run leaves enablement explicitly unknown.
    """
    scope = scope or SCOPES.get(run_key, "unrecorded")
    if not config or not all(key in config for key in ("cusum", "failure_probabilities", "outbound_policy",
                                                       "recon_h", "recon_idle_seconds", "timeout_seconds",
                                                       "verified_bidirectional", "arp_seconds", "approved_changes",
                                                       "mqtt_broker_ports")):
        return [dict(id=kind, name=name, enabled=None, status="Profile unavailable", why="",
                     assumptions="", evidence="The selected recording has no complete core profile.",
                     decision="", parameters="", thresholds="Unavailable", validation="Unverified", references=[])
                for kind, name in NAMES.items()]

    digest = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
    base = _result("ciciomt-udp-freeze.json").get("config_sha256") == digest
    revised = _result("udp-guard-freeze.json").get("config_sha256") == digest
    base_validation = ("This frozen profile was exercised in the six-scenario hospital run. The archived "
                       "normal control covered 15.1 reviewed pump-traffic minutes. Clinical deployment "
                       "specificity remains unmeasured.") if base else (
                       "This profile has no matching original hospital validation digest.")
    guard_validation = ("Separate GNS3 study detected 300 and 600 PPS per sender and missed 25 and 100 PPS. "
                        "Eight separate Sentinel validation groups produced zero UDP alerts. The CICIoMT "
                        "comparison reused previously inspected files.") if revised else (
                        "Selected guard parameters have no matching frozen validation digest.")
    normal, scan = config["failure_probabilities"]
    h, idle, timeout = (config[k] for k in ("recon_h", "recon_idle_seconds", "timeout_seconds"))
    failure, success = math.log(scan / normal), math.log((1-scan) / (1-normal))
    recon = _row("recon", "Repeated failed connections to distinct services can reveal service discovery.",
                 "One first outcome per source and distinct destination IP/port within the observed segment and VLAN. "
                 "TCP streams with loss or truncation are discarded.",
                 "Initial SYN, matching SYN/ACK and final ACK for completion, or reverse reset for refusal. "
                 "Timeout scoring additionally requires verified bidirectionality, adequate trailing capture time and no truncated second in the VLAN.",
                 f"S = max(0, previous S + w). Failure adds ln(p₁ / p₀) = {failure:.3f}. Completion adds "
                 f"ln((1 − p₁) / (1 − p₀)) = {success:.3f}. Alert when S > {h} and reset S. A gap > {idle} s "
                 "since the last counted service clears the service history and score.",
                 f"p₀ = {normal} assumed normal failure probability. p₁ = {scan} assumed scanning failure probability. "
                 f"S = accumulated log-likelihood evidence. h = {h}. Timeout = {timeout} s. "
                 f"Bidirectional timeout scoring {'enabled' if config['verified_bidirectional'] else 'disabled'}.",
                 "Service-level adaptation of TRW. Probabilities, idle interval and threshold come from the project profile.",
                 base_validation, ["trw"])
    policies = _policies(config, scope)
    policy = _row("policy", "Medical endpoints have defined service relationships. An unexpected destination can indicate a workflow or security problem.",
                  "Only enrolled source/segment/VLAN combinations have an outbound policy. Other sources remain unevaluated.",
                  "Source and target addresses, direction, transport, destination port and original SYN or UDP datagram.",
                  "For an enrolled source, compare the observed destination, protocol and port to every approved tuple. Open on a mismatch.",
                  policies, "Operator-defined allowlist adapted from the MUD communication-policy approach. The decision is categorical.",
                  base_validation, ["mud"])
    approved = config["approved_changes"]
    exceptions = " | ".join(" / ".join(str(v) or "untagged" for v in change) for change in approved)
    arp = _row("arp", "An unexpected ownership change can redirect local traffic or reveal a duplicate address.",
               "Requires ARP visibility on the same segment and VLAN. Legitimate failover can also change ownership.",
               "Two nonzero sender-IP claims with different sender MACs, their original frames and timestamps.",
               f"Compare each request or reply with the preceding claim for that IPv4 address. Open when MAC changes "
               f"within Δt ≤ {config['arp_seconds']} s unless the segment, VLAN, IP and ordered old/new MACs match an approved change.",
               f"Δt = elapsed packet time. Conflict interval = {config['arp_seconds']} s. Approved changes = {exceptions or 'none'}.",
               "RFC 5227 describes address conflicts. The passive observation interval and exceptions are project configuration.",
               base_validation, ["arp"])
    smb = _row("smb", "Many existing shared files read and overwritten within a short interval warrant investigation.",
               "A configured TCP/445 server and admissible 30-second stream windows are required. The extractor checks opening, "
               "direction, sequence continuity, truncation and completion of exchanges. Reordering needs clock-equivalence evidence.",
               "Capture hash, stream, window start and original frames. Signed corroboration requires successful matching read "
               "and write replies at the same session, tree and pathname. Opaque I/O cannot supply path evidence.",
               "For each of 30 seconds store (single-request/single-response count, server bytes, client bytes) in second-major "
               "order, giving 90 features. Inspectable signed windows use signed-read-rewrite-v2. Other admitted windows "
               "use the local tree and record each split and leaf decision.",
               "Separate study settings: 30 s stride, ≥3 distinct read-then-rewritten paths for signed I/O. The local "
               "baseline tree artifact is hiot.smb.decision-tree.v1. No SMB model is attached to these three selected studies.",
               "The signed cutoff is a project rule. The local tree learned its split from simulated workloads. "
               "Equivalence to the published CSV transformation remains unverified.",
               "Signed dummy-file simulations provided operation-level evidence. On independent encrypted sessions the local "
               "baseline missed both admissible modification episodes, with zero false openings in four benign minutes and "
               "two excluded sessions. Real ransomware performance remains unestablished.", ["smb"])
    rows = [recon, policy, *[_rate(kind, config, base_validation, guard_validation)
                             for kind in ("udp", "multi_udp", "mqtt")], arp, smb]
    for row in rows:
        kind = row["id"]
        if run_key not in SCOPES:
            enabled, status = None, "Execution unverified"
        elif kind == "smb":
            enabled, status = False, "Disabled · experimental"
        elif run_key == "external" and kind not in ("udp", "multi_udp"):
            enabled, status = False, "Outside UDP-only evaluation"
        elif kind == "policy" and not config["outbound_policy"].get(scope):
            enabled, status = True, "Enabled · no enrolled sources in scope"
        else:
            enabled, status = True, "Enabled"
        row.update(enabled=enabled, status=status, profile=config.get("version"), config_sha256=digest, scope=scope)
    return rows
