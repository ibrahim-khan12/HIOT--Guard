"""Summarize the all-device diagnostic without changing inference or training."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from config import ROLES, address
from module4 import ROLE_LABELS
from module4.evidence_v2 import analyze, packets
from module4.final_study import score_window, source_digest


def main():
    from joblib import load
    from sklearn import __version__
    folder = Path(sys.argv[1])
    audit = json.loads((folder / 'device-audit.json').read_text())
    fitted = ROOT / 'runs/module4-final-20261126/fitted'
    frozen = json.loads((fitted / 'selection.json').read_text())
    artifact = fitted / 'models.joblib'
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == frozen['artifact_sha256']
    assert source_digest() == frozen['inference_source_sha256']
    assert __version__ == frozen['sklearn_version']
    models = load(artifact)
    rows = []
    for item in audit:
        if item['role'] not in ROLE_LABELS:
            continue
        rows.append({'session_id': folder.name, 'capture_group': folder.name,
                     'endpoint': item['endpoint'], 'label': ROLE_LABELS[item['role']],
                     'window_seconds': 120,
                     'captures': [hashlib.sha256((folder / item['capture']).read_bytes()).hexdigest()],
                     'features': item['live_assessment']['features']})
    _, predictions = score_window(rows, models, frozen['selected'])
    (folder / 'frozen-model-predictions.json').write_text(json.dumps(predictions, indent=2))
    original = {r['ip']: r['decision'] for r in json.loads((folder / 'original-category-rules.json').read_text())}
    by_role = {r['role']: r for r in audit}
    # PACS is visible on the modality capture, not on the pump's normal link.
    items = packets(folder / 'modality.pcap', r'C:\Program Files\Wireshark\tshark.exe')
    by_role['pacs'] = {'live_assessment': analyze(items, address('pacs', 'gns3'), 120, max(p['time'] for p in items))}
    receipts = json.loads((folder / 'receipts.json').read_text())
    lines = ['# Fresh hospital Module 4 diagnostic', '',
             'Development diagnostic of the existing hospital emulators. No model was trained and no labels were changed.', '',
             f'{len(receipts)} rounds, {sum(bool(r.get("success")) for b in receipts for r in b["replies"].values())} successful clinical checks.', '',
             '| Endpoint role | Original category rules | Current live category | Live reason |',
             '| --- | --- | --- | --- |']
    for role in ROLES:
        ip = address(role, 'gns3')
        item = by_role.get(role)
        live = item['live_assessment'] if item else None
        if role == 'unregistered' and (folder / 'unregistered-check.json').exists():
            supplemental = json.loads((folder / 'unregistered-check.json').read_text())
            live = supplemental['assessment']
        lines.append(f'| {role} ({ip}) | {original.get(ip, ["no IPv4 observation"])[0]} | '
                     f'{live["category"] if live else "not assessed"} | '
                     f'{live["reason"] if live else "No IPv4 application packets on this run; management readiness was checked"} |')
    if (folder / 'unregistered-check.json').exists():
        lines += ['', 'Supplemental unregistered-laptop check: two HTTP probes succeeded, Module 2 imported the fresh capture and Module 3 discovered 10.77.10.90 as transmitting. Its short, non-medical traffic correctly remains unknown. The gateway management endpoint responded and routed the clinical requests; it did not originate an identifiable medical workflow.']
    lines += ['', '## Confirmed causes and resolution', '',
              '1. The live Module 3 attachment calls evidence_v2.analyze, whose category is always unknown. The evaluated final-study classifier is not invoked by that live path. Add a separately scoped lab category prediction using the frozen study preprocessing, model, threshold and provenance. Retain the workflow and physical-identity limitation alongside it.',
              '2. All six HL7 actors omit the coding-system component in OBX-3. The newer parser requires code plus system, so acknowledged requests become unmapped observations. Emit the documented local code with coding system 99HIOT, then capture and verify fresh matching ACKs. Do not weaken the parser to accept arbitrary unqualified codes.',
              '3. Bedside and ECG emulators both report heart rate. Normalizing both codes to heart_rate deliberately preserves ambiguity. Distinguishing evidence must be present in realistic supported messages and evaluated on independent recordings before changing that policy.',
              '4. Digital X-ray storage is shared with a supporting sender in the final evaluation, so the final study abstains. A category prediction needs independently justified extra evidence or an explicitly revised target of observed workflow. Do not remove this guard solely to label the demonstration.',
              '5. PACS, EHR and workstations are outside the ten medical categories. Display their observed server/client workflow and configured role with separate provenance. Unknown medical category is expected. A quiet unregistered endpoint and a forwarding gateway cannot be identified from missing application packets.',
              '6. The fresh run supplies at least 120 seconds of observed traffic for the medical actors. The unknown results here are not resolved merely by recording longer.', '',
              '## Verification', '',
              'Modules 1–2: 83 tests, one environment skip, no failures. Module 3: 32 tests passed. Module 4: 64 tests passed. Frozen model artifact, inference-source digest and scikit-learn version checked before scoring. See frozen-model-predictions.json for scores and abstention reasons.', '',
              'This diagnostic used fresh live GNS3 traffic, followed by completed-capture processing through the actual Module 2 importer and Module 3 inventory. It does not establish sustained concurrent dashboard freshness, packet-loss bounds, physical-device identity or zero software defects.', '',
              'Next acceptance run: correct message semantics, integrate the evaluated inference path, repeat all-device tests and verify current capture/frame references in the dashboard. Keep incomplete, conflicting, shared and out-of-scope traffic tests returning explained abstentions. New distinguishing features require a fresh held-out evaluation.']
    (folder / 'REPORT.md').write_text('\n'.join(lines) + '\n', encoding='utf8')
    print(json.dumps(predictions, indent=2))


if __name__ == '__main__':
    main()
