# IoMT Guard — Module 3
## Observed asset discovery and inventory

Build persistent, explainable endpoint and communication profiles from Module 2 observations while keeping registry configuration separate from observed evidence.

This is the **module-3** branch. The diagram and descriptions below reflect its committed implementation boundary. Earlier-module dependencies may also be present in this checkout.

## Architecture

![Module 3 architecture](docs/assets/module-3-architecture.svg)

**Input:** A consistent Module 2 discovery snapshot or explicit offline import, including canonical flows, evidence, source identity, scope and revision.

**Output:** Scoped asset profiles, communication relationships, audit history, read-only inventory APIs and filtered exports.

## Functionality and evidence

| Stage | What happens | Result / evidence |
| --- | --- | --- |
| Validate and stage | Synchronize over HTTP or import an explicit framed snapshot/legacy export; validate before applying it. | Source/scope/revision identity and temporary SQLite staging. |
| Reconcile profiles | Transactionally update observed endpoints, ports, peers, protocol participation and first/last observations. | Transmitting, addressed-only or unresolved presence; withdrawn records retain history. |
| Attribute context | Attach authorized registry entries and explicit direct-link configuration. | Configured roles/criticality and link-context MAC observations remain distinct from observed facts. |
| Persist history | Store inventory, communications and audit events; retain inventory when the upstream service is unavailable. | Scoped asset identity and explainable change history. |
| Present and export | Show profiles, communications, packet provenance and synchronization health; support filters and exports. | Inventory console/API on port 8879 and evidence for downstream consumers. |

## Technology stack

Python standard library, HTTP, JSON/JSONL, SQLite, HTML, CSS and JavaScript. Browser verification uses Node.js and Playwright.

## Setup and run

Run commands from the repository root in the project Python environment. If no environment exists, create it and install the dependencies required by this module:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt

    & ".\Module 3\run-module3.cmd"

Open http://127.0.0.1:8879/. Module 2 must already be available for synchronization. To view previously imported state explicitly offline:

    .\.venv\Scripts\python.exe -m module3 serve --offline

A fresh checkout has no populated inventory. Import an authorized snapshot or connect to monitoring using the module guide.

The [earlier lab setup reference](LAB_SETUP_REFERENCE.md) preserves GNS3 image/topology instructions and historical development details. Verify the VM's current private address instead of assuming an address from an old report.

## Source map

| Path | Responsibility |
| --- | --- |
| Module 3/module3/input.py / sync.py | Snapshot validation and synchronization. |
| Module 3/module3/store.py | Inventory reconciliation, persistence and audit. |
| Module 3/module3/server.py / app.js / index.html | Read-only API and operator interface. |
| Module 3/tests / tools / docs | Regression checks, evaluation tooling and interface documentation. |

## Verification

    .\.venv\Scripts\python.exe -m unittest discover -s "Module 3/tests" -v

Browser checks and live acceptance have separate setup and evidence requirements; see the [module evaluation](<Module 3/docs/MODULE3_EVALUATION.md>).

This README update does not represent a new test run. Use the linked evaluation records for their dates, tested revisions, results and infrastructure assumptions. Keep fresh acceptance evidence with the revision actually presented.

## Boundaries and limitations

- An inventory count is an address-entry count, not a count of physical devices.
- Silent endpoints may remain undiscovered; addressed-only entries do not establish a responding device.
- An IP-based registry association is not authenticated identity. Routed MAC addresses can belong to a next hop.
- This branch implements discovery, not medical-device category inference, threat scoring or enforcement. Those stages belong to later modules.
- Input outages preserve stored profiles, but stored data must not be presented as fresh live observations.

Raw captures, databases, credentials, runtime manifests and local artifacts under runs/ are not supplied by a source checkout. Use authorized lab traffic and synthetic clinical data.

## Detailed documentation

[Module README](<Module 3/README.md>) · [Architecture, schemas and commands](<Module 3/docs/MODULE3.md>) · [Evaluation](<Module 3/docs/MODULE3_EVALUATION.md>)
