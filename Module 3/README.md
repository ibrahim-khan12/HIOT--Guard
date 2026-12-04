# Module 3 — Asset discovery and inventory

This folder owns Module 3's implementation, dashboard, tests, evaluation tools and
documentation. It consumes Module 2's observations rather than capturing traffic.

## Layout

| Path | Responsibility |
|---|---|
| module3/ | Discovery engine, persistence, synchronization, API, CLI and web UI |
| tests/ | Repeatable Module 3 tests |
| tools/ | Saved-capture verification, browser checks, service evaluation and stress tools |
| docs/ | Architecture, interface contract, measured evaluation and limitations |
| launch_module3.py | Python service launcher |
| run-module3.cmd | Windows launcher using the checkout's virtual environment |

The small repository-root module3 package is only a compatibility entry point.
The actual Python and UI implementation is here, with no duplicate source copy.
Shared Module 2 changes remain in the existing module2 folder.

## Run from the repository root

    & ".\Module 3\run-module3.cmd"
    .\.venv\Scripts\python.exe -m module3 serve
    .\.venv\Scripts\python.exe -m module3 serve --offline

The first two commands consume an already available Module 2 service. The last
command views previously imported records without a running sensor.
The service binds to http://127.0.0.1:8879/. It does not start any VM. Runtime state
continues to live under ignored runs/module3; moving source does not move or reset it.

### Panel walkthrough with the saved hospital recording

    .\.venv\Scripts\python.exe "Module 3/tools/show_panel_recording.py"

Open [the CT profile](http://127.0.0.1:8918/?endpoint=10.77.20.30).
The launcher checks the project and capture links in the December 3 recording
against the scenarios-v1 manifest, then applies the hospital registry from
`config.registry("gns3")` to a temporary inventory copy. Names come from IP
matches. Module 4 uses the saved traffic, the recorded direct links and the
same frozen model in both runs. To view the registry-free control alongside
the panel, run the same command with `--without-registry --port 8919`.
Set HIOT_PANEL_RUNS to the existing runs directory when using a separate checkout.
Both commands require the local recording, fitted model and TShark.

### Recording checks

Open **Evidence and health → Recording checks**. The saved panel replay checks the numbered
single-sender UDP trial on the receiver link. It hashes the retained Module 2 bytes, filters
by run ID, addresses, port and time, and compares phase and sequence numbers. The original
application receipts contain counts. For this older run the independent endpoint-link PCAPs
supply the sequence IDs. New UDP actor receipts include sequence IDs after the updated
Module 1 actor is installed. Different IDs with equal packet counts still produce a discrepancy.

For another completed trial, synchronize its recording and use the same inventory state:

    python -m module3 --state <inventory-folder> verify-stream --source-id <monitor-id> --context <capture-context.json> --run <udp-single.run.json>

For legacy receipts, supply the original sender and receiver link PCAPs using
`--sender-capture` and `--receiver-capture`. Use `--archive` for preserved, hash-named
Module 2 captures. The check requires a retained receiver-link revision covering the
trial. Its result stays associated with the tested capture digest, source and scope.

During a live capture the Module 2 recorder uses the Module 1 GNS3 adapter to sample
project nodes every 30 seconds. Module 3 preserves the latest timestamped controller
sample for each recording and compares it with address observations. Failed reads
show the error and the last successful sample from that recording instance when available.
Older scopes without a sample display **Controller state was not recorded**.

For a downloaded delivery ZIP, extract it first and create the environment inside
its hiot-guard-module3 folder before using the launcher:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt -r "Module 4/requirements-module4.txt"
    .\.venv\Scripts\python.exe -m module3 serve --offline

A delivery contains source only, so it initially has no hospital inventory.
Import an authorized Module 2 snapshot or connect to an available monitoring
service using the commands in the architecture guide.

This branch includes the Module 4 runtime dependencies needed by the optional
live-assessment adapter. Research datasets and fitted model artifacts are separate
inputs; the source delivery does not include them. Inventory-only operation does
not require a model. Model-backed assessment requires an explicitly supplied,
verified fitted-model folder and a 120-second observation window.

## Verify

    .\.venv\Scripts\python.exe -m unittest discover -s "Module 3/tests" -v
    .\.venv\Scripts\python.exe "Module 3/tools/verify_module3_browser.py" --port 8889
    .\.venv\Scripts\python.exe "Module 3/tools/evaluate_module3_service.py" --seconds 900

Run tools with the repository's dependencies installed. Browser checks additionally
need Node, Playwright and Chrome; RUNTIME_NODE_MODULES may identify a bundled
Playwright installation. Test fixtures are distinct from captured hospital data.

Read the [architecture and commands](docs/MODULE3.md) and
[evaluation and outstanding acceptance work](docs/MODULE3_EVALUATION.md).
The [CI and delivery guide](docs/CI_CD.md) explains automatic browser checks,
downloadable verified source packages and independent artifact validation.
The offline/API checks and the 12 November 2026 GNS3 live acceptance passed,
including fresh pump and CT protocol evidence, pinned-sensor MAC/frame references,
and recovery after a Module 2 API interruption. See the evaluation record for the
six checks and their limits. Module 2's separate 15-minute sustained-health check
remains failed, so this does not establish uninterrupted capture coverage.
