# IoMT Guard — Module 4
## Device classification and workflow assessment

Assess supported medical-emulator categories from passive evidence, explain the observed workflow, and retain unknown when the available evidence cannot justify a category.

This is the **module-4** branch. The diagram and descriptions below reflect its committed implementation boundary. Earlier-module dependencies may also be present in this checkout.

## Architecture

![Module 4 architecture](docs/assets/module-4-architecture.svg)

**Input:** Module 2 packet/protocol evidence and Module 3 endpoint/recording context, including capture hashes and supporting frames.

**Output:** Offline category/unknown predictions and evaluation metrics; a separate conservative live workflow assessment and revision-bound context handoff in Module 3.

## Functionality and evidence

| Stage | What happens | Result / evidence |
| --- | --- | --- |
| Offline evidence/features | Build semantic and traffic features over the defined endpoint-session windows and apply evidence rules. | Supported category or abstention with provenance. |
| Model comparison | Fit Random Forest and histogram gradient boosting using grouped training, calibration and validation before holdout scoring. | Frozen selection and a separately evaluated optional fallback. |
| Final lab evaluation | Score rules and selected fallback on familiar Python and HAPI/DCMTK transfer cohorts. | Per-category results, confusion matrices, unknown coverage and recorded limitations. |
| Live workflow assessment | Inspect retained evidence at the asset revision and check coverage/quality. | Workflow, category/unknown, method/version, explanation and frame references. |
| UI and handoff | Attach the assessment to the Module 3 profile and expose a revision-bound context interface. | Current/pending/unavailable states; actual downstream detector integration remains open on this branch. |

## Technology stack

Python, scikit-learn 1.7.2, joblib 1.6.0, Zeek/TShark evidence, SQLite and the Module 3 interface. HAPI/DCMTK provide an independent experiment stack.

## Setup and run

Run commands from the repository root in the project Python environment. If no environment exists, create it and install the dependencies required by this module:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt

    .\.venv\Scripts\python.exe -m pip install -r requirements-module2.txt -r "Module 4/requirements-module4.txt"
    .\.venv\Scripts\python.exe -m module4 --help

Use the [experiment instructions](<Module 4/README.md>) and [final evaluation protocol](<Module 4/docs/FINAL_EVALUATION_PROTOCOL.md>) for capture, fitting and scoring. The live assessment is hosted in Module 3; it is not a separate final-study inference dashboard.

The [earlier lab setup reference](LAB_SETUP_REFERENCE.md) preserves GNS3 image/topology instructions and historical development details. Verify the VM's current private address instead of assuming an address from an old report.

## Source map

| Path | Responsibility |
| --- | --- |
| Module 4/module4 | Classification, collection, features, experiments and evaluation. |
| Module 4/tests / tools / docs | Regression tests, corpus tools and measured research records. |
| Module 3/module3/classification.py | Revision-bound assessment attachment and live workflow context. |
| module4 at repository root | Compatibility entry point for python -m module4. |

## Verification

    .\.venv\Scripts\python.exe -m unittest discover -s "Module 4/tests" -v

Tests do not recreate the 90-session study or provide missing recordings/models. Reproduction needs the recorded corpus and trusted artifacts described in the final results.

This README update does not represent a new test run. Use the linked evaluation records for their dates, tested revisions, results and infrastructure assumptions. Keep fresh acceptance evidence with the revision actually presented.

## Boundaries and limitations

- The ten supported categories describe configured emulator roles, not validated physical manufacturer/model identity.
- The final offline classifier and conservative live workflow assessment are distinct paths; their results are not interchangeable.
- At 120 seconds, both test cohorts achieved 0.700 ten-category macro F1. The selected semantic histogram-boosting fallback added zero correct decisions and zero errors; rules are the default lab result.
- Bedside monitor, ECG monitor and portable X-ray remained unresolved under the tested evidence. Unknown medical cases count against recall.
- One and two capture batches in the test cohorts limit statistical independence and generalization claims. Clinical criticality stays authorized policy context.

Raw captures, databases, credentials, runtime manifests and local artifacts under runs/ are not supplied by a source checkout. Use authorized lab traffic and synthetic clinical data.

## Detailed documentation

[Module README](<Module 4/README.md>) · [Final results](<Module 4/docs/FINAL_EVALUATION_RESULTS.md>) · [Evaluation protocol](<Module 4/docs/FINAL_EVALUATION_PROTOCOL.md>)
