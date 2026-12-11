# Network Intrusion Detection System

**Network Intrusion Detection Analysis Using Rule-Based Detection and Machine Learning**

A Streamlit web application that explores the NSL-KDD dataset, detects intrusions with
(1) documented rules and (2) a Random Forest model, and compares both on detection rate
and false alarms. Results are stored in SQLite.

## Dashboard Preview

![Network Intrusion Detection Dashboard](docs/images/dashboard.png)

| Stack | |
|---|---|
| Language | Python 3.10 - 3.12 |
| Analysis / ML | Pandas, NumPy, Scikit-learn (Random Forest + Pipeline) |
| Database | SQLite |
| Web app | Streamlit |
| Charts | Matplotlib, Seaborn |

## Features
* **Dashboard** - totals, attack distribution, performance overview
* **Network Traffic Analysis** - preview, protocols, attack categories, normal vs attack, feature analysis, glossary, data quality
* **Intrusion Detection** - pick a sample record or upload a CSV; both detectors run; shows which rule fired and why
* **Model Performance** - accuracy, precision, recall, F1, detection rate, false positive rate, confusion matrices, comparison
* **Detection History** - results retrieved from SQLite (filters, CSV export)
* **About** - problem, objectives, architecture, methodology, limitations

## Quick start (Windows, PowerShell, inside VS Code)

```powershell
# 1. open the project folder in VS Code, then open Terminal > New Terminal
python --version                      # 3.10, 3.11 or 3.12 recommended

# 2. create and activate a virtual environment
python -m venv venv
venv\Scripts\Activate.ps1             # if blocked: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 3. install libraries
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4. dataset - the two files should already be in data/. If not:
curl.exe -L -o data/KDDTrain+.txt "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
curl.exe -L -o data/KDDTest+.txt  "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"

# 5. train the model and evaluate on YOUR computer (about 15-60 seconds)
python run_pipeline.py

# 6. start the web app
streamlit run app.py
```
The app opens at http://localhost:8501.

If you see `Activate.ps1 cannot be loaded`, run the `Set-ExecutionPolicy` line shown above, then activate again.
If the saved model cannot be loaded (different scikit-learn version), the app offers a **Train model** button, or just run step 5 again.

## Tests

```powershell
python -m pytest tests -v                 # automated tests
python tests/run_test_report.py           # writes results/test_report.md (test-case table)
python generate_report_draft.py           # report + presentation drafts from your real numbers
```

## Project structure

```
network-intrusion-detection/
├── app.py                  Streamlit dashboard (6 pages)
├── run_pipeline.py         train + evaluate + save results + seed database
├── generate_report_draft.py  report / presentation drafts from measured results
├── config.py               paths and settings
├── requirements.txt
├── .streamlit/config.toml  dark navy theme
├── data/                   KDDTrain+.txt, KDDTest+.txt (see data/README.md)
├── models/                 saved Random Forest pipeline + rule thresholds
├── src/
│   ├── preprocessing.py        column names, labels, loading
│   ├── data_analysis.py        Module 1 - traffic analysis
│   ├── rule_based_detection.py Module 2 - rules R1-R10
│   ├── model_training.py       Module 3 - Random Forest pipeline
│   ├── prediction.py           CSV validation + run both detectors
│   ├── evaluation.py           Module 4 - metrics and comparison
│   ├── database.py             Module 5 - SQLite
│   └── plotting.py             shared chart theme
├── tests/                  pytest suite + test-case report generator
├── results/                charts, metrics.json, comparison_table.csv, test_report.md
└── docs/                   DESIGN.md, REPORT_DRAFT.md, PRESENTATION_NOTES.md
```

## CSV format for the Intrusion Detection page
A header row with the 41 NSL-KDD feature names (`duration, protocol_type, service, flag, src_bytes, ...`),
optionally a `label` column (`normal`, `neptune`, ...). A raw headerless NSL-KDD file also works.
The page has a button that downloads a ready-made sample CSV.

## Method summary
* `KDDTrain+` is used for training and for calibrating rule thresholds; `KDDTest+` is used **only** for testing.
* Rule thresholds are percentiles of **normal training traffic**; no value is guessed or tuned on the test set.
* Binary target: 0 = Normal, 1 = Attack. Detection Rate = TP/(TP+FN); False Positive Rate = FP/(FP+TN).
* Measured results are in `results/metrics.json` and are produced by your own run - nothing is hard-coded.

## Limitations
NSL-KDD is an old benchmark; analysis is offline (no live packet capture); performance depends on the
training data; false positives and negatives occur; simple rules cannot catch every attack; unseen
attacks are detected poorly; the system does not block traffic and is not enterprise-grade.

## Pushing to GitHub

```powershell
git init
git add .
git commit -m "Initial project structure and README"
git branch -M main
git remote add origin https://github.com/<your-username>/network-intrusion-detection.git
git push -u origin main
```
Large dataset files and the trained model are listed in `.gitignore`; the README tells readers how to get/recreate them.
Make small commits as you go (for example "Add rule-based detection", "Add Streamlit history page").

## Dataset reference
Tavallaee et al., "A Detailed Analysis of the KDD CUP 99 Data Set", 2009 - https://www.unb.ca/cic/datasets/nsl.html
