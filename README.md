# Network Intrusion Detection System

**Network Intrusion Detection Analysis Using Rule-Based Detection and Machine Learning**

A cybersecurity micro project. It analyses the NSL-KDD network connection records, detects intrusions in two ways
(documented detection rules and a Random Forest model), compares both on **detection rate** and **false alarms**,
stores the results in SQLite and shows everything in a Streamlit dashboard.

## Dashboard Preview

![Dashboard](docs/images/dashboard.png)

## Problem Statement

Networks generate large amounts of connection data, and malicious activity can hide among normal traffic.
Checking this data by hand is slow and error-prone. This project builds a system that analyses network connection
records, identifies intrusions using **rule-based detection** and **machine learning**, and shows how many attacks
each method finds and how many false alarms it raises.

**Objectives**
* Explore NSL-KDD records, attack types, protocols and traffic patterns
* Implement documented detection rules (R1 to R10)
* Train a Random Forest classifier
* Compare both methods on the same test data (detection rate, false positive rate, accuracy, precision, F1-score)
* Store results in SQLite and present them in a web dashboard

> This is an **offline, dataset-based** prototype. It does not capture live packets and it does not block attacks.

## Sample Output

Output of `python run_pipeline.py` (both methods tested on `KDDTest+`, 22,544 records the model never saw in training):

```text
       Method  Accuracy  Precision  Recall  F1-score  Detection Rate  False Positive Rate
   Rule-Based    0.7347     0.9745  0.5484    0.7018          0.5484               0.0189
Random Forest    0.7686     0.9677  0.6140    0.7513          0.6140               0.0271
```

| Metric (KDDTest+) | Rule-Based | Random Forest |
|---|---:|---:|
| Accuracy | 73.47% | 76.86% |
| Precision | 97.45% | 96.77% |
| Recall / Detection rate | 54.84% | 61.40% |
| F1-score | 70.18% | 75.13% |
| False positive rate | 1.89% | 2.71% |

* The Random Forest finds more attacks; the rule-based detector raises fewer false alarms.
* Detection rate by category (Rule-Based / Random Forest): DoS 69.29% / 79.41%, Probe 45.81% / 73.90%, R2L 24.96% / 5.58%, U2R 58.21% / 8.96%.
* 17 attack types in `KDDTest+` never appear in `KDDTrain+`, and both methods do poorly on them.
* All 21 automated tests pass (`results/test_report.md`).

**Example: one record on the Intrusion Detection page**

```text
Selected record : first DoS record in KDDTest+
Actual label    : neptune (DoS)
Rule-Based      : Attack  (rule R2 fired: many failed connections to one host in 2 s)
Random Forest   : Attack  (attack probability 100%)
```

All result charts are in the [`results/`](results) folder.

## Dashboard Pages

| Page | What it shows |
|---|---|
| Dashboard | Record counts, attack distribution, performance overview |
| Network Traffic Analysis | Dataset preview, protocols, attack categories, normal vs attack, features, data quality |
| Intrusion Detection | Pick a sample record or upload a CSV, run both detectors, see the reason |
| Model Performance | All metrics, confusion matrices, Rule-Based vs Random Forest |
| Detection History | Saved results read from SQLite, with filters and CSV download |
| About the Project | Problem, objectives, dataset, methods, architecture, limitations |

![Network Traffic Analysis](docs/images/traffic_analysis.png)
![Intrusion Detection](docs/images/intrusion_detection.png)
![Model Performance](docs/images/model_performance.png)
![Detection History](docs/images/detection_history.png)

## Technology Stack

| | |
|---|---|
| Language | Python 3.10 - 3.12 |
| Analysis / ML | Pandas, NumPy, Scikit-learn (Random Forest + Pipeline) |
| Database | SQLite |
| Web app | Streamlit |
| Charts | Matplotlib, Seaborn |
| Tests | Pytest |

## Dataset

NSL-KDD (official page: https://www.unb.ca/cic/datasets/nsl.html).
The two files are **not stored in this repository** because they are large. See [`data/README.md`](data/README.md).

| File | Records | Use |
|---|---|---|
| `KDDTrain+.txt` | 125,973 | Training and rule calibration |
| `KDDTest+.txt` | 22,544 | Testing only |

## How to Run (Windows, PowerShell, VS Code)

```powershell
# 1. get the project
git clone https://github.com/Kulsum416/Network-Intrusion-Detection-Analysis.git
cd Network-Intrusion-Detection-Analysis

# 2. create and activate a virtual environment
python -m venv venv
venv\Scripts\Activate.ps1             # if blocked: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 3. install libraries
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4. download the dataset into the data folder
curl.exe -L -o data/KDDTrain+.txt "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
curl.exe -L -o data/KDDTest+.txt  "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"

# 5. train the model and evaluate (about 15-60 seconds)
python run_pipeline.py

# 6. start the web app
streamlit run app.py
```

The app opens at http://localhost:8501. After the first setup you can also double-click `Launch_NIDS_Dashboard.bat`.
If the saved model cannot be loaded (different scikit-learn version), the app offers a **Train model** button, or run step 5 again.

## Tests

```powershell
python -m pytest tests -v                 # 21 automated checks
python tests/run_test_report.py           # writes results/test_report.md (test-case table)
```

## Project Structure

```
Network-Intrusion-Detection-Analysis/
├── app.py                  Streamlit dashboard (6 pages)
├── run_pipeline.py         train + evaluate + save results + fill the database
├── config.py               paths and settings
├── requirements.txt
├── data/                   dataset instructions (files are downloaded separately)
├── models/                 rule thresholds (the trained model is created by run_pipeline.py)
├── src/
│   ├── preprocessing.py        column names, labels, loading
│   ├── data_analysis.py        traffic analysis tables and charts
│   ├── rule_based_detection.py rules R1-R10 and threshold calculation
│   ├── model_training.py       Random Forest pipeline
│   ├── prediction.py           CSV validation and running both detectors
│   ├── evaluation.py           metrics and comparison
│   ├── database.py             SQLite schema and queries
│   └── plotting.py             chart theme
├── tests/                  pytest suite and test-report generator
├── results/                metrics, charts, test report
└── docs/                   design document, screenshots, report and presentation
```

## CSV Format for the Intrusion Detection Page

A header row with the 41 NSL-KDD feature names (`duration, protocol_type, service, flag, src_bytes, ...`),
and optionally a `label` column (`normal`, `neptune`, ...). A raw headerless NSL-KDD file also works.
The page has a button that downloads a ready-made sample CSV.

## Method Summary

* `KDDTrain+` is used for training and for calibrating the rule thresholds; `KDDTest+` is used **only** for testing.
* Rule thresholds are percentiles of **normal training traffic**; no value is guessed or tuned on the test set.
* Binary target: 0 = Normal, 1 = Attack. Detection rate = TP / (TP + FN); false positive rate = FP / (FP + TN).
* Random Forest: 100 trees, minimum 2 records per leaf, random seed 42; one-hot encoding is part of the Scikit-learn pipeline.
* Database tables: `analysis_runs`, `detections` (foreign key to runs) and `evaluation_results`. See [`docs/DESIGN.md`](docs/DESIGN.md).

## Limitations

NSL-KDD is an old benchmark; the analysis is offline (no live packet capture); performance depends on the training data;
false positives and false negatives occur; simple rules cannot catch every attack; unseen attacks are detected poorly;
the system does not block traffic and is not an enterprise-grade intrusion prevention system.

## Author and Role

**M Umme Kulsum**, B.Tech Computer Science and Engineering (Cybersecurity), Alliance University, Bengaluru.
Individual micro project: data analysis, rule design, model training, database, dashboard, testing, documentation.

## Reference

M. Tavallaee, E. Bagheri, W. Lu and A. A. Ghorbani, "A Detailed Analysis of the KDD CUP 99 Data Set", IEEE CISDA, 2009.