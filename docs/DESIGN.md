# Design Document

## 1. System architecture

```mermaid
flowchart TD
    A[NSL-KDD Dataset<br/>KDDTrain+ / KDDTest+] --> B[Data Preprocessing<br/>names, labels, one-hot encoding]
    B --> C[Network Traffic Analysis]
    B --> D[Rule-Based Detection]
    B --> E[Random Forest Detection]
    D --> F[Performance Comparison]
    E --> F
    F --> G[(SQLite Database)]
    C --> H[Streamlit Dashboard]
    F --> H
    G --> H
```

## 2. Data flow

```mermaid
flowchart LR
    U[User] -->|select sample / upload CSV| V[Validation]
    V -->|clean records| R[Rule engine R1-R10]
    V -->|clean records| M[Random Forest pipeline]
    R -->|rule_pred + triggered rules| S[Result table]
    M -->|ml_pred + probability| S
    S -->|Save button| DB[(SQLite: detections)]
    DB -->|SELECT / JOIN / GROUP BY| H[Detection History page]
```

## 3. Module map

| File | Responsibility |
|---|---|
| `src/preprocessing.py` | Column names, attack-to-category map, loading, binary target |
| `src/data_analysis.py` | Module 1 - tables and charts for traffic analysis |
| `src/rule_based_detection.py` | Module 2 - threshold calibration and rules R1-R10 |
| `src/model_training.py` | Module 3 - Pipeline (one-hot + Random Forest), save/load |
| `src/prediction.py` | CSV validation and running both detectors |
| `src/evaluation.py` | Module 4 - metrics, comparison table and charts |
| `src/database.py` | Module 5 - SQLite schema and SQL operations |
| `app.py` | Module 6 - Streamlit dashboard (6 pages) |
| `run_pipeline.py` | Train, evaluate, save results, seed the database |

## 4. Database schema (SQLite)

```mermaid
erDiagram
    analysis_runs ||--o{ detections : "has"
    analysis_runs {
        INTEGER run_id PK
        TEXT run_time
        TEXT source
        INTEGER n_records
    }
    detections {
        INTEGER detection_id PK
        INTEGER run_id FK
        TEXT protocol_type
        TEXT service
        TEXT flag
        REAL duration
        REAL src_bytes
        REAL dst_bytes
        REAL conn_count
        TEXT rule_prediction
        TEXT triggered_rules
        TEXT ml_prediction
        REAL ml_probability
        TEXT actual_label
        TEXT detected_at
    }
    evaluation_results {
        INTEGER eval_id PK
        TEXT eval_time
        TEXT method
        INTEGER test_records
        REAL accuracy
        REAL precision_score
        REAL recall
        REAL f1
        REAL detection_rate
        REAL false_positive_rate
        INTEGER tp
        INTEGER tn
        INTEGER fp
        INTEGER fn
    }
```

* `analysis_runs` is the parent table: one row per analysis session.
* `detections` is the child table linked by the foreign key `run_id`
  (foreign keys are switched on with `PRAGMA foreign_keys = ON`).
* `CHECK` constraints only allow `'Normal'` or `'Attack'` as predictions.
* An index on `detections(run_id)` speeds up filtering by run.
* Only NSL-KDD connection features are stored, no personal data.

### SQL operations used

| Operation | Where |
|---|---|
| `CREATE TABLE IF NOT EXISTS` | `init_db()` - database is created automatically |
| `INSERT` (parameterised, `executemany`) | `insert_run`, `insert_detections`, `insert_evaluation` |
| `SELECT ... JOIN ... WHERE ... ORDER BY ... LIMIT` | `get_history()` |
| `SELECT ... GROUP BY` | `get_prediction_summary()` |
| subquery `MAX(eval_time)` | `get_latest_evaluation()` |
| `DELETE` | `clear_history()` |

All queries use `?` placeholders, which prevents SQL injection.

## 5. Algorithms

### Rule-based detection
Ten rules (see `rules_table()` or the Model Performance page). A record is
flagged *Attack* if **any** rule fires, and the IDs of the fired rules are shown.
Numeric thresholds are percentiles of **normal training traffic** only
(for example, "count above the 95th percentile of normal"), saved in
`models/rule_thresholds.json`. Rules that look at a flag such as `land`
or `root_shell` use no threshold at all.

Data structures: each rule is a tuple `(id, name, target, reason, function)`
stored in the list `RULES`; evaluation is vectorised with Pandas boolean masks.

### Random Forest
1. Take many random samples (with replacement) of the training records.
2. Grow one decision tree on each sample, each split using a random subset of features.
3. For a new record every tree votes *Normal* or *Attack*; the majority wins
   and the share of votes is the attack probability.

Preprocessing is part of a Scikit-learn `Pipeline`:
`OneHotEncoder` for `protocol_type`, `service`, `flag` (unknown categories
ignored) and numeric columns passed through (trees need no scaling).
The pipeline is fitted on KDDTrain+ only, then applied unchanged to KDDTest+.

### Metrics
```
Detection Rate      = TP / (TP + FN)
False Positive Rate = FP / (FP + TN)
Precision           = TP / (TP + FP)
Accuracy            = (TP + TN) / total
F1                  = 2 * Precision * Recall / (Precision + Recall)
```
Positive class = Attack.
