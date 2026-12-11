"""Create docs/REPORT_DRAFT.md and docs/PRESENTATION_NOTES.md from YOUR measured results.

    python generate_report_draft.py

Run it AFTER run_pipeline.py and the tests. Every number comes from
results/metrics.json and results/test_report.md - nothing is typed by hand.
Paste the text into Word, add screenshots, and keep the report at 6-10 pages.
"""
import config
from src import data_analysis as da
from src import evaluation as ev
from src import preprocessing as pp
from src import rule_based_detection as rb


def pct(x, d=1):
    return f"{x * 100:.{d}f}%"


def main():
    r = ev.load_metrics()
    train = pp.load_nslkdd(config.TRAIN_FILE)
    test = pp.load_nslkdd(config.TEST_FILE)
    rbm, rfm = r["rule_based"], r["random_forest"]
    u = r["unseen_attacks"]
    cat = r["per_category_detection_rate"]
    dr_winner = "Random Forest" if rfm["detection_rate"] > rbm["detection_rate"] else "Rule-Based"
    fpr_winner = "Rule-Based" if rbm["false_positive_rate"] < rfm["false_positive_rate"] else "Random Forest"
    acc_winner = "Random Forest" if rfm["accuracy"] > rbm["accuracy"] else "Rule-Based"
    comp = ev.comparison_table(r).to_markdown(index=False) if hasattr(
        ev.comparison_table(r), "to_markdown") else ev.comparison_table(r).to_string(index=False)
    try:
        comp = ev.comparison_table(r).to_markdown(index=False)
    except ImportError:  # 'tabulate' not installed
        cols = list(ev.comparison_table(r).columns)
        rows = ev.comparison_table(r).values.tolist()
        comp = "| " + " | ".join(cols) + " |\n|" + "---|" * len(cols) + "\n" + "\n".join(
            "| " + " | ".join(str(v) for v in row) + " |" for row in rows)
    cat_rows = "\n".join(
        f"| {k} | {v['records']:,} | {pct(v['rule_based'])} | {pct(v['random_forest'])} |"
        for k, v in cat.items())
    tests_md = (config.RESULTS_DIR / "test_report.md").read_text(encoding="utf-8") \
        if (config.RESULTS_DIR / "test_report.md").exists() else "(run tests/run_test_report.py first)"
    cats_train = da.category_table(train).to_string(index=False)
    RULES_MD = "| Rule | Name | Targets | Why this rule |\n|---|---|---|---|\n" + "\n".join(
        f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rb.rules_table().values.tolist())

    report = f"""# Network Intrusion Detection Analysis Using Rule-Based Detection and Machine Learning
*DRAFT generated from measured results - edit in your own words before submitting.*

## 1. Abstract
This project analyses the NSL-KDD network intrusion dataset and compares a rule-based detector with a Random Forest classifier. The rules use documented connection features with thresholds calibrated on normal training traffic. Both methods were evaluated on the separate KDDTest+ file ({r['test_records']:,} records). The Random Forest reached {pct(rfm['accuracy'])} accuracy with a detection rate of {pct(rfm['detection_rate'])} and a false positive rate of {pct(rfm['false_positive_rate'], 2)}; the rule-based detector reached {pct(rbm['accuracy'])} accuracy, {pct(rbm['detection_rate'])} detection rate and {pct(rbm['false_positive_rate'], 2)} false positive rate. Results are stored in SQLite and presented in a Streamlit dashboard.

## 2. Introduction
An intrusion detection system (IDS) watches network activity for malicious behaviour. Signature or rule-based systems are fast and explainable but only detect what their rules describe. Machine-learning systems learn patterns from labelled examples. This project builds both on the same data and compares them honestly.

## 3. Problem statement
Develop a network intrusion detection analysis system that explores network connection records, identifies attack types, protocols and traffic patterns, and compares rule-based detection with an ML model in terms of detection rate and false alarms.

## 4. Objectives
1. Analyse network traffic records, attack categories, protocols and traffic patterns.
2. Pre-process NSL-KDD without data leakage.
3. Implement documented detection rules.
4. Train a Random Forest classifier.
5. Compare detection rate and false positive rate on the same test data.
6. Store results in a database and build a web dashboard.

## 5. Dataset description
NSL-KDD is an improved version of KDD'99 with duplicate records removed. Each record summarises one network connection with 41 features (basic connection features, content features, 2-second time-window traffic features and 100-connection host-based features), a label and a difficulty score. These are connection summaries, **not raw packets**.

| | KDDTrain+ | KDDTest+ |
|---|---|---|
| Records | {len(train):,} | {len(test):,} |
| Normal | {int((train.target == 0).sum()):,} | {int((test.target == 0).sum()):,} |
| Attack | {int(train.target.sum()):,} | {int(test.target.sum()):,} |
| Attack types | {train[train.target == 1].label.nunique()} | {test[test.target == 1].label.nunique()} |
| Missing values | {pp.data_quality_report(train)['missing_values']} | {pp.data_quality_report(test)['missing_values']} |
| Duplicate rows | {pp.data_quality_report(train)['duplicate_rows']} | {pp.data_quality_report(test)['duplicate_rows']} |

Attack categories in KDDTrain+:
```
{cats_train}
```
Figures to insert: `results/category_distribution.png`, `protocol_distribution.png`, `normal_vs_attack.png`, `protocol_by_class.png`, `top_services.png`, `correlation.png`.

## 6. Analysis and findings
* Protocols: TCP, UDP and ICMP appear in the data; see `protocol_by_class.png` for how attacks split by protocol (for example, ICMP carries ping-sweep and smurf attacks).
* Neptune (a SYN flood) is the dominant DoS attack in training; errors such as S0/REJ flags and high `serror_rate` are strong indicators.
* Probe attacks show many different services/hosts touched with few successful sessions.
* R2L and U2R are extremely rare in training ({int((train.category == 'R2L').sum()):,} and {int((train.category == 'U2R').sum())} records) and are hard for any detector.
* KDDTest+ contains **{u['unseen_types']} attack types that never occur in KDDTrain+** ({u['unseen_records']:,} records), so the test is harder than a random split.

## 7. System architecture
See `docs/DESIGN.md` (architecture and data-flow diagrams) and the About page of the app.

## 8. Data structures and algorithms
Pandas DataFrames hold records; the rules are a list of tuples `(id, name, target, reason, function)`; the Random Forest is a Scikit-learn Pipeline (`OneHotEncoder` + `RandomForestClassifier`, {100} trees). See `docs/DESIGN.md`.

## 9. Rule-based detection methodology
Ten rules (R1-R10). Thresholds are percentiles of normal training traffic, so none is arbitrary and the test set is never used to tune them.

{RULES_MD}

Calibrated thresholds: `{rb.load_thresholds()}`

## 10. Machine learning methodology
Random Forest ({100} trees, min_samples_leaf=2, random_state=42). Categorical columns (`protocol_type`, `service`, `flag`) are one-hot encoded inside the Pipeline; unknown categories are ignored. Training used only KDDTrain+ ({r['train_records']:,} records, {r['training_seconds']} s). Binary target: 0 = normal, 1 = attack.

## 11. Database design
SQLite with tables `analysis_runs`, `detections` (foreign key to runs, CHECK constraints) and `evaluation_results`. See `docs/DESIGN.md` for the schema diagram and the list of SQL operations.

## 12. Implementation
Python modules in `src/`, one command `python run_pipeline.py` to train and evaluate, and `streamlit run app.py` for the six-page dashboard (Dashboard, Network Traffic Analysis, Intrusion Detection, Model Performance, Detection History, About).

## 13. Testing and comparison of results
{tests_md}

## 14. Results
{comp}

Detection rate = TP/(TP+FN); false positive rate = FP/(FP+TN).

| Method | TP | TN | FP | FN |
|---|---|---|---|---|
| Rule-Based | {rbm['TP']:,} | {rbm['TN']:,} | {rbm['FP']:,} | {rbm['FN']:,} |
| Random Forest | {rfm['TP']:,} | {rfm['TN']:,} | {rfm['FP']:,} | {rfm['FN']:,} |

Detection rate by attack category (KDDTest+):

| Category | Records | Rule-Based | Random Forest |
|---|---|---|---|
{cat_rows}

Detection of attack types seen vs unseen in training:

| | Records | Rule-Based DR | Random Forest DR |
|---|---|---|---|
| Seen in training | {u['seen_records']:,} | {pct(u['seen_rule_dr'])} | {pct(u['seen_ml_dr'])} |
| Never seen in training | {u['unseen_records']:,} | {pct(u['unseen_rule_dr'])} | {pct(u['unseen_ml_dr'])} |

Prediction time on the test set: rule-based {r['timing_seconds']['rule_based']} s, Random Forest {r['timing_seconds']['random_forest']} s.
Figures: `comparison_bars.png`, `fpr_bars.png`, `cm_rule_based.png`, `cm_random_forest.png`, `category_rates.png`, `feature_importance.png`.

**Discussion.** The {dr_winner} has the higher detection rate, the {fpr_winner} raises fewer false alarms, and the {acc_winner} has the higher overall accuracy. The Random Forest learns combinations of features automatically and does well on attack types present in training, but its detection rate falls sharply on attack types it has never seen. The rules have no training dependence, so they generalise differently, but they only cover the behaviours someone thought to write down. Neither approach is clearly "best": the choice depends on whether missed attacks or false alarms cost more.

## 15. Limitations
NSL-KDD is an old benchmark; the system analyses stored records offline and does not capture live packets; performance depends on the training data; false positives and negatives occur; simple rules cannot detect every attack; unknown attacks are not detected reliably; the system does not block traffic and is not an enterprise-grade IPS.

## 16. Conclusion and future enhancements
Both detectors were built, evaluated on the same untouched test set and compared on detection rate and false positive rate. Future work: multi-class classification, hyper-parameter tuning and other algorithms, newer datasets such as CIC-IDS2017, live flow capture, alerting.

## 17. References
1. M. Tavallaee, E. Bagheri, W. Lu, A. Ghorbani, "A Detailed Analysis of the KDD CUP 99 Data Set", IEEE CISDA, 2009.
2. NSL-KDD dataset, University of New Brunswick: https://www.unb.ca/cic/datasets/nsl.html
3. L. Breiman, "Random Forests", Machine Learning 45(1), 2001.
4. Scikit-learn documentation: https://scikit-learn.org
5. Streamlit documentation: https://docs.streamlit.io
"""
    (config.DOCS_DIR / "REPORT_DRAFT.md").write_text(report, encoding="utf-8")

    notes = f"""# 5-minute presentation - slides and speaking notes
(numbers come from your measured results; about 45-50 seconds per slide)

## Slide 1 - Title and introduction
Network Intrusion Detection Analysis Using Rule-Based Detection and Machine Learning. *Say:* "An intrusion detection system looks for malicious activity in network traffic. I built one that compares hand-written rules with a machine-learning model."

## Slide 2 - Problem statement and objectives
*Say:* "Which approach finds more attacks, and which raises fewer false alarms? I analyse NSL-KDD, build rules, train a Random Forest and compare them on the same test data." Objectives: analyse, rules, ML, compare detection rate and false alarms, database, dashboard.

## Slide 3 - Dataset analysis and architecture
*Say:* "NSL-KDD has {len(train):,} training and {len(test):,} test records with 41 features. Attacks are grouped into DoS, Probe, R2L and U2R. The test set has {u['unseen_types']} attack types the model never saw in training." Show the architecture diagram: dataset -> preprocessing -> analysis -> rules and ML -> comparison -> SQLite -> Streamlit.

## Slide 4 - Algorithms, rules and database
*Say:* "Rules look at features such as SYN-error rate, connection counts, flags and failed logins; thresholds are percentiles of normal training traffic. Random Forest means many decision trees that vote. Results go into SQLite: runs, detections and evaluation tables linked by a foreign key."

## Slide 5 - Results and comparison
| Method | Accuracy | Detection rate | False positive rate |
|---|---|---|---|
| Rule-Based | {pct(rbm['accuracy'])} | {pct(rbm['detection_rate'])} | {pct(rbm['false_positive_rate'], 2)} |
| Random Forest | {pct(rfm['accuracy'])} | {pct(rfm['detection_rate'])} | {pct(rfm['false_positive_rate'], 2)} |

*Say:* "{dr_winner} finds more attacks; {fpr_winner} gives fewer false alarms. Detection drops for attack types not seen in training, so ML is not automatically better."

## Slide 6 - Live demo, limitations, conclusion
Demo: open Dashboard -> Intrusion Detection (pick a neptune record, run, show which rule fired and the ML probability) -> Model Performance -> Detection History. *Limitations:* old dataset, offline only, no blocking. *Conclusion:* both methods have strengths; combining them is a sensible next step.
"""
    (config.DOCS_DIR / "PRESENTATION_NOTES.md").write_text(notes, encoding="utf-8")
    print("Wrote docs/REPORT_DRAFT.md and docs/PRESENTATION_NOTES.md")


if __name__ == "__main__":
    main()
