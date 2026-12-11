# Network Intrusion Detection Analysis Using Rule-Based Detection and Machine Learning
*DRAFT generated from measured results - edit in your own words before submitting.*

## 1. Abstract
This project analyses the NSL-KDD network intrusion dataset and compares a rule-based detector with a Random Forest classifier. The rules use documented connection features with thresholds calibrated on normal training traffic. Both methods were evaluated on the separate KDDTest+ file (22,544 records). The Random Forest reached 76.9% accuracy with a detection rate of 61.4% and a false positive rate of 2.71%; the rule-based detector reached 73.5% accuracy, 54.8% detection rate and 1.89% false positive rate. Results are stored in SQLite and presented in a Streamlit dashboard.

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
| Records | 125,973 | 22,544 |
| Normal | 67,343 | 9,711 |
| Attack | 58,630 | 12,833 |
| Attack types | 22 | 37 |
| Missing values | 0 | 0 |
| Duplicate rows | 0 | 0 |

Attack categories in KDDTrain+:
```
Category  Records  Share (%)
  Normal    67343      53.46
     DoS    45927      36.46
   Probe    11656       9.25
     R2L      995       0.79
     U2R       52       0.04
```
Figures to insert: `results/category_distribution.png`, `protocol_distribution.png`, `normal_vs_attack.png`, `protocol_by_class.png`, `top_services.png`, `correlation.png`.

## 6. Analysis and findings
* Protocols: TCP, UDP and ICMP appear in the data; see `protocol_by_class.png` for how attacks split by protocol (for example, ICMP carries ping-sweep and smurf attacks).
* Neptune (a SYN flood) is the dominant DoS attack in training; errors such as S0/REJ flags and high `serror_rate` are strong indicators.
* Probe attacks show many different services/hosts touched with few successful sessions.
* R2L and U2R are extremely rare in training (995 and 52 records) and are hard for any detector.
* KDDTest+ contains **17 attack types that never occur in KDDTrain+** (3,750 records), so the test is harder than a random split.

## 7. System architecture
See `docs/DESIGN.md` (architecture and data-flow diagrams) and the About page of the app.

## 8. Data structures and algorithms
Pandas DataFrames hold records; the rules are a list of tuples `(id, name, target, reason, function)`; the Random Forest is a Scikit-learn Pipeline (`OneHotEncoder` + `RandomForestClassifier`, 100 trees). See `docs/DESIGN.md`.

## 9. Rule-based detection methodology
Ten rules (R1-R10). Thresholds are percentiles of normal training traffic, so none is arbitrary and the test set is never used to tune them.

| Rule | Name | Targets | Why this rule |
|---|---|---|---|
| R1 | SYN flood (half-open connections) | DoS - neptune | A SYN flood leaves most connections half-open, so SYN-error rates are high for the host and its recent history. Threshold = normal p99. |
| R2 | Error-flag connection flood | DoS - neptune (REJ/RSTO variant) | Many failed/refused connections to one host in 2 s. Error flag AND count above the 95th percentile of normal. |
| R3 | Port scan (many hosts/ports, few successes) | Probe - portsweep, satan | A scanner touches many hosts but rarely completes a service session: error flag, busy host window, and very few connections to the same service. |
| R4 | ICMP echo-reply flood | DoS - smurf | Smurf attacks flood a victim with ICMP echo replies (ecr_i). Many connections to that service: srv_count above normal p90. |
| R5 | ICMP ping sweep | Probe - ipsweep, nmap | A ping sweep sends ICMP to many different hosts (high srv_diff_host_rate) while few connections hit the same service. |
| R6 | LAND attack | DoS - land | Source and destination address/port are identical - never valid traffic. |
| R7 | Malformed / wrong IP fragments | DoS - teardrop, pod | Wrong fragments are a signature of fragmentation attacks. |
| R8 | Failed login attempts | R2L - guess_passwd | Any failed login inside a connection suggests password guessing. |
| R9 | Privilege escalation indicators | U2R - rootkit, buffer_overflow | A root shell, 'su root' attempt or spawned shells inside a connection. |
| R10 | Abnormally large payload from source | DoS - back | Source bytes above the 99th percentile of normal traffic. |

Calibrated thresholds: `{'serror_rate': 0.5, 'count_p95': 147.0, 'srv_count_p90': 105.0, 'dst_host_count_p90': 255.0, 'dst_host_srv_count_p05': 3.0, 'dst_host_srv_count_p50': 255.0, 'src_bytes_p99': 16787.0}`

## 10. Machine learning methodology
Random Forest (100 trees, min_samples_leaf=2, random_state=42). Categorical columns (`protocol_type`, `service`, `flag`) are one-hot encoded inside the Pipeline; unknown categories are ignored. Training used only KDDTrain+ (125,973 records, 8.41 s). Binary target: 0 = normal, 1 = attack.

## 11. Database design
SQLite with tables `analysis_runs`, `detections` (foreign key to runs, CHECK constraints) and `evaluation_results`. See `docs/DESIGN.md` for the schema diagram and the list of SQL operations.

## 12. Implementation
Python modules in `src/`, one command `python run_pipeline.py` to train and evaluate, and `streamlit run app.py` for the six-page dashboard (Dashboard, Network Traffic Analysis, Intrusion Detection, Model Performance, Detection History, About).

## 13. Testing and comparison of results
| ID | Test | Input | Expected output | Actual output | Status |
|---|---|---|---|---|---|
| TC01 | Normal network records | 200 random normal records from KDDTest+ | Most classified Normal (>= 90%) | ML says Normal for 96.5% of 200 normal records; rules for 99.0% | PASS |
| TC02 | Known attack record (neptune) | First neptune record in KDDTest+ | Both methods = Attack | rule=1 (rules R2), ml=1 (p=1.0) | PASS |
| TC03-icmp | Protocol type ICMP | First icmp record | Detection runs, returns 0/1 | rule=1, ml=1 | PASS |
| TC03-tcp | Protocol type TCP | First tcp record | Detection runs, returns 0/1 | rule=1, ml=1 | PASS |
| TC03-udp | Protocol type UDP | First udp record | Detection runs, returns 0/1 | rule=0, ml=0 | PASS |
| TC04-DoS | Attack category DoS | All 7,460 DoS records in KDDTest+ | Both detectors run; detection rate reported (not required to be 100%) | rule DR=69.3%, ML DR=79.4% | PASS |
| TC04-Probe | Attack category Probe | All 2,421 Probe records in KDDTest+ | Both detectors run; detection rate reported (not required to be 100%) | rule DR=45.8%, ML DR=73.9% | PASS |
| TC04-R2L | Attack category R2L | All 2,885 R2L records in KDDTest+ | Both detectors run; detection rate reported (not required to be 100%) | rule DR=25.0%, ML DR=5.6% | PASS |
| TC04-U2R | Attack category U2R | All 67 U2R records in KDDTest+ | Both detectors run; detection rate reported (not required to be 100%) | rule DR=58.2%, ML DR=9.0% | PASS |
| TC05 | Rule-based detection: each rule fires on its signature | Synthetic records: land=1, wrong_fragment=1, failed login, root_shell, SYN errors; plus a clean record | R6, R7, R8, R9, R1 fire respectively; clean record -> Normal | fired: {'R6': 'R6', 'R7': 'R7', 'R8': 'R8', 'R9': 'R9', 'R1': 'R1'}; clean rule_pred=0 | PASS |
| TC06 | ML detection on full KDDTest+ | 22,544 test records | Accuracy > 70%, FPR <= 10% | accuracy=0.7686, DR=0.6140, FPR=0.0271 | PASS |
| TC06b | No label leakage into features | FEATURE_COLUMNS list | 41 features, no label/difficulty/target | 41 features, leaked=[] | PASS |
| TC07a | CSV upload - valid file with label | 5 valid rows + label column | Accepted, 5 rows | accepted 5 rows; Actual labels found - accuracy can be checked. | PASS |
| TC07b | CSV upload - missing columns | CSV without duration and src_bytes | Rejected with friendly message | ValueError: Missing 2 required column(s): duration, src_bytes. The CSV must contai... | PASS |
| TC07c | CSV upload - non-numeric value | src_bytes = 'abc' | Rejected with friendly message | ValueError: Column 'src_bytes' has 1 non-numeric or empty value(s). | PASS |
| TC07d | CSV upload - empty file and invalid protocol | empty DataFrame; protocol_type='xyz' | Both rejected | empty -> The file is empty. / protocol -> protocol_type must be tcp, udp or icmp ( | PASS |
| TC07e | CSV upload - raw headerless NSL-KDD file | First 20 rows of KDDTest+.txt (no header) | Accepted, 20 rows, first row intact (tcp / neptune) | accepted 20 rows; first row = tcp / neptune | PASS |
| TC08 | Database insertion | 50 detection results | 50 rows stored | inserted 50, table count 50, 50 more rows in 3.5 ms | PASS |
| TC09 | Database retrieval (JOIN, filter, GROUP BY) | 30 stored detections | 30 rows; 3 disagreements; summary totals 30 | history=30, disagreements=3, summary total=30 | PASS |
| TC09b | Database foreign-key constraint | Detection linked to non-existent run 999 | Rejected | IntegrityError: FOREIGN KEY constraint failed | PASS |
| TC10 | Dashboard navigation | Open each of the 6 sidebar pages | All pages render without exception | 6 pages visited, problems=none | PASS |

**21 of 21 recorded checks passed.**

## 14. Results
| Method        |   Accuracy |   Precision |   Recall |   F1-score |   Detection Rate |   False Positive Rate |
|:--------------|-----------:|------------:|---------:|-----------:|-----------------:|----------------------:|
| Rule-Based    |     0.7347 |      0.9745 |   0.5484 |     0.7018 |           0.5484 |                0.0189 |
| Random Forest |     0.7686 |      0.9677 |   0.614  |     0.7513 |           0.614  |                0.0271 |

Detection rate = TP/(TP+FN); false positive rate = FP/(FP+TN).

| Method | TP | TN | FP | FN |
|---|---|---|---|---|
| Rule-Based | 7,037 | 9,527 | 184 | 5,796 |
| Random Forest | 7,880 | 9,448 | 263 | 4,953 |

Detection rate by attack category (KDDTest+):

| Category | Records | Rule-Based | Random Forest |
|---|---|---|---|
| DoS | 7,460 | 69.3% | 79.4% |
| Probe | 2,421 | 45.8% | 73.9% |
| R2L | 2,885 | 25.0% | 5.6% |
| U2R | 67 | 58.2% | 9.0% |

Detection of attack types seen vs unseen in training:

| | Records | Rule-Based DR | Random Forest DR |
|---|---|---|---|
| Seen in training | 9,083 | 65.6% | 77.0% |
| Never seen in training | 3,750 | 28.7% | 23.5% |

Prediction time on the test set: rule-based 0.0224 s, Random Forest 0.1527 s.
Figures: `comparison_bars.png`, `fpr_bars.png`, `cm_rule_based.png`, `cm_random_forest.png`, `category_rates.png`, `feature_importance.png`.

**Discussion.** The Random Forest has the higher detection rate, the Rule-Based raises fewer false alarms, and the Random Forest has the higher overall accuracy. The Random Forest learns combinations of features automatically and does well on attack types present in training, but its detection rate falls sharply on attack types it has never seen. The rules have no training dependence, so they generalise differently, but they only cover the behaviours someone thought to write down. Neither approach is clearly "best": the choice depends on whether missed attacks or false alarms cost more.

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
