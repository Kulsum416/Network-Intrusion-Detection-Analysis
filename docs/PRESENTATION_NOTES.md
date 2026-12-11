# 5-minute presentation - slides and speaking notes
(numbers come from your measured results; about 45-50 seconds per slide)

## Slide 1 - Title and introduction
Network Intrusion Detection Analysis Using Rule-Based Detection and Machine Learning. *Say:* "An intrusion detection system looks for malicious activity in network traffic. I built one that compares hand-written rules with a machine-learning model."

## Slide 2 - Problem statement and objectives
*Say:* "Which approach finds more attacks, and which raises fewer false alarms? I analyse NSL-KDD, build rules, train a Random Forest and compare them on the same test data." Objectives: analyse, rules, ML, compare detection rate and false alarms, database, dashboard.

## Slide 3 - Dataset analysis and architecture
*Say:* "NSL-KDD has 125,973 training and 22,544 test records with 41 features. Attacks are grouped into DoS, Probe, R2L and U2R. The test set has 17 attack types the model never saw in training." Show the architecture diagram: dataset -> preprocessing -> analysis -> rules and ML -> comparison -> SQLite -> Streamlit.

## Slide 4 - Algorithms, rules and database
*Say:* "Rules look at features such as SYN-error rate, connection counts, flags and failed logins; thresholds are percentiles of normal training traffic. Random Forest means many decision trees that vote. Results go into SQLite: runs, detections and evaluation tables linked by a foreign key."

## Slide 5 - Results and comparison
| Method | Accuracy | Detection rate | False positive rate |
|---|---|---|---|
| Rule-Based | 73.5% | 54.8% | 1.89% |
| Random Forest | 76.9% | 61.4% | 2.71% |

*Say:* "Random Forest finds more attacks; Rule-Based gives fewer false alarms. Detection drops for attack types not seen in training, so ML is not automatically better."

## Slide 6 - Live demo, limitations, conclusion
Demo: open Dashboard -> Intrusion Detection (pick a neptune record, run, show which rule fired and the ML probability) -> Model Performance -> Detection History. *Limitations:* old dataset, offline only, no blocking. *Conclusion:* both methods have strengths; combining them is a sensible next step.
