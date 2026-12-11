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