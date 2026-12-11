"""MODULE 2 - Rule-based intrusion detection.

Design principle (no arbitrary numbers)
---------------------------------------
Each rule is based on how a network attack behaves in NSL-KDD features.
Numeric thresholds are NOT guessed: they are calculated from the NORMAL
traffic of the TRAINING set only (e.g. "higher than 95% of normal traffic").
The test set is never used to choose a threshold, so there is no leakage.

Rules are simple on purpose. They cannot detect every attack (see the
'missed' analysis in the evaluation) - that is a finding of the project.
"""
import json

import pandas as pd

import config

ERROR_FLAGS = ["S0", "REJ", "RSTO", "RSTOS0", "RSTR", "SH"]


def calibrate_thresholds(train_df):
    """Learn thresholds from NORMAL training records only."""
    normal = train_df[train_df["target"] == 0]
    q = lambda col, p: float(normal[col].quantile(p))
    return {
        "serror_rate": q("serror_rate", 0.99),                # normal p99
        "count_p95": q("count", 0.95),
        "srv_count_p90": q("srv_count", 0.90),
        "dst_host_count_p90": q("dst_host_count", 0.90),
        "dst_host_srv_count_p05": q("dst_host_srv_count", 0.05),
        "dst_host_srv_count_p50": q("dst_host_srv_count", 0.50),
        "src_bytes_p99": q("src_bytes", 0.99),
    }


def save_thresholds(thresholds, path=config.RULES_FILE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(thresholds, indent=2))


def load_thresholds(path=config.RULES_FILE):
    return json.loads(path.read_text())


# Each rule: (id, name, attack it targets, why, function(df, T) -> bool Series)
RULES = [
    ("R1", "SYN flood (half-open connections)", "DoS - neptune",
     "A SYN flood leaves most connections half-open, so SYN-error rates "
     "are high for the host and its recent history. Threshold = normal p99.",
     lambda d, T: (d.serror_rate > T["serror_rate"]) &
                  (d.dst_host_serror_rate > T["serror_rate"])),
    ("R2", "Error-flag connection flood", "DoS - neptune (REJ/RSTO variant)",
     "Many failed/refused connections to one host in 2 s. Error flag AND "
     "count above the 95th percentile of normal.",
     lambda d, T: d.flag.isin(ERROR_FLAGS) & (d["count"] > T["count_p95"])),
    ("R3", "Port scan (many hosts/ports, few successes)", "Probe - portsweep, satan",
     "A scanner touches many hosts but rarely completes a service session: "
     "error flag, busy host window, and very few connections to the same service.",
     lambda d, T: d.flag.isin(ERROR_FLAGS) &
                  (d.dst_host_count >= T["dst_host_count_p90"]) &
                  (d.dst_host_srv_count <= T["dst_host_srv_count_p05"])),
    ("R4", "ICMP echo-reply flood", "DoS - smurf",
     "Smurf attacks flood a victim with ICMP echo replies (ecr_i). Many "
     "connections to that service: srv_count above normal p90.",
     lambda d, T: (d.protocol_type == "icmp") & (d.service == "ecr_i") &
                  (d.srv_count > T["srv_count_p90"])),
    ("R5", "ICMP ping sweep", "Probe - ipsweep, nmap",
     "A ping sweep sends ICMP to many different hosts (high srv_diff_host_rate) "
     "while few connections hit the same service.",
     lambda d, T: (d.protocol_type == "icmp") & (d.srv_diff_host_rate >= 0.5) &
                  (d.dst_host_srv_count <= T["dst_host_srv_count_p50"])),
    ("R6", "LAND attack", "DoS - land",
     "Source and destination address/port are identical - never valid traffic.",
     lambda d, T: d.land == 1),
    ("R7", "Malformed / wrong IP fragments", "DoS - teardrop, pod",
     "Wrong fragments are a signature of fragmentation attacks.",
     lambda d, T: d.wrong_fragment > 0),
    ("R8", "Failed login attempts", "R2L - guess_passwd",
     "Any failed login inside a connection suggests password guessing.",
     lambda d, T: d.num_failed_logins > 0),
    ("R9", "Privilege escalation indicators", "U2R - rootkit, buffer_overflow",
     "A root shell, 'su root' attempt or spawned shells inside a connection.",
     lambda d, T: (d.root_shell > 0) | (d.su_attempted > 0) | (d.num_shells > 0)),
    ("R10", "Abnormally large payload from source", "DoS - back",
     "Source bytes above the 99th percentile of normal traffic.",
     lambda d, T: d.src_bytes > T["src_bytes_p99"]),
]


def rules_table():
    """Documentation table of all rules (used in the dashboard and report)."""
    return pd.DataFrame(
        [(r[0], r[1], r[2], r[3]) for r in RULES],
        columns=["Rule", "Name", "Targets", "Why this rule"])


def apply_rules(df, thresholds):
    """Run every rule. Returns DataFrame with rule_pred and triggered_rules."""
    fired = {r[0]: r[4](df, thresholds).fillna(False).astype(bool) for r in RULES}
    fired_df = pd.DataFrame(fired, index=df.index)
    out = pd.DataFrame(index=df.index)
    out["rule_pred"] = fired_df.any(axis=1).astype(int)
    ids = fired_df.columns.to_numpy()
    out["triggered_rules"] = [
        ", ".join(ids[row]) if row.any() else "" for row in fired_df.to_numpy()
    ]
    return out
