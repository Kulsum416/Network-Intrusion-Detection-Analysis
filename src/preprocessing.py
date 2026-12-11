"""Loading and preparing the NSL-KDD dataset.

NSL-KDD files (KDDTrain+.txt / KDDTest+.txt) have NO header row.
Each row has 41 features + 1 label (attack name) + 1 'difficulty' score.
"""
import pandas as pd

import config

# The 41 official NSL-KDD feature names, in file order.
FEATURE_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files",
    "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
ALL_COLUMNS = FEATURE_COLUMNS + ["label", "difficulty"]

CATEGORICAL_COLUMNS = ["protocol_type", "service", "flag"]
NUMERIC_COLUMNS = [c for c in FEATURE_COLUMNS if c not in CATEGORICAL_COLUMNS]

# Mapping of each attack name to its attack category.
ATTACK_CATEGORY = {"normal": "Normal"}
for _name in ["back", "land", "neptune", "pod", "smurf", "teardrop",
              "apache2", "udpstorm", "processtable", "worm", "mailbomb"]:
    ATTACK_CATEGORY[_name] = "DoS"
for _name in ["satan", "ipsweep", "nmap", "portsweep", "mscan", "saint"]:
    ATTACK_CATEGORY[_name] = "Probe"
for _name in ["guess_passwd", "ftp_write", "imap", "phf", "multihop",
              "warezmaster", "warezclient", "spy", "xlock", "xsnoop",
              "snmpguess", "snmpgetattack", "httptunnel", "sendmail", "named"]:
    ATTACK_CATEGORY[_name] = "R2L"
for _name in ["buffer_overflow", "loadmodule", "rootkit", "perl",
              "sqlattack", "xterm", "ps"]:
    ATTACK_CATEGORY[_name] = "U2R"


def load_nslkdd(path):
    """Read a raw NSL-KDD file and add helper columns.

    Adds:
      category : Normal / DoS / Probe / R2L / U2R
      target   : 0 = normal, 1 = attack (binary label used for detection)
    """
    df = pd.read_csv(path, header=None, names=ALL_COLUMNS)
    df["label"] = df["label"].str.strip()
    df["category"] = df["label"].map(ATTACK_CATEGORY).fillna("Other")
    df["target"] = (df["label"] != "normal").astype(int)
    return df


def split_xy(df):
    """Return (features, binary target). The label columns are NOT in X."""
    return df[FEATURE_COLUMNS].copy(), df["target"].copy()


def data_quality_report(df):
    """Missing values and duplicate rows (for the analysis report)."""
    feats = df[FEATURE_COLUMNS]
    return {
        "rows": int(len(df)),
        "feature_columns": len(FEATURE_COLUMNS),
        "missing_values": int(df.isna().sum().sum()),
        "duplicate_rows": int(feats.assign(label=df["label"]).duplicated().sum()),
    }
