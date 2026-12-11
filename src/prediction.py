"""Prediction on new records: CSV validation + rule-based + ML detection."""
import pandas as pd

from src.preprocessing import (ALL_COLUMNS, FEATURE_COLUMNS, NUMERIC_COLUMNS,
                               ATTACK_CATEGORY)
from src.rule_based_detection import apply_rules

MAX_UPLOAD_ROWS = 50000

CSV_HELP = (
    "The CSV must contain the 41 NSL-KDD feature columns (names exactly as "
    "in the dataset, e.g. duration, protocol_type, service, flag, src_bytes ...). "
    "An optional 'label' column (e.g. normal, neptune) lets the app show "
    "the actual class. A raw NSL-KDD file WITHOUT a header (41, 42 or 43 "
    "columns) is also accepted."
)


def read_uploaded_csv(raw_bytes):
    """Read uploaded bytes into a DataFrame.

    If the first line does not contain the feature names, the file is treated
    as a raw headerless NSL-KDD file (41, 42 or 43 columns) and the official
    names are assigned. Reading with header=None avoids losing the first row.
    """
    import io
    text = raw_bytes.decode("utf-8", errors="replace")
    first_line = text.splitlines()[0] if text.strip() else ""
    if "protocol_type" in first_line:
        return pd.read_csv(io.StringIO(text))
    df = pd.read_csv(io.StringIO(text), header=None)
    if df.shape[1] not in (41, 42, 43):
        raise ValueError(
            f"No header found and the file has {df.shape[1]} columns "
            "(a headerless NSL-KDD file has 41, 42 or 43). " + CSV_HELP)
    df.columns = ALL_COLUMNS[: df.shape[1]]
    return df


def validate_and_prepare(df):
    """Check an uploaded DataFrame. Returns (clean_df, list_of_messages).

    Raises ValueError with a friendly message for unusable files, so the
    Streamlit app can show it instead of crashing.
    """
    if df is None or df.empty:
        raise ValueError("The file is empty.")

    if not set(FEATURE_COLUMNS).issubset(df.columns):
        missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
        raise ValueError(
            f"Missing {len(missing)} required column(s): "
            f"{', '.join(missing[:8])}{'...' if len(missing) > 8 else ''}. "
            + CSV_HELP)

    if len(df) > MAX_UPLOAD_ROWS:
        raise ValueError(f"Too many rows ({len(df):,}). Maximum is {MAX_UPLOAD_ROWS:,}.")

    messages = []
    clean = df.copy()
    for col in NUMERIC_COLUMNS:
        converted = pd.to_numeric(clean[col], errors="coerce")
        bad = int(converted.isna().sum())
        if bad:
            raise ValueError(f"Column '{col}' has {bad} non-numeric or empty value(s).")
        clean[col] = converted
    for col in ["protocol_type", "service", "flag"]:
        if clean[col].isna().any():
            raise ValueError(f"Column '{col}' has empty values.")
        clean[col] = clean[col].astype(str).str.strip().str.lower() \
            if col != "flag" else clean[col].astype(str).str.strip().str.upper()
    bad_proto = ~clean["protocol_type"].isin(["tcp", "udp", "icmp"])
    if bad_proto.any():
        raise ValueError("protocol_type must be tcp, udp or icmp "
                         f"(found {clean.loc[bad_proto, 'protocol_type'].iloc[0]!r}).")

    if "label" in clean.columns:
        clean["label"] = clean["label"].astype(str).str.strip().str.rstrip(".")
        clean["category"] = clean["label"].map(ATTACK_CATEGORY).fillna("Other")
        clean["target"] = (clean["label"] != "normal").astype(int)
        messages.append("Actual labels found - accuracy can be checked.")
    else:
        messages.append("No 'label' column - predictions only.")
    return clean.reset_index(drop=True), messages


def run_detection(df, model, thresholds):
    """Run both detectors on a validated DataFrame."""
    X = df[FEATURE_COLUMNS]
    result = df.copy()
    rules = apply_rules(X, thresholds)
    result["rule_pred"] = rules["rule_pred"].to_numpy()
    result["triggered_rules"] = rules["triggered_rules"].to_numpy()
    result["ml_pred"] = model.predict(X)
    result["ml_proba"] = model.predict_proba(X)[:, 1].round(4)
    return result


def label_text(pred):
    return "Attack" if int(pred) == 1 else "Normal"
