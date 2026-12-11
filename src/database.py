"""MODULE 5 - SQLite database.

Tables
------
analysis_runs      one row each time records are analysed (the 'parent')
detections         one row per analysed record, linked to a run (FK)
evaluation_results one row per method per evaluation run (metrics)

Only NSL-KDD connection features are stored - no personal data.
"""
import sqlite3
from datetime import datetime

import pandas as pd

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    run_time    TEXT NOT NULL,
    source      TEXT NOT NULL,
    n_records   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS detections (
    detection_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES analysis_runs(run_id),
    protocol_type   TEXT,
    service         TEXT,
    flag            TEXT,
    duration        REAL,
    src_bytes       REAL,
    dst_bytes       REAL,
    conn_count      REAL,
    rule_prediction TEXT NOT NULL CHECK (rule_prediction IN ('Normal','Attack')),
    triggered_rules TEXT,
    ml_prediction   TEXT NOT NULL CHECK (ml_prediction IN ('Normal','Attack')),
    ml_probability  REAL,
    actual_label    TEXT,
    detected_at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evaluation_results (
    eval_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    eval_time      TEXT NOT NULL,
    method         TEXT NOT NULL,
    test_records   INTEGER,
    accuracy REAL, precision_score REAL, recall REAL, f1 REAL,
    detection_rate REAL, false_positive_rate REAL,
    tp INTEGER, tn INTEGER, fp INTEGER, fn INTEGER
);
CREATE INDEX IF NOT EXISTS idx_det_run ON detections(run_id);
"""


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_connection(db_path=None):
    conn = sqlite3.connect(db_path or config.DB_FILE)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path=None):
    """Create the database file and tables automatically if they are missing."""
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA)


def insert_run(source, n_records, db_path=None):
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO analysis_runs (run_time, source, n_records) VALUES (?,?,?)",
            (_now(), source, int(n_records)))
        return cur.lastrowid


def insert_detections(run_id, result_df, db_path=None):
    """Store detection results. `result_df` comes from prediction.run_detection()."""
    ts = _now()
    rows = []
    for r in result_df.itertuples(index=False):
        actual = getattr(r, "label", None)
        rows.append((
            int(run_id), r.protocol_type, r.service, r.flag, float(r.duration),
            float(r.src_bytes), float(r.dst_bytes), float(r.count),
            "Attack" if r.rule_pred == 1 else "Normal", r.triggered_rules,
            "Attack" if r.ml_pred == 1 else "Normal", float(r.ml_proba),
            actual if isinstance(actual, str) else None, ts))
    with get_connection(db_path) as conn:
        conn.executemany(
            """INSERT INTO detections (run_id, protocol_type, service, flag,
               duration, src_bytes, dst_bytes, conn_count, rule_prediction,
               triggered_rules, ml_prediction, ml_probability, actual_label,
               detected_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
    return len(rows)


def insert_evaluation(results, db_path=None):
    ts = _now()
    with get_connection(db_path) as conn:
        for key, name in [("rule_based", "Rule-Based"), ("random_forest", "Random Forest")]:
            m = results[key]
            conn.execute(
                """INSERT INTO evaluation_results (eval_time, method, test_records,
                   accuracy, precision_score, recall, f1, detection_rate,
                   false_positive_rate, tp, tn, fp, fn)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, name, results["test_records"], m["accuracy"], m["precision"],
                 m["recall"], m["f1"], m["detection_rate"], m["false_positive_rate"],
                 m["TP"], m["TN"], m["FP"], m["FN"]))


def get_history(limit=500, run_id=None, only_disagreements=False, db_path=None):
    sql = """SELECT d.detection_id AS id, d.run_id, r.source, d.protocol_type,
                    d.service, d.flag, d.src_bytes, d.dst_bytes,
                    d.rule_prediction, d.triggered_rules, d.ml_prediction,
                    d.ml_probability, d.actual_label, d.detected_at
             FROM detections d JOIN analysis_runs r ON r.run_id = d.run_id
             WHERE 1=1"""
    params = []
    if run_id:
        sql += " AND d.run_id = ?"
        params.append(int(run_id))
    if only_disagreements:
        sql += " AND d.rule_prediction <> d.ml_prediction"
    sql += " ORDER BY d.detection_id DESC LIMIT ?"
    params.append(int(limit))
    with get_connection(db_path) as conn:
        return pd.read_sql_query(sql, conn, params=params)


def get_runs(db_path=None):
    sql = """SELECT run_id, run_time, source, n_records FROM analysis_runs
             ORDER BY run_id DESC"""
    with get_connection(db_path) as conn:
        return pd.read_sql_query(sql, conn)


def get_prediction_summary(db_path=None):
    """GROUP BY query: how often each combination of predictions occurred."""
    sql = """SELECT rule_prediction AS rule_based, ml_prediction AS random_forest,
                    COUNT(*) AS records
             FROM detections GROUP BY rule_prediction, ml_prediction
             ORDER BY records DESC"""
    with get_connection(db_path) as conn:
        return pd.read_sql_query(sql, conn)


def get_latest_evaluation(db_path=None):
    sql = """SELECT * FROM evaluation_results
             WHERE eval_time = (SELECT MAX(eval_time) FROM evaluation_results)"""
    with get_connection(db_path) as conn:
        return pd.read_sql_query(sql, conn)


def count_detections(db_path=None):
    with get_connection(db_path) as conn:
        return conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]


def clear_history(db_path=None):
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM detections")
        conn.execute("DELETE FROM analysis_runs")
