"""Automated tests for the NIDS project.

Run:  python -m pytest tests -v
Test-case report (table for the project report):  python tests/run_test_report.py

Every test records its Input / Expected / Actual values in RECORDS so the
report table contains REAL measured results (nothing is typed by hand).
"""
import io
import sqlite3
import time
from pathlib import Path

import pandas as pd
import pytest

import config
from src import database as db
from src import evaluation as ev
from src import model_training as mt
from src import preprocessing as pp
from src import rule_based_detection as rb
from src.prediction import run_detection, validate_and_prepare

RECORDS = []


def record(tc, desc, inp, expected, actual, passed):
    RECORDS.append({"id": tc, "test": desc, "input": inp, "expected": expected,
                    "actual": actual, "status": "PASS" if passed else "FAIL"})


@pytest.fixture(scope="module")
def test_df():
    return pp.load_nslkdd(config.TEST_FILE)


@pytest.fixture(scope="module")
def train_df():
    return pp.load_nslkdd(config.TRAIN_FILE)


@pytest.fixture(scope="module")
def artifacts():
    return mt.load_model(), rb.load_thresholds()


def _first(df, **cond):
    m = pd.Series(True, index=df.index)
    for k, v in cond.items():
        m &= df[k] == v
    return df[m].iloc[[0]].reset_index(drop=True)


# ------------------------------------------------------------ TC01 - TC04
def test_tc01_normal_record(test_df, artifacts):
    model, th = artifacts
    sample = test_df[test_df.target == 0].sample(200, random_state=1).reset_index(drop=True)
    res = run_detection(sample, model, th)
    ml_ok = (res.ml_pred == 0).mean()
    actual = f"ML says Normal for {ml_ok:.1%} of 200 normal records; rules for {(res.rule_pred == 0).mean():.1%}"
    record("TC01", "Normal network records", "200 random normal records from KDDTest+",
           "Most classified Normal (>= 90%)", actual, ml_ok >= 0.90)
    assert ml_ok >= 0.90


def test_tc02_attack_record(test_df, artifacts):
    model, th = artifacts
    one = _first(test_df, label="neptune")
    res = run_detection(one, model, th).iloc[0]
    actual = f"rule={res.rule_pred} (rules {res.triggered_rules}), ml={res.ml_pred} (p={res.ml_proba})"
    ok = res.rule_pred == 1 and res.ml_pred == 1
    record("TC02", "Known attack record (neptune)", "First neptune record in KDDTest+",
           "Both methods = Attack", actual, ok)
    assert ok


@pytest.mark.parametrize("proto", ["tcp", "udp", "icmp"])
def test_tc03_protocols(test_df, artifacts, proto):
    model, th = artifacts
    one = _first(test_df, protocol_type=proto)
    res = run_detection(one, model, th)
    ok = res.ml_pred.iloc[0] in (0, 1) and res.rule_pred.iloc[0] in (0, 1)
    record(f"TC03-{proto}", f"Protocol type {proto.upper()}", f"First {proto} record",
           "Detection runs, returns 0/1", f"rule={res.rule_pred.iloc[0]}, ml={res.ml_pred.iloc[0]}", ok)
    assert ok


@pytest.mark.parametrize("cat", ["DoS", "Probe", "R2L", "U2R"])
def test_tc04_attack_categories(test_df, artifacts, cat):
    model, th = artifacts
    sub = test_df[test_df.category == cat]
    res = run_detection(sub.reset_index(drop=True), model, th)
    rule_dr, ml_dr = res.rule_pred.mean(), res.ml_pred.mean()
    record(f"TC04-{cat}", f"Attack category {cat}", f"All {len(sub):,} {cat} records in KDDTest+",
           "Both detectors run; detection rate reported (not required to be 100%)",
           f"rule DR={rule_dr:.1%}, ML DR={ml_dr:.1%}", True)
    assert 0 <= rule_dr <= 1 and 0 <= ml_dr <= 1


# ------------------------------------------------------------ TC05 - TC06
def test_tc05_rule_based_individual_rules():
    T = {"serror_rate": 0.5, "count_p95": 147, "srv_count_p90": 105,
         "dst_host_count_p90": 255, "dst_host_srv_count_p05": 3,
         "dst_host_srv_count_p50": 255, "src_bytes_p99": 16787, "rerror_rate": 0.5}
    base = {c: 0 for c in pp.NUMERIC_COLUMNS}
    base.update(protocol_type="tcp", service="http", flag="SF")
    cases = {"R6": {"land": 1}, "R7": {"wrong_fragment": 1}, "R8": {"num_failed_logins": 2},
             "R9": {"root_shell": 1},
             "R1": {"serror_rate": 1.0, "dst_host_serror_rate": 1.0}}
    got = {}
    for rid, change in cases.items():
        rec = pd.DataFrame([{**base, **change}])
        out = rb.apply_rules(rec, T)
        got[rid] = out.triggered_rules.iloc[0]
    clean = rb.apply_rules(pd.DataFrame([base]), T)
    ok = all(rid in got[rid] for rid in cases) and clean.rule_pred.iloc[0] == 0
    record("TC05", "Rule-based detection: each rule fires on its signature",
           "Synthetic records: land=1, wrong_fragment=1, failed login, root_shell, SYN errors; plus a clean record",
           "R6, R7, R8, R9, R1 fire respectively; clean record -> Normal",
           f"fired: {got}; clean rule_pred={clean.rule_pred.iloc[0]}", ok)
    assert ok


def test_tc06_ml_detection_metrics(test_df, artifacts):
    model, th = artifacts
    results, _, _ = ev.evaluate_methods(test_df, model, th)
    m = results["random_forest"]
    ok = m["accuracy"] > 0.70 and 0 <= m["false_positive_rate"] <= 0.1
    record("TC06", "ML detection on full KDDTest+", f"{len(test_df):,} test records",
           "Accuracy > 70%, FPR <= 10%",
           f"accuracy={m['accuracy']:.4f}, DR={m['detection_rate']:.4f}, FPR={m['false_positive_rate']:.4f}", ok)
    assert ok


def test_tc06b_no_data_leakage(train_df, test_df):
    """The model never saw KDDTest+: check no label/difficulty column is a feature."""
    leaked = {"label", "difficulty", "target", "category"} & set(pp.FEATURE_COLUMNS)
    ok = not leaked and len(pp.FEATURE_COLUMNS) == 41
    record("TC06b", "No label leakage into features", "FEATURE_COLUMNS list",
           "41 features, no label/difficulty/target", f"{len(pp.FEATURE_COLUMNS)} features, leaked={sorted(leaked)}", ok)
    assert ok


# ------------------------------------------------------------ TC07
def _valid_csv(test_df, n=5):
    return test_df[pp.FEATURE_COLUMNS + ["label"]].head(n)


def test_tc07a_csv_valid(test_df):
    clean, msgs = validate_and_prepare(_valid_csv(test_df))
    ok = len(clean) == 5 and "target" in clean.columns
    record("TC07a", "CSV upload - valid file with label", "5 valid rows + label column",
           "Accepted, 5 rows", f"accepted {len(clean)} rows; {msgs[0]}", ok)
    assert ok


def test_tc07b_csv_missing_columns(test_df):
    bad = _valid_csv(test_df).drop(columns=["duration", "src_bytes"])
    try:
        validate_and_prepare(bad)
        actual, ok = "no error raised", False
    except ValueError as e:
        actual, ok = f"ValueError: {str(e)[:70]}...", "Missing" in str(e)
    record("TC07b", "CSV upload - missing columns", "CSV without duration and src_bytes",
           "Rejected with friendly message", actual, ok)
    assert ok


def test_tc07c_csv_bad_values(test_df):
    bad = _valid_csv(test_df).copy()
    bad["src_bytes"] = bad["src_bytes"].astype(object)
    bad.loc[0, "src_bytes"] = "abc"
    try:
        validate_and_prepare(bad)
        actual, ok = "no error raised", False
    except ValueError as e:
        actual, ok = f"ValueError: {e}", "non-numeric" in str(e)
    record("TC07c", "CSV upload - non-numeric value", "src_bytes = 'abc'",
           "Rejected with friendly message", actual, ok)
    assert ok


def test_tc07d_csv_empty_and_bad_protocol(test_df):
    results = []
    try:
        validate_and_prepare(pd.DataFrame())
    except ValueError as e:
        results.append(f"empty -> {e}")
    bad = _valid_csv(test_df).copy()
    bad.loc[0, "protocol_type"] = "xyz"
    try:
        validate_and_prepare(bad)
    except ValueError as e:
        results.append(f"protocol -> {str(e)[:40]}")
    ok = len(results) == 2
    record("TC07d", "CSV upload - empty file and invalid protocol", "empty DataFrame; protocol_type='xyz'",
           "Both rejected", " | ".join(results), ok)
    assert ok


def test_tc07e_csv_headerless_raw_file(test_df):
    from src.prediction import read_uploaded_csv
    raw_bytes = "".join(open(config.TEST_FILE).readlines()[:20]).encode()
    clean, _ = validate_and_prepare(read_uploaded_csv(raw_bytes))
    first_ok = clean.loc[0, "protocol_type"] == "tcp" and clean.loc[0, "label"] == "neptune"
    ok = len(clean) == 20 and "label" in clean.columns and first_ok
    record("TC07e", "CSV upload - raw headerless NSL-KDD file", "First 20 rows of KDDTest+.txt (no header)",
           "Accepted, 20 rows, first row intact (tcp / neptune)", f"accepted {len(clean)} rows; first row = {clean.loc[0, 'protocol_type']} / {clean.loc[0, 'label']}", ok)
    assert ok


# ------------------------------------------------------------ TC08 - TC09
@pytest.fixture()
def tmp_db(tmp_path):
    path = tmp_path / "test.db"
    db.init_db(path)
    return path


def test_tc08_database_insertion(test_df, artifacts, tmp_db):
    model, th = artifacts
    sample = test_df.sample(50, random_state=3).reset_index(drop=True)
    res = run_detection(sample, model, th)
    run_id = db.insert_run("pytest", len(res), tmp_db)
    n = db.insert_detections(run_id, res, tmp_db)
    count = db.count_detections(tmp_db)
    t0 = time.perf_counter()
    db.insert_detections(run_id, res, tmp_db)
    dt = time.perf_counter() - t0
    ok = n == 50 and count == 50
    record("TC08", "Database insertion", "50 detection results", "50 rows stored",
           f"inserted {n}, table count {count}, 50 more rows in {dt*1000:.1f} ms", ok)
    assert ok


def test_tc09_database_retrieval(test_df, artifacts, tmp_db):
    model, th = artifacts
    sample = test_df.sample(30, random_state=4).reset_index(drop=True)
    res = run_detection(sample, model, th)
    run_id = db.insert_run("pytest", 30, tmp_db)
    db.insert_detections(run_id, res, tmp_db)
    hist = db.get_history(limit=100, db_path=tmp_db)
    dis = db.get_history(only_disagreements=True, db_path=tmp_db)
    expected_dis = int((res.rule_pred != res.ml_pred).sum())
    summary = db.get_prediction_summary(tmp_db)
    ok = len(hist) == 30 and len(dis) == expected_dis and summary.records.sum() == 30
    record("TC09", "Database retrieval (JOIN, filter, GROUP BY)", "30 stored detections",
           f"30 rows; {expected_dis} disagreements; summary totals 30",
           f"history={len(hist)}, disagreements={len(dis)}, summary total={summary.records.sum()}", ok)
    assert ok


def test_tc09b_database_constraints(tmp_db):
    conn = sqlite3.connect(tmp_db)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("""INSERT INTO detections (run_id, rule_prediction, ml_prediction, detected_at)
                        VALUES (999, 'Normal', 'Normal', 'x')""")
        actual, ok = "inserted (bad)", False
    except sqlite3.IntegrityError as e:
        actual, ok = f"IntegrityError: {e}", True
    record("TC09b", "Database foreign-key constraint", "Detection linked to non-existent run 999",
           "Rejected", actual, ok)
    assert ok


# ------------------------------------------------------------ TC10
def test_tc10_dashboard_navigation():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(Path(config.BASE_DIR / "app.py")), default_timeout=180).run()
    visited, problems = [], []
    options = list(at.sidebar.radio[0].options)
    for name in options:
        at.sidebar.radio[0].set_value(name).run()
        visited.append(name)
        if at.exception:
            problems.append(f"{name}: {at.exception[0].value}")
    ok = not problems and len(visited) == 6
    record("TC10", "Dashboard navigation", "Open each of the 6 sidebar pages",
           "All pages render without exception", f"{len(visited)} pages visited, problems={problems or 'none'}", ok)
    assert ok
