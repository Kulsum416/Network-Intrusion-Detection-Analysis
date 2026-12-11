"""NETWORK INTRUSION DETECTION SYSTEM - Streamlit dashboard.

Run with:   streamlit run app.py
"""
import io

import pandas as pd
import streamlit as st

import config
from src import data_analysis as da
from src import database as db
from src import evaluation as ev
from src import model_training as mt
from src import preprocessing as pp
from src import rule_based_detection as rb
from src.prediction import (CSV_HELP, label_text, read_uploaded_csv, run_detection,
                            validate_and_prepare)

st.set_page_config(page_title="Network Intrusion Detection System",
                   page_icon="N", layout="wide")

CSS = """
<style>
.block-container {padding-top: 2rem;}
h1, h2, h3 {letter-spacing: .3px;}
div[data-testid="stMetric"] {
    background: linear-gradient(135deg, #12204a 0%, #1a2d63 100%);
    border: 1px solid #2a3a6b; border-radius: 12px; padding: 14px 18px;
}
div[data-testid="stMetricLabel"] p {color: #9fb4e0; font-size: .85rem;}
.hero {background: linear-gradient(120deg,#12204a,#0f3a7a); border:1px solid #2a3a6b;
       border-radius: 14px; padding: 22px 26px; margin-bottom: 18px;}
.hero h1 {margin:0; font-size: 1.9rem;}
.hero p {margin:.4rem 0 0 0; color:#b9c8e8;}
.verdict-attack {background:#4a1522; border:1px solid #ff5d73; border-radius:10px;
                 padding:14px; text-align:center; font-size:1.3rem; font-weight:700;}
.verdict-normal {background:#0f3d33; border:1px solid #4cd9a6; border-radius:10px;
                 padding:14px; text-align:center; font-size:1.3rem; font-weight:700;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ------------------------------------------------------------------ loaders
@st.cache_data(show_spinner="Loading NSL-KDD ...")
def load_train():
    return pp.load_nslkdd(config.TRAIN_FILE)


@st.cache_data(show_spinner="Loading NSL-KDD ...")
def load_test():
    return pp.load_nslkdd(config.TEST_FILE)


@st.cache_resource(show_spinner="Loading model ...")
def load_artifacts():
    model = mt.load_model()
    thresholds = rb.load_thresholds()
    return model, thresholds


def artifacts_ready():
    return all(p.exists() for p in (config.MODEL_FILE, config.RULES_FILE, config.METRICS_FILE))


def data_ready():
    return config.TRAIN_FILE.exists() and config.TEST_FILE.exists()


def _train_button(message):
    st.warning(message)
    if st.button("Train model and evaluate now (about 20-60 seconds)"):
        import run_pipeline
        with st.spinner("Training ..."):
            run_pipeline.main()
        st.cache_resource.clear()
        st.rerun()
    st.stop()


def require_setup():
    """Stop the page with clear instructions instead of crashing."""
    if not data_ready():
        st.error("Dataset files are missing.")
        st.markdown(f"Put **KDDTrain+.txt** and **KDDTest+.txt** inside `{config.DATA_DIR}` "
                    "(see `data/README.md`), then reload this page.")
        st.stop()
    if not artifacts_ready():
        _train_button("The model has not been trained yet.")
    try:
        load_artifacts()
    except Exception:  # e.g. model saved with a different scikit-learn version
        _train_button("The saved model could not be loaded (probably a different "
                      "scikit-learn version). Please retrain it on this computer.")
    db.init_db()


def metric_row(m, prefix=""):
    c = st.columns(6)
    c[0].metric(prefix + "Accuracy", f"{m['accuracy']:.2%}")
    c[1].metric("Precision", f"{m['precision']:.2%}")
    c[2].metric("Recall", f"{m['recall']:.2%}")
    c[3].metric("F1-score", f"{m['f1']:.2%}")
    c[4].metric("Detection rate", f"{m['detection_rate']:.2%}")
    c[5].metric("False positive rate", f"{m['false_positive_rate']:.2%}")


def show_fig(fig):
    st.pyplot(fig, clear_figure=True)


def hero(title, subtitle):
    st.markdown(f'<div class="hero"><h1>{title}</h1><p>{subtitle}</p></div>',
                unsafe_allow_html=True)


# ------------------------------------------------------------------ pages
def page_dashboard():
    hero(config.APP_TITLE,
         "Network intrusion detection analysis using rule-based detection "
         "and machine learning on the NSL-KDD dataset.")
    st.info(
        "This project analyses saved NSL-KDD network connection records. "
        "It compares two ways to flag attacks: fixed detection rules and a Random Forest "
        "machine-learning model. It does not monitor or block live network traffic."
    )
    require_setup()
    train, test = load_train(), load_test()
    results = ev.load_metrics()
    both = pd.concat([train, test], ignore_index=True)
    s = da.dataset_summary(both)

    c = st.columns(4)
    c[0].metric("Total analysed records", f"{s['records']:,}")
    c[1].metric("Normal records", f"{s['normal']:,}")
    c[2].metric("Attack records", f"{s['attack']:,}")
    c[3].metric("Attack types", s["attack_types"])
    st.caption("Counts cover KDDTrain+ and KDDTest+ together.")

    left, right = st.columns(2)
    with left:
        st.subheader("Attack distribution")
        show_fig(da.fig_category_distribution(both))
    with right:
        st.subheader("Model performance overview")
        show_fig(ev.fig_comparison_bars(results))

    st.subheader("Detection summary (KDDTest+)")
    st.dataframe(ev.comparison_table(results), hide_index=True, width="stretch")
    rb_m, rf_m = results["rule_based"], results["random_forest"]
    better_dr = "Random Forest" if rf_m["detection_rate"] > rb_m["detection_rate"] else "Rule-Based"
    lower_fpr = "Rule-Based" if rb_m["false_positive_rate"] < rf_m["false_positive_rate"] else "Random Forest"
    st.info(f"Higher detection rate: **{better_dr}**.  Lower false-alarm rate: **{lower_fpr}**.  "
            f"See *Model Performance* for details.")
    st.caption(f"Stored detections in database: {db.count_detections():,}")


def page_traffic():
    hero("Network Traffic Analysis",
         "Explore NSL-KDD connection records, protocols, attack types and traffic patterns.")
    require_setup()
    which = st.radio("Dataset", ["KDDTrain+ (training)", "KDDTest+ (testing)"], horizontal=True)
    df = load_train() if which.startswith("KDDTrain") else load_test()
    s = da.dataset_summary(df)
    c = st.columns(5)
    c[0].metric("Records", f"{s['records']:,}")
    c[1].metric("Features", s["features"])
    c[2].metric("Normal", f"{s['normal']:,}")
    c[3].metric("Attack", f"{s['attack']:,}")
    c[4].metric("Services", s["services"])

    tabs = st.tabs(["Preview", "Protocols", "Attack categories", "Normal vs attack",
                    "Features", "Glossary", "Data quality"])
    with tabs[0]:
        n = st.slider("Rows to show", 5, 200, 20)
        st.dataframe(df.head(n), width="stretch")
    with tabs[1]:
        a, b = st.columns(2)
        with a:
            show_fig(da.fig_protocol_distribution(df))
        with b:
            show_fig(da.fig_protocol_by_class(df))
        st.dataframe(da.protocol_table(df), width="stretch")
        show_fig(da.fig_top_services(df))
    with tabs[2]:
        a, b = st.columns(2)
        with a:
            show_fig(da.fig_category_distribution(df))
        with b:
            st.dataframe(da.category_table(df), hide_index=True, width="stretch")
        st.markdown("**Attack types inside each category**")
        st.dataframe(da.attack_label_table(df), hide_index=True, width="stretch")
        st.caption("DoS = denial of service, Probe = scanning/surveillance, "
                   "R2L = remote-to-local (unauthorised access), U2R = user-to-root (privilege escalation).")
    with tabs[3]:
        a, b = st.columns(2)
        with a:
            show_fig(da.fig_normal_vs_attack(df))
        with b:
            show_fig(da.fig_flag_by_class(df))
    with tabs[4]:
        st.markdown("**Mean value of key features: normal vs attack**")
        st.dataframe(da.key_feature_stats(df), width="stretch")
        feat = st.selectbox("Compare one feature across classes", da.KEY_FEATURES)
        a, b = st.columns(2)
        with a:
            show_fig(da.fig_feature_box(df, feat))
        with b:
            show_fig(da.fig_correlation(df))
    with tabs[5]:
        st.markdown("NSL-KDD rows are **connection records** summarised from traffic, "
                    "not raw packets. Time-window features (like `count`) describe recent connections.")
        st.dataframe(da.FEATURE_GLOSSARY, hide_index=True, width="stretch")
    with tabs[6]:
        q = pp.data_quality_report(df)
        st.json(q)
        if q["missing_values"] == 0 and q["duplicate_rows"] == 0:
            st.success("No missing values and no duplicate records.")
        else:
            st.warning("Missing values or duplicates were found.")


def explain_record(row, result_row, thresholds, model):
    """Human-readable reason for the rule verdict and the ML verdict."""
    ids = [r for r in result_row["triggered_rules"].split(", ") if r]
    rules = {r[0]: r for r in rb.RULES}
    if ids:
        for rid in ids:
            st.markdown(f"- **{rid} - {rules[rid][1]}**: {rules[rid][3]}")
    else:
        st.markdown("- No rule fired, so the rule-based detector says *Normal*.")
    imp = mt.top_feature_importances(model, n=40)
    numeric = [f for f in imp["Feature"] if f in row.index][:6]
    if numeric:
        st.markdown("**This record's values for the features the Random Forest relies on most:**")
        st.dataframe(pd.DataFrame({"Feature": numeric,
                                   "Value": [row[f] for f in numeric]}),
                     hide_index=True, width="stretch")


def show_detection_output(res, thresholds, model, source):
    """Results table for one or many records + optional save."""
    res = res.copy()
    res["Rule-Based"] = res["rule_pred"].map(label_text)
    res["Random Forest"] = res["ml_pred"].map(label_text)
    res["Agree"] = (res["rule_pred"] == res["ml_pred"]).map({True: "yes", False: "NO"})
    cols = ["protocol_type", "service", "flag", "Rule-Based", "triggered_rules",
            "Random Forest", "ml_proba", "Agree"]
    if "label" in res.columns:
        cols.insert(3, "label")
    st.dataframe(res[cols], width="stretch")

    c = st.columns(4)
    c[0].metric("Records", len(res))
    c[1].metric("Rule-Based: attacks", int(res.rule_pred.sum()))
    c[2].metric("Random Forest: attacks", int(res.ml_pred.sum()))
    c[3].metric("Disagreements", int((res.rule_pred != res.ml_pred).sum()))
    if "target" in res.columns and len(res) > 1:
        st.markdown("**Accuracy on this file (labels were provided)**")
        a, b = st.columns(2)
        a.write("Rule-Based");  a.json({k: round(v, 4) for k, v in ev.compute_metrics(res.target, res.rule_pred).items() if isinstance(v, float)})
        b.write("Random Forest"); b.json({k: round(v, 4) for k, v in ev.compute_metrics(res.target, res.ml_pred).items() if isinstance(v, float)})

    if st.button("Save these results to detection history", key=f"save_{source}"):
        run_id = db.insert_run(source, len(res))
        n = db.insert_detections(run_id, res)
        st.success(f"Saved {n} record(s) to the database (run #{run_id}).")


def page_detection():
    hero("Intrusion Detection",
         "Run the rule-based detector and the Random Forest on a sample record or an uploaded CSV.")
    require_setup()
    model, thresholds = load_artifacts()
    test = load_test()
    tab_sample, tab_csv = st.tabs(["Select a sample record", "Upload a CSV file"])

    with tab_sample:
        c = st.columns(3)
        cat = c[0].selectbox("Filter by category", ["All", "Normal", "DoS", "Probe", "R2L", "U2R"])
        pool = test if cat == "All" else test[test.category == cat]
        proto = c[1].selectbox("Filter by protocol", ["All", "tcp", "udp", "icmp"])
        if proto != "All":
            pool = pool[pool.protocol_type == proto]
        if pool.empty:
            st.warning("No records match this filter.")
        else:
            idx = c[2].number_input(f"Record number (1 - {len(pool):,})", 1, len(pool), 1)
            row = pool.iloc[int(idx) - 1]
            st.markdown("**Selected record**")
            st.dataframe(pool.iloc[[int(idx) - 1]][pp.FEATURE_COLUMNS], width="stretch")
            if st.button("Run detection", type="primary"):
                one = pool.iloc[[int(idx) - 1]].reset_index(drop=True)
                st.session_state["sample_result"] = run_detection(one, model, thresholds)
            if "sample_result" in st.session_state:
                res = st.session_state["sample_result"]
                r = res.iloc[0]
                a, b = st.columns(2)
                for col, name, pred in [(a, "Rule-Based", r.rule_pred), (b, "Random Forest", r.ml_pred)]:
                    css = "verdict-attack" if pred == 1 else "verdict-normal"
                    col.markdown(f"{name}<div class='{css}'>{label_text(pred)}</div>",
                                 unsafe_allow_html=True)
                st.caption(f"Random Forest attack probability: {r.ml_proba:.1%}")
                if "label" in res.columns:
                    st.info(f"Actual label in dataset: **{r['label']}** ({r['category']})")
                if r.rule_pred == r.ml_pred:
                    st.success("Both methods agree.")
                else:
                    st.warning("The two methods disagree on this record.")
                st.markdown("#### Why?")
                explain_record(res.iloc[0], r, thresholds, model)
                if st.button("Save this result", key="save_one"):
                    run_id = db.insert_run("Sample record", 1)
                    db.insert_detections(run_id, res)
                    st.success(f"Saved to history (run #{run_id}).")

    with tab_csv:
        st.markdown("#### Required CSV format")
        st.write(CSV_HELP)
        sample = test.sample(10, random_state=1)[pp.FEATURE_COLUMNS + ["label"]]
        st.download_button("Download a sample CSV template", sample.to_csv(index=False),
                           "nsl_kdd_sample.csv", "text/csv")
        up = st.file_uploader("Upload CSV", type=["csv", "txt"])
        if up is not None:
            try:
                raw = read_uploaded_csv(up.getvalue())
                clean, msgs = validate_and_prepare(raw)
            except ValueError as e:
                st.error(f"Invalid file: {e}")
            except Exception as e:  # corrupt / non-CSV content
                st.error(f"Could not read this file as CSV: {e}")
            else:
                for m in msgs:
                    st.info(m)
                res = run_detection(clean, model, thresholds)
                st.success(f"Analysed {len(res):,} record(s).")
                show_detection_output(res, thresholds, model, f"CSV upload: {up.name}")


def page_performance():
    hero("Model Performance",
         "Rule-based detection versus Random Forest on the separate KDDTest+ file.")
    require_setup()
    r = ev.load_metrics()
    st.caption(f"{r['test_records']:,} test records | trained on {r['train_records']:,} records "
               f"in {r['training_seconds']}s")
    a, b = st.columns(2)
    with a:
        st.markdown("### Rule-Based")
        metric_row(r["rule_based"])
    with b:
        st.markdown("### Random Forest")
        metric_row(r["random_forest"])
    st.markdown("### Comparison table")
    st.dataframe(ev.comparison_table(r), hide_index=True, width="stretch")
    st.latex(r"\text{Detection Rate}=\frac{TP}{TP+FN}\qquad "
             r"\text{False Positive Rate}=\frac{FP}{FP+TN}")

    c1, c2 = st.columns(2)
    with c1:
        show_fig(ev.fig_comparison_bars(r))
    with c2:
        show_fig(ev.fig_fpr_bars(r))
    c1, c2 = st.columns(2)
    with c1:
        show_fig(ev.fig_confusion(r["rule_based"], "Rule-Based"))
    with c2:
        show_fig(ev.fig_confusion(r["random_forest"], "Random Forest"))
    show_fig(ev.fig_category_rates(r))

    st.markdown("### Findings (generated from the measured numbers)")
    rb_m, rf_m = r["rule_based"], r["random_forest"]
    u = r["unseen_attacks"]
    st.markdown(
        f"- Detection rate: Rule-Based **{rb_m['detection_rate']:.1%}** vs Random Forest **{rf_m['detection_rate']:.1%}**.\n"
        f"- False positive rate: Rule-Based **{rb_m['false_positive_rate']:.2%}** vs Random Forest **{rf_m['false_positive_rate']:.2%}**.\n"
        f"- Accuracy: Rule-Based **{rb_m['accuracy']:.1%}** vs Random Forest **{rf_m['accuracy']:.1%}**.\n"
        f"- KDDTest+ contains **{u['unseen_types']} attack types never seen in training** "
        f"({u['unseen_records']:,} records). On those, detection rate is Rule-Based "
        f"**{u['unseen_rule_dr']:.1%}** vs Random Forest **{u['unseen_ml_dr']:.1%}**; "
        f"on attack types seen in training it is **{u['seen_rule_dr']:.1%}** vs **{u['seen_ml_dr']:.1%}**.\n"
        f"- Prediction time on the test set: Rule-Based {r['timing_seconds']['rule_based']} s, "
        f"Random Forest {r['timing_seconds']['random_forest']} s.")
    st.caption("Neither method is perfect. Unseen attacks and rare classes (R2L, U2R) are the hardest.")

    with st.expander("Random Forest feature importances"):
        imp = pd.DataFrame(r["top_features"])
        show_fig(ev.fig_feature_importance(imp))
    with st.expander("Detection rules and why they were chosen"):
        st.dataframe(rb.rules_table(), hide_index=True, width="stretch")
        model, thresholds = load_artifacts()
        st.markdown("Thresholds learned from **normal training traffic only**:")
        st.json(thresholds)


def page_history():
    hero("Detection History", "Records previously analysed and stored in SQLite.")
    require_setup()
    runs = db.get_runs()
    if runs.empty:
        st.info("No detections stored yet. Run a detection and press *Save*.")
        return
    c = st.columns(3)
    run_choice = c[0].selectbox("Analysis run", ["All"] + runs["run_id"].tolist())
    only_dis = c[1].checkbox("Only rule/ML disagreements")
    limit = c[2].number_input("Max rows", 10, 5000, 200, step=50)
    hist = db.get_history(limit=limit, run_id=None if run_choice == "All" else run_choice,
                          only_disagreements=only_dis)
    st.dataframe(hist, hide_index=True, width="stretch")
    st.download_button("Download shown history (CSV)", hist.to_csv(index=False),
                       "detection_history.csv", "text/csv")
    a, b = st.columns(2)
    with a:
        st.markdown("**Analysis runs**")
        st.dataframe(runs, hide_index=True, width="stretch")
    with b:
        st.markdown("**Prediction combinations (SQL GROUP BY)**")
        st.dataframe(db.get_prediction_summary(), hide_index=True, width="stretch")
    with st.expander("Stored evaluation results"):
        st.dataframe(db.get_latest_evaluation(), hide_index=True, width="stretch")
    with st.expander("Danger zone"):
        if st.checkbox("I understand this deletes all stored detections"):
            if st.button("Delete all history"):
                db.clear_history()
                st.success("History cleared.")
                st.rerun()


ARCH_DOT = """
digraph G { rankdir=TB; bgcolor="transparent";
 node [shape=box, style="rounded,filled", fillcolor="#12204a", color="#3da5ff", fontcolor="#e6edf7", fontname="Helvetica"];
 edge [color="#9fb4e0"];
 A [label="NSL-KDD Dataset\\n(KDDTrain+ / KDDTest+)"];
 B [label="Data Preprocessing\\n(names, labels, encoding)"];
 C [label="Network Traffic Analysis"];
 D [label="Rule-Based Detection"];
 E [label="Random Forest Detection"];
 F [label="Performance Comparison"];
 G [label="SQLite Database"];
 H [label="Streamlit Dashboard"];
 A -> B -> C; B -> D; B -> E; D -> F; E -> F; F -> G; C -> H; G -> H; F -> H; }
"""

PAGES = {
    "Dashboard": page_dashboard,
    "Network Traffic Analysis": page_traffic,
    "Intrusion Detection": page_detection,
    "Model Performance": page_performance,
    "Detection History": page_history,
    
}

with st.sidebar:
    st.markdown("## NIDS")
    st.caption("Network Intrusion Detection System")
    choice = st.radio("Navigation", list(PAGES.keys()), label_visibility="collapsed")
    st.divider()
    st.caption("Dataset: NSL-KDD\n\nMethods: Rule-Based vs Random Forest")

PAGES[choice]()
