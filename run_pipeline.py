"""One command that does the whole offline workflow:

    python run_pipeline.py

1. loads NSL-KDD  2. saves analysis charts  3. calibrates the rules
4. trains the Random Forest  5. evaluates both methods on KDDTest+
6. saves metrics/charts to results/  7. seeds the SQLite database
"""
import sys
import time

import config
from src import data_analysis as da
from src import database as db
from src import evaluation as ev
from src import model_training as mt
from src import preprocessing as pp
from src import rule_based_detection as rb
from src.prediction import run_detection


def _need_data():
    missing = [p.name for p in (config.TRAIN_FILE, config.TEST_FILE) if not p.exists()]
    if missing:
        sys.exit(f"Missing dataset file(s): {', '.join(missing)}\n"
                 f"Put them in {config.DATA_DIR} (see data/README.md).")


def save_fig(fig, name):
    config.RESULTS_DIR.mkdir(exist_ok=True)
    fig.savefig(config.RESULTS_DIR / name, dpi=130, bbox_inches="tight")
    import matplotlib.pyplot as plt
    plt.close(fig)


def main(seed_rows=500):
    _need_data()
    print("[1/7] Loading NSL-KDD ...")
    train = pp.load_nslkdd(config.TRAIN_FILE)
    test = pp.load_nslkdd(config.TEST_FILE)
    print(f"      train={train.shape}, test={test.shape}")
    print("      quality (train):", pp.data_quality_report(train))
    print("      quality (test): ", pp.data_quality_report(test))

    print("[2/7] Saving analysis charts ...")
    for name, fn in [("category_distribution.png", da.fig_category_distribution),
                     ("protocol_distribution.png", da.fig_protocol_distribution),
                     ("normal_vs_attack.png", da.fig_normal_vs_attack),
                     ("protocol_by_class.png", da.fig_protocol_by_class),
                     ("top_services.png", da.fig_top_services),
                     ("flag_by_class.png", da.fig_flag_by_class),
                     ("correlation.png", da.fig_correlation)]:
        save_fig(fn(train), name)
    save_fig(da.fig_feature_box(train, "count"), "box_count.png")

    print("[3/7] Calibrating rule thresholds on TRAIN normal traffic ...")
    thresholds = rb.calibrate_thresholds(train)
    rb.save_thresholds(thresholds)
    print("      ", thresholds)

    print("[4/7] Training Random Forest ...")
    X_train, y_train = pp.split_xy(train)
    pipe, train_time = mt.train_model(X_train, y_train)
    mt.save_model(pipe)
    print(f"      trained in {train_time:.1f}s")

    print("[5/7] Evaluating both methods on KDDTest+ ...")
    results, rules, ml_pred = ev.evaluate_methods(test, pipe, thresholds)
    results["training_seconds"] = round(train_time, 2)
    results["train_records"] = int(len(train))
    results["unseen_attacks"] = ev.unseen_attack_rates(
        train, test, rules["rule_pred"].to_numpy(), ml_pred)
    imp = mt.top_feature_importances(pipe)
    results["top_features"] = imp.round(5).to_dict("records")
    ev.save_metrics(results)
    print(ev.comparison_table(results).to_string(index=False))
    print("      timing:", results["timing_seconds"])
    print("      unseen attack types:", results["unseen_attacks"])

    print("[6/7] Saving result charts ...")
    save_fig(ev.fig_comparison_bars(results), "comparison_bars.png")
    save_fig(ev.fig_fpr_bars(results), "fpr_bars.png")
    save_fig(ev.fig_confusion(results["rule_based"], "Rule-Based"), "cm_rule_based.png")
    save_fig(ev.fig_confusion(results["random_forest"], "Random Forest"), "cm_random_forest.png")
    save_fig(ev.fig_category_rates(results), "category_rates.png")
    save_fig(ev.fig_feature_importance(imp), "feature_importance.png")
    ev.comparison_table(results).to_csv(config.RESULTS_DIR / "comparison_table.csv", index=False)

    print("[7/7] Creating database and storing results ...")
    db.init_db()
    db.insert_evaluation(results)
    sample = test.sample(n=min(seed_rows, len(test)), random_state=config.RANDOM_STATE)
    detected = run_detection(sample.reset_index(drop=True), pipe, thresholds)
    run_id = db.insert_run("KDDTest+ sample (pipeline)", len(detected))
    db.insert_detections(run_id, detected)
    print(f"      stored {len(detected)} detections (run {run_id}) in {config.DB_FILE.name}")
    print("Done.")


if __name__ == "__main__":
    t0 = time.perf_counter()
    main()
    print(f"Total time: {time.perf_counter() - t0:.1f}s")
