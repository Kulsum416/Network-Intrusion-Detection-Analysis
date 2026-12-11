"""MODULE 4 - Metrics and comparison of rule-based vs ML detection."""
import json
import time

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

import config
from src.plotting import new_fig, PALETTE, NORMAL_COLOR, ATTACK_COLOR
from src.preprocessing import FEATURE_COLUMNS
from src.rule_based_detection import apply_rules


def compute_metrics(y_true, y_pred):
    """All metrics from the confusion matrix (1 = attack is the positive class).

    Detection Rate = TP / (TP + FN)   (same as recall)
    False Positive Rate = FP / (FP + TN)
    """
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    tn, fp, fn, tp = int(tn), int(fp), int(fn), int(tp)
    div = lambda a, b: float(a / b) if b else 0.0
    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "accuracy": div(tp + tn, tp + tn + fp + fn),
        "precision": precision,
        "recall": recall,
        "f1": div(2 * precision * recall, precision + recall),
        "detection_rate": recall,
        "false_positive_rate": div(fp, fp + tn),
    }


def evaluate_methods(test_df, model, thresholds):
    """Run both detectors on the SAME test records and time them."""
    X = test_df[FEATURE_COLUMNS]
    y = test_df["target"].to_numpy()

    t0 = time.perf_counter()
    rules = apply_rules(X, thresholds)
    rule_time = time.perf_counter() - t0

    t0 = time.perf_counter()
    ml_pred = model.predict(X)
    ml_time = time.perf_counter() - t0

    out = {
        "rule_based": compute_metrics(y, rules["rule_pred"].to_numpy()),
        "random_forest": compute_metrics(y, ml_pred),
        "test_records": int(len(test_df)),
        "timing_seconds": {"rule_based": round(rule_time, 4),
                           "random_forest": round(ml_time, 4)},
    }
    out["per_category_detection_rate"] = per_category_rates(
        test_df, rules["rule_pred"].to_numpy(), ml_pred)
    return out, rules, ml_pred


def per_category_rates(test_df, rule_pred, ml_pred):
    """Detection rate for each attack category (and each attack type)."""
    attacks = test_df.assign(rule=rule_pred, ml=ml_pred)
    attacks = attacks[attacks.target == 1]
    by_cat = attacks.groupby("category")[["rule", "ml"]].mean().round(4)
    by_cat["records"] = attacks.groupby("category").size()
    return {k: {"rule_based": float(v["rule"]), "random_forest": float(v["ml"]),
                "records": int(v["records"])} for k, v in by_cat.iterrows()}


def unseen_attack_rates(train_df, test_df, rule_pred, ml_pred):
    """Detection rate on attack types that exist ONLY in the test set."""
    seen = set(train_df["label"])
    t = test_df.assign(rule=rule_pred, ml=ml_pred)
    unseen = t[(t.target == 1) & (~t.label.isin(seen))]
    seen_att = t[(t.target == 1) & (t.label.isin(seen))]
    return {
        "unseen_records": int(len(unseen)),
        "unseen_types": int(unseen.label.nunique()),
        "unseen_rule_dr": float(unseen.rule.mean()),
        "unseen_ml_dr": float(unseen.ml.mean()),
        "seen_records": int(len(seen_att)),
        "seen_rule_dr": float(seen_att.rule.mean()),
        "seen_ml_dr": float(seen_att.ml.mean()),
    }


def save_metrics(results, path=config.METRICS_FILE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2))


def load_metrics(path=config.METRICS_FILE):
    return json.loads(path.read_text())


def comparison_table(results):
    rows = []
    for key, name in [("rule_based", "Rule-Based"), ("random_forest", "Random Forest")]:
        m = results[key]
        rows.append({
            "Method": name,
            "Accuracy": round(m["accuracy"], 4),
            "Precision": round(m["precision"], 4),
            "Recall": round(m["recall"], 4),
            "F1-score": round(m["f1"], 4),
            "Detection Rate": round(m["detection_rate"], 4),
            "False Positive Rate": round(m["false_positive_rate"], 4),
        })
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- charts
def fig_comparison_bars(results):
    fig, ax = new_fig(8, 4.3)
    names = ["accuracy", "precision", "recall", "f1"]
    labels = ["Accuracy", "Precision", "Detection Rate\n(Recall)", "F1-score"]
    x = np.arange(len(names))
    w = 0.36
    r = [results["rule_based"][n] for n in names]
    m = [results["random_forest"][n] for n in names]
    b1 = ax.bar(x - w / 2, r, w, label="Rule-Based", color=PALETTE[2])
    b2 = ax.bar(x + w / 2, m, w, label="Random Forest", color=PALETTE[0])
    ax.bar_label(b1, fmt="%.3f", color="white", padding=2, fontsize=8)
    ax.bar_label(b2, fmt="%.3f", color="white", padding=2, fontsize=8)
    ax.set_xticks(x, labels)
    ax.set_ylim(0, 1.25)
    ax.set_title("Rule-Based vs Random Forest")
    ax.legend(loc="upper center", ncol=2)
    return fig


def fig_fpr_bars(results):
    fig, ax = new_fig(5, 4.3)
    vals = [results["rule_based"]["false_positive_rate"],
            results["random_forest"]["false_positive_rate"]]
    bars = ax.bar(["Rule-Based", "Random Forest"], vals,
                  color=[PALETTE[2], PALETTE[0]])
    ax.bar_label(bars, fmt="%.4f", color="white", padding=2)
    ax.set_title("False positive rate (lower is better)")
    ax.set_ylim(0, max(vals) * 1.25 + 0.001)
    return fig


def fig_confusion(metrics, title):
    fig, ax = new_fig(4.6, 4)
    cm = np.array([[metrics["TN"], metrics["FP"]], [metrics["FN"], metrics["TP"]]])
    ax.imshow(cm, cmap="Blues")
    ax.grid(False)
    ax.set_xticks([0, 1], ["Normal", "Attack"])
    ax.set_yticks([0, 1], ["Normal", "Attack"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", fontsize=13,
                    fontweight="bold",
                    color="white" if cm[i, j] > cm.max() / 2 else "#0b1530")
    return fig


def fig_category_rates(results):
    fig, ax = new_fig(8, 4.3)
    cats = results["per_category_detection_rate"]
    names = list(cats.keys())
    x = np.arange(len(names))
    w = 0.36
    r = [cats[c]["rule_based"] for c in names]
    m = [cats[c]["random_forest"] for c in names]
    b1 = ax.bar(x - w / 2, r, w, label="Rule-Based", color=PALETTE[2])
    b2 = ax.bar(x + w / 2, m, w, label="Random Forest", color=PALETTE[0])
    ax.bar_label(b1, fmt="%.2f", color="white", padding=2, fontsize=8)
    ax.bar_label(b2, fmt="%.2f", color="white", padding=2, fontsize=8)
    ax.set_xticks(x, [f"{c}\n(n={cats[c]['records']:,})" for c in names])
    ax.set_ylim(0, 1.25)
    ax.set_title("Detection rate by attack category (test set)")
    ax.legend(loc="upper center", ncol=2)
    return fig


def fig_feature_importance(imp_df):
    fig, ax = new_fig(7, 5)
    d = imp_df.iloc[::-1]
    ax.barh(d["Feature"], d["Importance"], color=PALETTE[0])
    ax.set_title("Top Random Forest feature importances")
    return fig
