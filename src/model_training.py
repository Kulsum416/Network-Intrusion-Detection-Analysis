"""MODULE 3 - Random Forest training.

Random Forest in simple words: it builds many decision trees, each on a
random slice of the data, and lets them VOTE. One tree can be wrong or
over-fit, but a crowd of different trees is usually more reliable.

Preprocessing lives INSIDE the Pipeline, so it is fitted on training data
only and applied unchanged to test data (no data leakage).
"""
import time

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

import config
from src.preprocessing import CATEGORICAL_COLUMNS, NUMERIC_COLUMNS


def build_pipeline():
    pre = ColumnTransformer([
        # Text columns -> 0/1 columns. 'ignore' keeps the app from crashing
        # on a service name never seen during training.
        ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_COLUMNS),
        # Numeric columns pass through (trees do not need scaling).
        ("num", "passthrough", NUMERIC_COLUMNS),
    ])
    clf = RandomForestClassifier(
        n_estimators=config.RF_N_ESTIMATORS,
        min_samples_leaf=config.RF_MIN_SAMPLES_LEAF,
        n_jobs=-1, random_state=config.RANDOM_STATE)
    return Pipeline([("preprocess", pre), ("model", clf)])


def train_model(X_train, y_train):
    pipe = build_pipeline()
    start = time.perf_counter()
    pipe.fit(X_train, y_train)
    return pipe, time.perf_counter() - start


def save_model(pipe, path=config.MODEL_FILE):
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, path, compress=3)


def load_model(path=config.MODEL_FILE):
    return joblib.load(path)


def top_feature_importances(pipe, n=15):
    names = pipe.named_steps["preprocess"].get_feature_names_out()
    names = [x.split("__", 1)[1] for x in names]
    imp = pipe.named_steps["model"].feature_importances_
    return (pd.DataFrame({"Feature": names, "Importance": imp})
            .sort_values("Importance", ascending=False).head(n)
            .reset_index(drop=True))
