"""Central configuration for the Network Intrusion Detection System."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
RESULTS_DIR = BASE_DIR / "results"
DOCS_DIR = BASE_DIR / "docs"

TRAIN_FILE = DATA_DIR / "KDDTrain+.txt"
TEST_FILE = DATA_DIR / "KDDTest+.txt"

MODEL_FILE = MODELS_DIR / "rf_pipeline.joblib"
RULES_FILE = MODELS_DIR / "rule_thresholds.json"
METRICS_FILE = RESULTS_DIR / "metrics.json"
DB_FILE = BASE_DIR / "nids.db"

RANDOM_STATE = 42
RF_N_ESTIMATORS = 100
RF_MIN_SAMPLES_LEAF = 2   # keeps the saved model small and reduces overfitting

APP_TITLE = "NETWORK INTRUSION DETECTION SYSTEM"
