"""Shared dark-navy chart theme so every figure matches the dashboard."""
import matplotlib
matplotlib.use("Agg")  # no GUI needed; works inside Streamlit and scripts
import matplotlib.pyplot as plt

NAVY = "#0b1530"
PANEL = "#12204a"
TEXT = "#e6edf7"
GRID = "#2a3a6b"
PALETTE = ["#3da5ff", "#ff5d73", "#ffc857", "#4cd9a6", "#b07cff", "#ff9f5a"]
NORMAL_COLOR = "#4cd9a6"
ATTACK_COLOR = "#ff5d73"


def apply_theme():
    plt.rcParams.update({
        "figure.facecolor": NAVY, "axes.facecolor": PANEL,
        "axes.edgecolor": GRID, "axes.labelcolor": TEXT,
        "axes.titlecolor": TEXT, "xtick.color": TEXT, "ytick.color": TEXT,
        "text.color": TEXT, "grid.color": GRID, "axes.grid": True,
        "grid.alpha": 0.4, "axes.axisbelow": True, "font.size": 10,
        "axes.titlesize": 12, "axes.titleweight": "bold",
        "legend.facecolor": PANEL, "legend.edgecolor": GRID,
        "savefig.facecolor": NAVY,
    })


def new_fig(w=6.5, h=4):
    apply_theme()
    return plt.subplots(figsize=(w, h))
