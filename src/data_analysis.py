"""MODULE 1 - Network traffic analysis on NSL-KDD.

Every function takes a DataFrame produced by preprocessing.load_nslkdd()
and returns either a table (DataFrame) or a matplotlib Figure.
"""
import pandas as pd
import seaborn as sns

from src.plotting import (new_fig, PALETTE, NORMAL_COLOR, ATTACK_COLOR)

# Plain-language meaning of the most important NSL-KDD features.
FEATURE_GLOSSARY = pd.DataFrame([
    ("protocol_type", "Connection", "Transport protocol: tcp, udp or icmp."),
    ("service", "Connection", "Destination network service (http, ftp, smtp, private...). "
                              "It stands in for the destination port."),
    ("flag", "Connection", "Connection status (SF = normal finish, S0 = no reply to SYN, "
                           "REJ = rejected, RSTO/RSTR = reset...)."),
    ("duration", "Connection", "Length of the connection in seconds."),
    ("src_bytes", "Connection", "Bytes sent from source to destination."),
    ("dst_bytes", "Connection", "Bytes sent from destination back to source."),
    ("land", "Connection", "1 if source and destination address/port are the same (LAND attack)."),
    ("wrong_fragment", "Connection", "Number of wrong IP fragments (teardrop, pod)."),
    ("num_failed_logins", "Content", "Failed login attempts inside the connection."),
    ("logged_in", "Content", "1 if the login was successful."),
    ("root_shell", "Content", "1 if a root shell was obtained."),
    ("count", "Time window (2 s)", "Connections to the same destination host in the last 2 seconds."),
    ("srv_count", "Time window (2 s)", "Connections to the same service in the last 2 seconds."),
    ("serror_rate", "Time window (2 s)", "Share of those connections with SYN errors (half-open)."),
    ("rerror_rate", "Time window (2 s)", "Share of those connections that were rejected (REJ)."),
    ("dst_host_count", "Host window (100 conn.)", "Connections to the same destination host in the last 100 connections."),
    ("dst_host_serror_rate", "Host window (100 conn.)", "SYN-error share over the last 100 connections to the host."),
], columns=["Feature", "Group", "Meaning"])

KEY_FEATURES = ["duration", "src_bytes", "dst_bytes", "count", "srv_count",
                "serror_rate", "rerror_rate", "dst_host_count"]


def dataset_summary(df):
    n_attack = int(df["target"].sum())
    return {
        "records": int(len(df)),
        "features": 41,
        "normal": int(len(df) - n_attack),
        "attack": n_attack,
        "attack_types": int(df.loc[df.target == 1, "label"].nunique()),
        "protocols": int(df["protocol_type"].nunique()),
        "services": int(df["service"].nunique()),
    }


def category_table(df):
    t = df["category"].value_counts().rename_axis("Category").reset_index(name="Records")
    t["Share (%)"] = (t["Records"] / t["Records"].sum() * 100).round(2)
    return t


def attack_label_table(df):
    t = (df[df.target == 1].groupby(["category", "label"]).size()
         .reset_index(name="Records").sort_values("Records", ascending=False))
    return t.rename(columns={"category": "Category", "label": "Attack"})


def protocol_table(df):
    t = pd.crosstab(df["protocol_type"], df["category"])
    t["Total"] = t.sum(axis=1)
    return t


def key_feature_stats(df):
    """Mean of important features for normal vs attack traffic."""
    t = df.groupby("target")[KEY_FEATURES].mean().T.round(3)
    t.columns = ["Normal (mean)", "Attack (mean)"]
    return t


# ---------------------------------------------------------------- charts
def fig_category_distribution(df):
    fig, ax = new_fig(6.5, 4)
    counts = df["category"].value_counts()
    bars = ax.bar(counts.index, counts.values, color=PALETTE[: len(counts)])
    ax.set_title("Attack category distribution")
    ax.set_ylabel("Records")
    ax.bar_label(bars, fmt="{:,.0f}", color="white", padding=2)
    return fig


def fig_protocol_distribution(df):
    fig, ax = new_fig(6.5, 4)
    counts = df["protocol_type"].str.upper().value_counts()
    ax.pie(counts.values, labels=counts.index, autopct="%1.1f%%",
           colors=PALETTE, startangle=90,
           wedgeprops={"edgecolor": "#0b1530"})
    ax.set_title("Protocol distribution")
    ax.grid(False)
    return fig


def fig_normal_vs_attack(df):
    fig, ax = new_fig(6.5, 4)
    counts = df["target"].map({0: "Normal", 1: "Attack"}).value_counts()
    colors = [NORMAL_COLOR if i == "Normal" else ATTACK_COLOR for i in counts.index]
    bars = ax.bar(counts.index, counts.values, color=colors)
    ax.set_title("Normal vs malicious traffic")
    ax.set_ylabel("Records")
    ax.bar_label(bars, fmt="{:,.0f}", color="white", padding=2)
    return fig


def fig_protocol_by_class(df):
    fig, ax = new_fig(6.5, 4)
    t = pd.crosstab(df["protocol_type"].str.upper(),
                    df["target"].map({0: "Normal", 1: "Attack"}))
    t.plot(kind="bar", ax=ax, color=[ATTACK_COLOR, NORMAL_COLOR], rot=0)
    ax.set_title("Protocol usage: normal vs attack")
    ax.set_xlabel("")
    ax.set_ylabel("Records")
    return fig


def fig_top_services(df, top=10):
    fig, ax = new_fig(6.5, 4.5)
    top_services = df["service"].value_counts().head(top).index
    t = pd.crosstab(df[df.service.isin(top_services)]["service"],
                    df["target"].map({0: "Normal", 1: "Attack"}))
    t = t.loc[top_services][::-1]
    t.plot(kind="barh", stacked=True, ax=ax, color=[ATTACK_COLOR, NORMAL_COLOR])
    ax.set_title(f"Top {top} services")
    ax.set_ylabel("")
    ax.set_xlabel("Records")
    return fig


def fig_flag_by_class(df):
    fig, ax = new_fig(6.5, 4)
    t = pd.crosstab(df["flag"], df["target"].map({0: "Normal", 1: "Attack"}))
    t.plot(kind="bar", ax=ax, color=[ATTACK_COLOR, NORMAL_COLOR], rot=45)
    ax.set_title("Connection flag: normal vs attack")
    ax.set_xlabel("")
    ax.set_ylabel("Records")
    return fig


def fig_feature_box(df, feature):
    fig, ax = new_fig(6.5, 4)
    data = df.assign(Class=df["target"].map({0: "Normal", 1: "Attack"}))
    sns.boxplot(data=data, x="Class", y=feature, hue="Class", ax=ax,
                palette={"Normal": NORMAL_COLOR, "Attack": ATTACK_COLOR},
                legend=False, showfliers=False)
    ax.set_title(f"{feature}: normal vs attack")
    return fig


def fig_correlation(df):
    fig, ax = new_fig(7, 5.5)
    cols = ["duration", "src_bytes", "dst_bytes", "count", "srv_count",
            "serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate",
            "dst_host_count", "dst_host_serror_rate", "target"]
    sns.heatmap(df[cols].corr(), cmap="coolwarm", center=0, ax=ax,
                cbar_kws={"shrink": 0.8}, linewidths=0.3, linecolor="#0b1530")
    ax.set_title("Correlation of key features with the attack label")
    ax.grid(False)
    return fig
