#!/usr/bin/env python3
"""
KEM Retransmission Comparison (retries=0 vs retries=2)
Generates two separate publication-ready figures:
1. radio_kem_pdr_comparison.png      : Side-by-side PDR (%) for all KEMs (retries=0 vs retries=2)
2. radio_mlkem1024_outcomes.png      : Grouped horizontal bar chart of ML-KEM-1024 outcomes
"""

from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

SCRIPT_DIR = Path(__file__).resolve().parent
BASE_DIR = SCRIPT_DIR.parent
DATA_DIR = BASE_DIR / "data"
OUT_DIR = BASE_DIR / "plots" / "kem_retrasmissions"

RUN_R0 = DATA_DIR / "data_GS_run2_retries0" / "ground_station_kem_results.csv"
RUN_R2 = DATA_DIR / "data_GS_run1_retries2" / "ground_station_kem_results.csv"

KEM_ORDER = [1, 2, 3, 4]
KEM_LABELS = {
    1: "X25519",
    2: "ML-KEM-512",
    3: "ML-KEM-768",
    4: "ML-KEM-1024",
}

COLOR_R0 = "#95a5a6"
COLOR_R2 = "#2980b9"

plt.rcParams.update({
    "font.size": 11,
    "axes.labelsize": 11.5,
    "axes.titlesize": 13,
    "xtick.labelsize": 10.5,
    "ytick.labelsize": 10.5,
    "legend.fontsize": 10,
    "grid.alpha": 0.3,
    "grid.linestyle": "--",
    "axes.spines.top": False,
    "axes.spines.right": False,
})


def load_kem(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    df["Success"] = pd.to_numeric(df["Success"], errors="coerce").fillna(0).astype(int)
    df["KEM_Id"] = pd.to_numeric(df["KEM_Id"], errors="coerce").astype(int)
    df["Retries"] = pd.to_numeric(df["Retries"], errors="coerce").fillna(0).astype(int)
    df["Status"] = df["Status"].astype(str).str.strip()
    return df


def plot_pdr_comparison(df_r0: pd.DataFrame, df_r2: pd.DataFrame, out_path: Path):
    fig, ax = plt.subplots(figsize=(8, 4.8))

    x = np.arange(len(KEM_ORDER))
    w = 0.34
    labels = [KEM_LABELS[k] for k in KEM_ORDER]

    pdr_r0 = [df_r0[df_r0["KEM_Id"] == k]["Success"].mean() * 100.0 for k in KEM_ORDER]
    pdr_r2 = [df_r2[df_r2["KEM_Id"] == k]["Success"].mean() * 100.0 for k in KEM_ORDER]

    b0 = ax.bar(x - w / 2, pdr_r0, w, label="retries = 0", color=COLOR_R0, edgecolor="#2c3e50", linewidth=0.8)
    b2 = ax.bar(x + w / 2, pdr_r2, w, label="retries = 2", color=COLOR_R2, edgecolor="#2c3e50", linewidth=0.8)

    for bar in list(b0) + list(b2):
        h = bar.get_height()
        ax.annotate(
            f"{h:.0f}%",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="bold",
            color="#2c3e50",
        )

    ax.set_title("KEM Handshake Reliability (PDR): retries = 0 vs retries = 2", pad=12)
    ax.set_ylabel("Packet Delivery Ratio [%]")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 115)
    ax.grid(axis="y")
    ax.legend(loc="lower left", frameon=True)

    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"[OK] Saved: {out_path}")


def count_mlkem1024_outcomes(df: pd.DataFrame) -> dict:
    sub = df[df["KEM_Id"] == 4]
    return {
        "Passed (0 retries)": int(((sub["Status"] == "OK") & (sub["Retries"] == 0)).sum()),
        "Passed (1 retry)": int(((sub["Status"] == "OK") & (sub["Retries"] == 1)).sum()),
        "Passed (2 retries)": int(((sub["Status"] == "OK") & (sub["Retries"] == 2)).sum()),
        "Corrupted / Truncated": int((sub["Status"] == "CORRUPTED_TRUNCATED").sum()),
        "Timeout": int((sub["Status"] == "TIMEOUT").sum()),
    }


def plot_mlkem1024_details(df_r0: pd.DataFrame, df_r2: pd.DataFrame, out_path: Path):
    c0 = count_mlkem1024_outcomes(df_r0)
    c2 = count_mlkem1024_outcomes(df_r2)

    categories = [
        "Timeout",
        "Corrupted / Truncated",
        "Passed (2 retries)",
        "Passed (1 retry)",
        "Passed (0 retries)",
    ]

    v0 = [c0[cat] for cat in categories]
    v2 = [c2[cat] for cat in categories]

    ok0 = c0["Passed (0 retries)"]
    ok2 = c2["Passed (0 retries)"] + c2["Passed (1 retry)"] + c2["Passed (2 retries)"]
    n0 = sum(c0.values())
    n2 = sum(c2.values())

    fig, ax = plt.subplots(figsize=(8.6, 5.0))
    y = np.arange(len(categories))
    h = 0.34

    b0 = ax.barh(
        y - h / 2,
        v0,
        h,
        label=f"retries = 0 ({ok0}/{n0} OK, {ok0 / n0 * 100:.0f}%)",
        color=COLOR_R0,
        edgecolor="#2c3e50",
        linewidth=0.8,
    )
    b2 = ax.barh(
        y + h / 2,
        v2,
        h,
        label=f"retries = 2 ({ok2}/{n2} OK, {ok2 / n2 * 100:.0f}%)",
        color=COLOR_R2,
        edgecolor="#2c3e50",
        linewidth=0.8,
    )

    for bar, tot in zip(list(b0) + list(b2), [n0] * len(b0) + [n2] * len(b2)):
        w_val = bar.get_width()
        pct = (w_val / tot) * 100.0
        ax.annotate(
            f"{int(w_val)} ({pct:.0f}%)",
            xy=(w_val, bar.get_y() + bar.get_height() / 2),
            xytext=(5, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            fontsize=9.5,
            color="#2c3e50",
            fontweight="bold" if w_val > 0 else "normal",
        )

    ax.set_title(f"ML-KEM-1024 Handshake Outcomes (n = {n0} per run)", pad=12)
    ax.set_xlabel("Number of Handshakes")
    ax.set_yticks(y)
    ax.set_yticklabels(categories)
    ax.set_xlim(0, 32)
    ax.grid(axis="x")
    ax.legend(loc="lower right", frameon=True)

    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"[OK] Saved: {out_path}")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    df_r0 = load_kem(RUN_R0)
    df_r2 = load_kem(RUN_R2)

    plot_pdr_comparison(df_r0, df_r2, OUT_DIR / "radio_kem_pdr_comparison.png")
    plot_mlkem1024_details(df_r0, df_r2, OUT_DIR / "radio_mlkem1024_outcomes.png")


if __name__ == "__main__":
    main()