#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PLOTS_DIR = BASE_DIR / "plots"
MANUAL_RESULTS_FILE = BASE_DIR.parent / "misura_energia_manuale" / "risultati_energia.csv"


def load_manual_results() -> pd.DataFrame:
    local_file = DATA_DIR / "risultati_energia.csv"
    target = local_file if local_file.exists() else MANUAL_RESULTS_FILE
    if not target.exists():
        raise FileNotFoundError(
            f"File non trovato: {target}. "
            "Esegui prima measure_energy.py."
        )
    return pd.read_csv(target)


def compute_bulk_energy(results: pd.DataFrame) -> pd.DataFrame:
    src = results[results["category"] == "AEAD Bulk Encryption"].copy()
    summary_path = DATA_DIR / "bulk_encryption_summary_ci95.csv"
    if summary_path.exists():
        ref = pd.read_csv(summary_path)
        def lookup_lat(row):
            algo = str(row["algorithm"])
            pl = int(row["payload_bytes"])
            m = ref[(ref["Payload (B)"] == pl) & (ref["Algorithm"].str.startswith(algo.split(" (")[0] if algo.startswith("Ascon") else algo))]
            return float(m["Mean Latency (us)"].iloc[0]) if not m.empty else float(row["reference_latency_us"])
        src["reference_latency_us"] = src.apply(lookup_lat, axis=1)
        src["e_dyn_uj"] = src["p_dyn_w"] * src["reference_latency_us"]
        src["e_per_byte_nj"] = (src["e_dyn_uj"] * 1000.0) / src["payload_bytes"]
    return src.rename(
        columns={
            "algorithm": "algorithm",
            "payload_bytes": "payload_bytes",
            "reference_latency_us": "latency_us",
        }
    )[
        [
            "algorithm", "payload_bytes", "latency_us", "voltage_v",
            "i_idle_a", "i_active_a", "p_dyn_w", "e_dyn_uj", "e_per_byte_nj",
        ]
    ].sort_values(["algorithm", "payload_bytes"]).reset_index(drop=True)


def compute_keymgmt_energy(results: pd.DataFrame) -> pd.DataFrame:
    src = results[results["category"] == "Key Management"].copy()
    summary_path = DATA_DIR / "key_management_summary_ci95.csv"
    if summary_path.exists():
        ref = pd.read_csv(summary_path)
        def lookup_km_lat(row):
            name = str(row["algorithm"]).split(" (")[0]
            m = ref[ref["Scheme"].str.startswith(name)]
            return float(m["Mean Latency (us)"].iloc[0]) if not m.empty else float(row["reference_latency_us"])
        src["reference_latency_us"] = src.apply(lookup_km_lat, axis=1)
        src["e_dyn_uj"] = src["p_dyn_w"] * src["reference_latency_us"]
        src["e_per_byte_nj"] = src.apply(
            lambda r: (r["e_dyn_uj"] * 1000.0) / r["payload_bytes"] if r["payload_bytes"] > 0 else 0.0,
            axis=1,
        )
    return src.rename(
        columns={
            "algorithm": "scheme",
            "payload_bytes": "exchanged_bytes",
            "reference_latency_us": "latency_us",
        }
    )[
        [
            "scheme", "exchanged_bytes", "latency_us", "voltage_v",
            "i_idle_a", "i_active_a", "p_dyn_w", "e_dyn_uj", "e_per_byte_nj",
        ]
    ].reset_index(drop=True)


def plot_bulk_energy(bulk_df: pd.DataFrame) -> None:
    plt.figure(figsize=(9, 5.5))
    for algo, group in bulk_df.groupby("algorithm"):
        g = group.sort_values("payload_bytes")
        plt.plot(g["payload_bytes"], g["e_dyn_uj"], marker="^", label=algo)

    plt.xlabel("Payload Size [Bytes]")
    plt.ylabel("Net Energy per Packet [μJ]")
    plt.title("Energy Consumption per Packet")
    plt.xticks([32, 64, 128, 256, 512, 1024])
    plt.grid(True, alpha=0.4)
    plt.legend(frameon=True)
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / "bulk_energy.png", dpi=300)
    plt.close()


def plot_keymgmt_energy(km_df: pd.DataFrame) -> None:
    plt.figure(figsize=(10, 5.5))
    display_labels = (
        km_df["scheme"]
        .str.replace(" One-Way (PSK Auth)", "", regex=False)
        .str.replace(r"\s*\([^)]*\)", "", regex=True)
        .str.strip()
    )
    plt.barh(display_labels, km_df["e_dyn_uj"], color="#e67e22", alpha=0.85)
    plt.gca().invert_yaxis()
    plt.xlabel("Net Energy Consumption [μJ]")
    plt.title("Key Management Roadmap: Energy Consumption")
    plt.grid(True, axis="x", alpha=0.4)
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / "key_management_energy.png", dpi=300)
    plt.close()


def main() -> None:
    results = load_manual_results()
    bulk_df = compute_bulk_energy(results)
    km_df = compute_keymgmt_energy(results)
    plot_bulk_energy(bulk_df)
    plot_keymgmt_energy(km_df)

    print(f"[OK] Grafici energia rigenerati in: {PLOTS_DIR}")


if __name__ == "__main__":
    main()
