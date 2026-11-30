"""
Generate publication-ready figures for Section 8.
Reads section8_results.json and produces PDF + PNG figures.

Usage:
    python generate_figures.py

Requirements:
    pip install matplotlib seaborn numpy
"""

import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import seaborn as sns
import numpy as np

OUTPUT_DIR = "figures"
RESULTS_FILE = "section8_results.json"

sns.set_theme(style="whitegrid", font_scale=1.1)
plt.rcParams.update({
    "figure.dpi": 150, "savefig.dpi": 300,
    "font.family": "serif", "axes.edgecolor": "#333333", "axes.linewidth": 0.8,
})
COLORS = sns.color_palette("Set2", 12)


def save(fig, name):
    for ext in ["pdf", "png"]:
        fig.savefig(os.path.join(OUTPUT_DIR, f"{name}.{ext}"),
                    bbox_inches="tight", pad_inches=0.1)
    plt.close(fig)
    print(f"  Saved {name}")


def load_results():
    with open(RESULTS_FILE) as f:
        return json.load(f)


def fig_per_protocol_ter(results):
    for ds_name in ["validated", "nvd"]:
        ds = results.get(ds_name)
        if not ds: continue
        pp = ds["per_protocol"]
        protos = [(p, d) for p, d in pp.items()
                  if d["ter"] is not None and d["cves_with_ter"] > 0]
        protos.sort(key=lambda x: x[1]["ter"], reverse=True)
        if not protos: continue

        names = [p for p, _ in protos]
        ters = [d["ter"] * 100 for _, d in protos]
        n_cves = [d["cves_with_ter"] for _, d in protos]
        colors = [COLORS[0] if d["detection"] == "native" else COLORS[1] for _, d in protos]

        fig, ax = plt.subplots(figsize=(8, max(4, len(names) * 0.4)))
        bars = ax.barh(range(len(names)), ters, color=colors, edgecolor="#333", linewidth=0.5)
        ax.set_yticks(range(len(names)))
        ax.set_yticklabels([f"{n} (n={c})" for n, c in zip(names, n_cves)])
        ax.set_xlabel("TER (%)")
        ax.set_title(f"Per-Protocol TER — {ds_name.title()} Set")
        ax.invert_yaxis()
        from matplotlib.patches import Patch
        ax.legend([Patch(facecolor=COLORS[0]), Patch(facecolor=COLORS[1])],
                  ["Native detection", "Port-based"], loc="lower right", fontsize=9)
        for bar, ter in zip(bars, ters):
            if ter > 1:
                ax.text(bar.get_width() + 0.5, bar.get_y() + bar.get_height()/2,
                        f"{ter:.1f}%", va="center", fontsize=8)
        save(fig, f"ter_per_protocol_{ds_name}")


def fig_ter_by_relation(results):
    datasets = {}
    for ds_name in ["validated", "nvd"]:
        ds = results.get(ds_name)
        if ds and ds.get("ter_by_relation"):
            datasets[ds_name] = ds["ter_by_relation"]
    if not datasets: return

    classes = ["Related", "Dependent", "Unrelated"]
    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(classes))
    width = 0.35
    for i, (ds_name, data) in enumerate(datasets.items()):
        vals = [(data.get(c, {}).get("mean_ter") or 0) * 100 for c in classes]
        ns = [data.get(c, {}).get("n", 0) for c in classes]
        offset = (i - len(datasets)/2 + 0.5) * width
        bars = ax.bar(x + offset, vals, width, label=f"{ds_name.title()} set",
                      color=COLORS[i], edgecolor="#333", linewidth=0.5)
        for bar, n in zip(bars, ns):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.3,
                    f"n={n}", ha="center", va="bottom", fontsize=7)
    ax.set_xticks(x)
    ax.set_xticklabels(classes)
    ax.set_ylabel("Mean TER (%)")
    ax.set_title("TER by Protocol Relation Class")
    ax.legend()
    save(fig, "ter_by_relation")


def fig_ter_by_age(results):
    fig, ax = plt.subplots(figsize=(10, 4))
    for i, ds_name in enumerate(["validated", "nvd"]):
        ds = results.get(ds_name)
        if not ds or not ds.get("ter_by_age"): continue
        age_data = ds["ter_by_age"]
        years = sorted(int(y) for y in age_data.keys())
        ters = [age_data[str(y)]["mean_ter"] * 100 for y in years]
        ns = [age_data[str(y)]["n"] for y in years]
        ax.plot(years, ters, marker="o", color=COLORS[i], label=f"{ds_name.title()} set",
                linewidth=1.5, markersize=4)
        for y, t, n in zip(years, ters, ns):
            if n >= 3:
                ax.annotate(f"{n}", (y, t), textcoords="offset points",
                           xytext=(0, 8), ha="center", fontsize=6, color="gray")
    ax.set_xlabel("CVE Publication Year")
    ax.set_ylabel("Mean TER (%)")
    ax.set_title("TER by CVE Age")
    ax.legend()
    save(fig, "ter_by_age")


def fig_ter_vs_cvss(results):
    for ds_name in ["validated", "nvd"]:
        ds = results.get(ds_name)
        if not ds or not ds.get("ter_vs_cvss"): continue
        data = ds["ter_vs_cvss"].get("data", [])
        if len(data) < 5: continue
        ters = [d["ter"] * 100 for d in data]
        cvss = [d["cvss"] for d in data]
        fig, ax = plt.subplots(figsize=(6, 5))
        ax.scatter(cvss, ters, alpha=0.5, s=30, color=COLORS[0], edgecolor="#333", linewidth=0.3)
        ax.set_xlabel("CVSS v3 Score")
        ax.set_ylabel("TER (%)")
        ax.set_title(f"TER vs CVSS — {ds_name.title()} Set")
        rho = ds["ter_vs_cvss"].get("spearman_rho")
        pval = ds["ter_vs_cvss"].get("p_value")
        if rho is not None and not (isinstance(rho, float) and np.isnan(rho)):
            ax.text(0.05, 0.95, f"Spearman rho = {rho:.3f}\np = {pval:.4f}\nn = {len(data)}",
                    transform=ax.transAxes, va="top", fontsize=9,
                    bbox=dict(boxstyle="round", facecolor="wheat", alpha=0.5))
        save(fig, f"ter_vs_cvss_{ds_name}")


def fig_ter_vs_epss(results):
    for ds_name in ["validated", "nvd"]:
        ds = results.get(ds_name)
        if not ds or not ds.get("ter_vs_epss"): continue
        data = ds["ter_vs_epss"].get("data", [])
        if len(data) < 5: continue
        ters = [d["ter"] * 100 for d in data]
        epss = [d["epss"] * 100 for d in data]
        fig, ax = plt.subplots(figsize=(6, 5))
        ax.scatter(epss, ters, alpha=0.5, s=30, color=COLORS[2], edgecolor="#333", linewidth=0.3)
        ax.set_xlabel("EPSS Score (%)")
        ax.set_ylabel("TER (%)")
        ax.set_title(f"TER vs EPSS — {ds_name.title()} Set")
        rho = ds["ter_vs_epss"].get("spearman_rho")
        pval = ds["ter_vs_epss"].get("p_value")
        if rho is not None and not (isinstance(rho, float) and np.isnan(rho)):
            ax.text(0.05, 0.95, f"Spearman rho = {rho:.3f}\np = {pval:.4f}\nn = {len(data)}",
                    transform=ax.transAxes, va="top", fontsize=9,
                    bbox=dict(boxstyle="round", facecolor="wheat", alpha=0.5))
        save(fig, f"ter_vs_epss_{ds_name}")


def fig_coverage_by_protocol(results):
    for ds_name in ["validated", "nvd"]:
        ds = results.get(ds_name)
        if not ds or not ds.get("coverage_by_protocol"): continue
        cov = ds["coverage_by_protocol"]
        items = [(p, d) for p, d in cov.items() if d["total"] >= 5]
        items.sort(key=lambda x: x[1]["rate"], reverse=True)
        if not items: continue
        names = [p for p, _ in items]
        rates = [d["rate"] * 100 for _, d in items]
        totals = [d["total"] for _, d in items]
        fig, ax = plt.subplots(figsize=(8, max(4, len(names) * 0.35)))
        bars = ax.barh(range(len(names)), rates, color=COLORS[3], edgecolor="#333", linewidth=0.5)
        ax.set_yticks(range(len(names)))
        ax.set_yticklabels([f"{n} (n={t})" for n, t in zip(names, totals)])
        ax.set_xlabel("Shodan Coverage Rate (%)")
        ax.set_title(f"Shodan Vulnerability Tracking — {ds_name.title()} Set")
        ax.invert_yaxis()
        for bar, rate in zip(bars, rates):
            if rate > 0.5:
                ax.text(bar.get_width() + 0.3, bar.get_y() + bar.get_height()/2,
                        f"{rate:.1f}%", va="center", fontsize=7)
        save(fig, f"coverage_by_protocol_{ds_name}")


def fig_ter_distribution(results):
    for ds_name in ["validated", "nvd"]:
        ds = results.get(ds_name)
        if not ds: continue
        # Collect all TER values from scatter data
        data = ds.get("ter_vs_cvss", {}).get("data", [])
        # Also try EPSS data if CVSS is empty
        if not data:
            data = ds.get("ter_vs_epss", {}).get("data", [])
        if len(data) < 3: continue
        ters = [d["ter"] * 100 for d in data]
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.hist(ters, bins=50, color=COLORS[0], edgecolor="#333", linewidth=0.5, alpha=0.8)
        ax.set_xlabel("TER (%)")
        ax.set_ylabel("Number of CVEs")
        ax.set_title(f"TER Distribution — {ds_name.title()} Set (n={len(ters)})")
        mean_ter = sum(ters) / len(ters)
        median_ter = sorted(ters)[len(ters)//2]
        ax.axvline(mean_ter, color="red", linestyle="--", linewidth=1, label=f"Mean: {mean_ter:.1f}%")
        ax.axvline(median_ter, color="blue", linestyle="--", linewidth=1, label=f"Median: {median_ter:.1f}%")
        ax.legend()
        save(fig, f"ter_distribution_{ds_name}")


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    results = load_results()
    print("Generating figures...")
    fig_per_protocol_ter(results)
    fig_ter_by_relation(results)
    fig_ter_by_age(results)
    fig_ter_vs_cvss(results)
    fig_ter_vs_epss(results)
    fig_coverage_by_protocol(results)
    fig_ter_distribution(results)
    print("Done.")


if __name__ == "__main__":
    main()
