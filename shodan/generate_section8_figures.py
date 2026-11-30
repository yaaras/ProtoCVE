"""
Generate publication-ready figures for Section 8:
Protocol Exposure and Exploit Reachability.

Reads section8_results.json (produced by analyze_section8.py) and generates
clean matplotlib/seaborn figures for the ACM paper.

Outputs: figures/ directory with both PDF (for LaTeX) and PNG (for dashboard).

Usage:
    python generate_section8_figures.py
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np

# ─── Config ───────────────────────────────────────────────────────────────────

RESULTS_JSON = "section8_results.json"
FIG_DIR = "figures"

# Academic color palette (grayscale-friendly, colorblind-safe)
COLORS = {
    "primary": "#2c5f8a",
    "secondary": "#c74b50",
    "tertiary": "#5a9e6f",
    "quaternary": "#d4982a",
    "light_gray": "#b0b0b0",
    "dark_gray": "#4a4a4a",
}

# Clean academic style
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 9,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": False,
    "figure.figsize": (5.5, 3.5),
})


def save_fig(fig, name):
    """Save figure as both PDF and PNG."""
    fig.savefig(Path(FIG_DIR) / f"{name}.pdf", format="pdf")
    fig.savefig(Path(FIG_DIR) / f"{name}.png", format="png")
    plt.close(fig)
    print(f"  Saved {name}.pdf + .png")


def main():
    Path(FIG_DIR).mkdir(exist_ok=True)

    with open(RESULTS_JSON) as f:
        data = json.load(f)

    # ── Figure 1: TER distribution histogram ──────────────────────────────────
    per_cve = data["per_cve_ter"]
    ter_values = [r["unified_ter"] for r in per_cve]

    fig, ax = plt.subplots()
    # Use log-scale bins since heavily skewed toward 0
    # Add small epsilon to zeros for log scale
    ter_arr = np.array(ter_values)
    nonzero = ter_arr[ter_arr > 0]

    # Two-panel: zeros count + distribution of nonzero
    n_zero = int((ter_arr == 0).sum())
    n_total = len(ter_arr)

    if len(nonzero) > 0:
        bins = np.logspace(np.log10(max(nonzero.min(), 1e-6)), 0, 20)
        ax.hist(nonzero, bins=bins, color=COLORS["primary"], edgecolor="white",
                linewidth=0.5, alpha=0.85)
        ax.set_xscale("log")
        ax.set_xlabel("TER (True Exploitability Rate)")
        ax.set_ylabel("Number of CVEs")
        ax.set_title("Distribution of Per-CVE TER Values")
        # Annotate zero count
        ax.annotate(f"{n_zero}/{n_total} CVEs have TER = 0\n(not shown on log scale)",
                    xy=(0.98, 0.95), xycoords="axes fraction",
                    ha="right", va="top", fontsize=8,
                    bbox=dict(boxstyle="round,pad=0.3", fc="#f0f0f0", ec="#cccccc", alpha=0.9))
        ax.xaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))
    else:
        ax.bar(["TER = 0"], [n_zero], color=COLORS["primary"])
        ax.set_ylabel("Number of CVEs")
        ax.set_title("Distribution of Per-CVE TER Values")

    save_fig(fig, "sec8_ter_distribution")

    # ── Figure 2: Per-protocol TER bar chart ──────────────────────────────────
    proto_data = [p for p in data["per_protocol"]
                  if p["aggregate_ter"] is not None and p["total_vuln"] > 0]
    proto_data.sort(key=lambda x: x["aggregate_ter"], reverse=True)

    if proto_data:
        fig, ax = plt.subplots(figsize=(5.5, 4))
        names = [p["protocol"] for p in proto_data]
        vals = [p["aggregate_ter"] for p in proto_data]
        colors = [COLORS["primary"] if v > 0 else COLORS["light_gray"] for v in vals]

        y_pos = np.arange(len(names))
        bars = ax.barh(y_pos, vals, color=colors, edgecolor="white", linewidth=0.5, height=0.6)
        ax.set_yticks(y_pos)
        ax.set_yticklabels(names)
        ax.invert_yaxis()
        ax.set_xlabel("Aggregate TER")
        ax.set_title("Protocol Exposure Rate by Protocol")
        ax.xaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))
        ax.set_xlim(0, max(vals) * 1.15 if vals else 1)

        # Annotate bars
        for bar, val, pd_ in zip(bars, vals, proto_data):
            if val > 0:
                ax.text(bar.get_width() + 0.005, bar.get_y() + bar.get_height() / 2,
                        f"{val:.1%} ({pd_['with_shodan_data']})",
                        va="center", fontsize=8, color=COLORS["dark_gray"])

        save_fig(fig, "sec8_ter_by_protocol")

    # ── Figure 3: TER by Relation class ───────────────────────────────────────
    rel_data = data["by_relation"]
    if rel_data:
        fig, ax = plt.subplots(figsize=(4.5, 3))
        names = [r["relation"] for r in rel_data]
        means = [r["mean_ter"] for r in rel_data]
        medians = [r["median_ter"] for r in rel_data]

        x = np.arange(len(names))
        w = 0.35
        ax.bar(x - w/2, means, w, label="Mean TER", color=COLORS["primary"],
               edgecolor="white", linewidth=0.5)
        ax.bar(x + w/2, medians, w, label="Median TER", color=COLORS["secondary"],
               edgecolor="white", linewidth=0.5)

        ax.set_xticks(x)
        ax.set_xticklabels(names, rotation=20, ha="right", fontsize=8)
        ax.set_ylabel("TER")
        ax.set_title("TER by Relation Class")
        ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))
        ax.legend(frameon=False)

        # Annotate counts
        for i, r in enumerate(rel_data):
            ax.annotate(f"n={r['count']}", xy=(i, max(means[i], medians[i]) + 0.01),
                        ha="center", fontsize=7, color=COLORS["dark_gray"])

        save_fig(fig, "sec8_ter_by_relation")

    # ── Figure 4: TER by CVE age ─────────────────────────────────────────────
    age_data = data["by_year"]
    if age_data:
        fig, ax = plt.subplots()
        years = [a["year"] for a in age_data]
        means = [a["mean_ter"] for a in age_data]
        counts = [a["count"] for a in age_data]

        ax.plot(years, means, "o-", color=COLORS["primary"], markersize=5, linewidth=1.5)
        ax.set_xlabel("CVE Published Year")
        ax.set_ylabel("Mean TER")
        ax.set_title("TER by CVE Publication Year")
        ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))

        # Annotate counts
        for yr, m, c in zip(years, means, counts):
            ax.annotate(f"n={c}", xy=(yr, m), xytext=(0, 8),
                        textcoords="offset points", ha="center", fontsize=7,
                        color=COLORS["dark_gray"])

        save_fig(fig, "sec8_ter_by_age")

    # ── Figure 5: TER vs CVSS scatter ────────────────────────────────────────
    cvss_data = data["ter_vs_cvss"]
    if cvss_data["data"]:
        fig, ax = plt.subplots()
        cvss_vals = [d["cvss"] for d in cvss_data["data"]]
        ter_vals = [d["ter"] for d in cvss_data["data"]]

        ax.scatter(cvss_vals, ter_vals, c=COLORS["primary"], alpha=0.6, s=30,
                   edgecolors="white", linewidth=0.5)
        ax.set_xlabel("CVSS v3 Score")
        ax.set_ylabel("TER")
        ax.set_title("TER vs. CVSS Score")
        ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))
        ax.set_xlim(0, 10.5)
        ax.set_ylim(-0.05, 1.05)

        # Annotate correlation
        rho = cvss_data["spearman_rho"]
        p = cvss_data["spearman_p"]
        sig = "***" if p < 0.001 else "**" if p < 0.01 else "*" if p < 0.05 else " (n.s.)"
        ax.annotate(f"Spearman $\\rho$ = {rho:.3f}{sig}\nn = {cvss_data['n']}",
                    xy=(0.02, 0.98), xycoords="axes fraction",
                    ha="left", va="top", fontsize=9,
                    bbox=dict(boxstyle="round,pad=0.3", fc="#f0f0f0", ec="#cccccc", alpha=0.9))

        save_fig(fig, "sec8_ter_vs_cvss")

    # ── Figure 6: TER vs EPSS scatter ────────────────────────────────────────
    epss_data = data["ter_vs_epss"]
    if epss_data["data"]:
        fig, ax = plt.subplots()
        epss_vals = [d["epss"] for d in epss_data["data"]]
        ter_vals = [d["ter"] for d in epss_data["data"]]

        ax.scatter(epss_vals, ter_vals, c=COLORS["secondary"], alpha=0.6, s=30,
                   edgecolors="white", linewidth=0.5)
        ax.set_xlabel("EPSS Score")
        ax.set_ylabel("TER")
        ax.set_title("TER vs. EPSS Score")
        ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))
        ax.set_ylim(-0.05, 1.05)

        rho = epss_data["spearman_rho"]
        p = epss_data["spearman_p"]
        sig = "***" if p < 0.001 else "**" if p < 0.01 else "*" if p < 0.05 else " (n.s.)"
        ax.annotate(f"Spearman $\\rho$ = {rho:.3f}{sig}\nn = {epss_data['n']}",
                    xy=(0.02, 0.98), xycoords="axes fraction",
                    ha="left", va="top", fontsize=9,
                    bbox=dict(boxstyle="round,pad=0.3", fc="#f0f0f0", ec="#cccccc", alpha=0.9))

        save_fig(fig, "sec8_ter_vs_epss")
    else:
        print("  Skipping TER vs EPSS figure (no EPSS data available)")

    # ── Figure 7: Shodan detection rate by protocol ─────────────────────────
    cov_data = data["detection_gap"]["by_protocol"]
    if cov_data:
        # Only show protocols with more than a few CVEs
        cov_data = [c for c in cov_data if c["total"] >= 3]
        cov_data.sort(key=lambda x: x["detection_rate"], reverse=True)

        fig, ax = plt.subplots(figsize=(5.5, 4))
        names = [c["protocol"] for c in cov_data]
        rates = [c["detection_rate"] for c in cov_data]

        y_pos = np.arange(len(names))
        bars = ax.barh(y_pos, rates, color=COLORS["tertiary"], edgecolor="white",
                       linewidth=0.5, height=0.6)
        ax.set_yticks(y_pos)
        ax.set_yticklabels(names)
        ax.invert_yaxis()
        ax.set_xlabel("Shodan Detection Rate")
        ax.set_title("Fraction of CVEs with Vulnerable Hosts Observed, by Protocol")
        ax.xaxis.set_major_formatter(mticker.PercentFormatter(1.0, decimals=0))
        ax.set_xlim(0, max(rates) * 1.2 if rates else 1)

        for bar, val, cd in zip(bars, rates, cov_data):
            ax.text(bar.get_width() + 0.01, bar.get_y() + bar.get_height() / 2,
                    f"{val:.0%} ({cd['detected']}/{cd['total']})",
                    va="center", fontsize=8, color=COLORS["dark_gray"])

        save_fig(fig, "sec8_shodan_coverage")

    print(f"\n  All figures saved to {FIG_DIR}/")


if __name__ == "__main__":
    main()
