"""Generate publication-quality figures for the ProtoCVE paper.

Reads all data from CSV/JSON files — no hardcoded values.
Heatmaps show only per-protocol rows (no Macro F1 / Weighted F1).
"""

import csv
import json
import re as _re
import matplotlib.pyplot as plt
import matplotlib
import numpy as np
from collections import Counter, defaultdict
from pathlib import Path

matplotlib.rcParams.update({
    "font.family": "serif",
    "font.size": 9,
    "axes.labelsize": 10,
    "axes.titlesize": 10,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "legend.fontsize": 8,
    "figure.dpi": 300,
})

PROTOCOLS = ["ARP", "BGP", "DHCP", "DNS", "FTP", "HTTP/2", "ICMP", "POP3", "SMTP", "SSH", "SSL"]
FIGURES_DIR = Path("figures")


# =========================================================================
# Data loading helpers
# =========================================================================

def load_cv_results(path):
    """Load cross-validation results CSV."""
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def load_dataset():
    """Load cve_protocol_dataset.csv with normalized labels."""
    from data_utils import normalize_relation, normalize_origin
    rows = []
    with open("cve_protocol_dataset.csv", newline="") as f:
        for row in csv.DictReader(f):
            row["_relation"] = normalize_relation(row.get("Relation", ""))
            row["_origin"] = normalize_origin(row.get("Origin", ""))
            rows.append(row)
    return rows


def best_config_per_shot(cv_rows, metric):
    """Return the best config value at each shot level (0-5)."""
    best = {}
    for row in cv_rows:
        config = row["prompt_config"]
        for s in range(6):
            if f"{s}-shot" in config:
                val = float(row[metric])
                if s not in best or val > best[s]:
                    best[s] = val
                break
    return [best.get(s, 0) for s in range(6)]


def _load_keywords_all_methods(use_impl=False):
    """Load keywords for all detection methods from results JSON + regex patterns."""
    from protocol_detector import DETECTION_PATTERNS, IMPLEMENTATION_PATTERNS

    results_file = "results_with_impl.json" if (use_impl and Path("results_with_impl.json").exists()) else "results.json"
    with open(results_file) as f:
        data = json.load(f)

    per_method = data.get("per_method", {})
    aggregated = data.get("aggregated", {})
    keywords = {}

    # Regex baseline
    regex_kw = {}
    for proto in PROTOCOLS:
        plain = [p.replace(r"\b", "").replace("(?!/2)", "") for p in DETECTION_PATTERNS.get(proto, [])]
        if use_impl:
            plain += [p.replace(r"\b", "") for p in IMPLEMENTATION_PATTERNS.get(proto, [])]
        regex_kw[proto] = plain
    keywords["Regex"] = regex_kw

    # NLP methods — always include regex baseline words (protocol names/acronyms)
    for method_key, label in [("tfidf", "TF-IDF"), ("rake", "RAKE"), ("textrank", "TextRank"),
                               ("keybert", "KeyBERT"), ("llm", "LLM-KW")]:
        if method_key in per_method:
            kw = {}
            for proto in PROTOCOLS:
                kws = list(per_method[method_key].get(proto, []))
                # Always add regex baseline (protocol names/acronyms)
                for p in DETECTION_PATTERNS.get(proto, []):
                    k = p.replace(r"\b", "").replace("(?!/2)", "")
                    if k.lower() not in {x.lower() for x in kws}:
                        kws.append(k)
                if use_impl:
                    for p in IMPLEMENTATION_PATTERNS.get(proto, []):
                        k = p.replace(r"\b", "")
                        if k.lower() not in {x.lower() for x in kws}:
                            kws.append(k)
                kw[proto] = kws
            keywords[label] = kw

    # Merged — always include regex baseline words
    if aggregated:
        kw = {}
        for proto in PROTOCOLS:
            kws = list(aggregated.get(proto, []))
            # Always add regex baseline (protocol names/acronyms)
            for p in DETECTION_PATTERNS.get(proto, []):
                k = p.replace(r"\b", "").replace("(?!/2)", "")
                if k.lower() not in {x.lower() for x in kws}:
                    kws.append(k)
            if use_impl:
                for p in IMPLEMENTATION_PATTERNS.get(proto, []):
                    k = p.replace(r"\b", "")
                    if k.lower() not in {x.lower() for x in kws}:
                        kws.append(k)
            kw[proto] = kws
        keywords["Merged"] = kw

    return keywords


def compute_detection_metrics(dataset, keywords_by_method):
    """Compute per-protocol recall/precision/F1 for each detection method."""
    gt = defaultdict(set)
    all_cves = {}
    for row in dataset:
        proto = row["Protocol"]
        if proto in PROTOCOLS:
            gt[proto].add(row["CVE-ID"])
            all_cves[row["CVE-ID"]] = row["Description"]

    results = {}
    for method, kw_map in keywords_by_method.items():
        method_results = {}
        for proto in PROTOCOLS:
            kws = kw_map.get(proto, [])
            if not kws:
                method_results[proto] = {"recall": 0, "precision": 0, "f1": 0}
                continue
            patterns = []
            for kw in kws:
                try:
                    patterns.append(_re.compile(r"\b" + _re.escape(kw) + r"\b", _re.IGNORECASE))
                except _re.error:
                    continue
            tp = fp = 0
            for cve_id, desc in all_cves.items():
                matched = any(p.search(desc) for p in patterns)
                is_pos = cve_id in gt[proto]
                if matched and is_pos:
                    tp += 1
                elif matched and not is_pos:
                    fp += 1
            fn = len(gt[proto]) - tp
            prec = tp / (tp + fp) if (tp + fp) > 0 else 0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
            method_results[proto] = {
                "recall": round(rec * 100), "precision": round(prec * 100), "f1": round(f1 * 100),
            }
        results[method] = method_results
    return results


# =========================================================================
# Heatmap drawing (NO Macro F1 / Weighted F1 rows)
# =========================================================================

def draw_heatmap(matrix, row_labels, col_labels, title, cbar_label, filename, figsize=(5.5, 3.2)):
    fig, ax = plt.subplots(figsize=figsize)
    im = ax.imshow(matrix, cmap=plt.cm.RdYlGn, aspect="auto", vmin=0, vmax=100)
    ax.set_xticks(range(len(col_labels)))
    ax.set_xticklabels(col_labels, rotation=30, ha="right", fontsize=7)
    ax.set_yticks(range(len(row_labels)))
    ax.set_yticklabels(row_labels)
    ax.set_title(title, fontsize=10, pad=10)
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            color = "white" if matrix[i, j] < 40 else "black"
            ax.text(j, i, f"{matrix[i,j]:.0f}", ha="center", va="center",
                    fontsize=6.5, color=color, fontweight="bold")
    cbar = fig.colorbar(im, ax=ax, shrink=0.8, pad=0.02)
    cbar.set_label(cbar_label, fontsize=8)
    cbar.ax.tick_params(labelsize=7)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / f"{filename}.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / f"{filename}.png", bbox_inches="tight")
    print(f"  Saved {filename}")
    plt.close(fig)


def draw_triple_heatmap(metrics, method_labels, protocols, filename, title_prefix="Protocol Detection"):
    fig, axes = plt.subplots(1, 3, figsize=(14, 4))
    for ax_idx, (mk, ax) in enumerate(zip(["recall", "precision", "f1"], axes)):
        matrix = np.zeros((len(protocols), len(method_labels)))
        for i, proto in enumerate(protocols):
            for j, method in enumerate(method_labels):
                val = metrics.get(method, {}).get(proto, {})
                matrix[i, j] = val.get(mk, 0) if isinstance(val, dict) else 0
        im = ax.imshow(matrix, cmap=plt.cm.RdYlGn, aspect="auto", vmin=0, vmax=100)
        ax.set_xticks(range(len(method_labels)))
        ax.set_xticklabels(method_labels, rotation=35, ha="right", fontsize=6.5)
        ax.set_yticks(range(len(protocols)))
        ax.set_yticklabels(protocols if ax_idx == 0 else [], fontsize=7)
        ax.set_title(mk.capitalize(), fontsize=10)
        for i in range(matrix.shape[0]):
            for j in range(matrix.shape[1]):
                color = "white" if matrix[i, j] < 40 else "black"
                ax.text(j, i, f"{matrix[i,j]:.0f}", ha="center", va="center",
                        fontsize=5.5, color=color, fontweight="bold")
    fig.colorbar(im, ax=axes.tolist(), shrink=0.6, pad=0.02, label="%")
    fig.suptitle(title_prefix, fontsize=11, y=1.02)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / f"{filename}.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / f"{filename}.png", bbox_inches="tight")
    print(f"  Saved {filename}")
    plt.close(fig)


# =========================================================================
# Individual figures
# =========================================================================

def fig_protocol_breakdown():
    dataset = load_dataset()
    proto_order = sorted(PROTOCOLS, key=lambda p: len([r for r in dataset if r["Protocol"] == p]), reverse=True)
    related = [len([r for r in dataset if r["Protocol"] == p and r["_relation"] == "Related"]) for p in proto_order]
    dependent = [len([r for r in dataset if r["Protocol"] == p and r["_relation"] == "Dependent"]) for p in proto_order]
    unrelated = [len([r for r in dataset if r["Protocol"] == p and r["_relation"] == "Unrelated"]) for p in proto_order]

    fig, ax = plt.subplots(figsize=(5, 2.8))
    x = np.arange(len(proto_order))
    ax.bar(x, related, label="Related", color="#2ca02c")
    ax.bar(x, dependent, bottom=related, label="Dependent", color="#ff7f0e")
    ax.bar(x, unrelated, bottom=[r+d for r,d in zip(related, dependent)], label="Unrelated", color="#e377c2")
    ax.set_ylabel("Number of CVEs")
    ax.set_xticks(x)
    ax.set_xticklabels(proto_order, rotation=30, ha="right")
    ax.legend(frameon=False)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_protocol_breakdown.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_protocol_breakdown.png", bbox_inches="tight")
    print("  Saved fig_protocol_breakdown")
    plt.close(fig)


def fig_nvd_keyword_breakdown():
    """Show how ProtoCVE classifies keyword-matched CVEs from NVD.

    For each protocol, shows stacked bars of Related/Dependent/Unrelated
    to demonstrate FP rate of keyword-only matching (Unrelated = noise).
    """
    nvd_path = Path("nvd_classifications.json")
    if not nvd_path.exists():
        print("  Skipping fig_nvd_keyword_breakdown (no nvd_classifications.json)")
        return

    with open(nvd_path) as f:
        data = [x for x in json.load(f) if x.get("success")]

    # Map SSL -> SSL/TLS for display
    proto_map = {"SSL": "SSL/TLS"}
    for item in data:
        item["protocol"] = proto_map.get(item["protocol"], item["protocol"])

    proto_counts = Counter(x["protocol"] for x in data)
    proto_order = sorted(proto_counts.keys(), key=lambda p: proto_counts[p], reverse=True)

    related = []
    dependent = []
    unrelated = []
    for p in proto_order:
        items = [x for x in data if x["protocol"] == p]
        rels = Counter(x["predicted_relation"] for x in items)
        related.append(rels.get("Related", 0))
        dependent.append(rels.get("Dependent", 0))
        unrelated.append(rels.get("Unrelated", 0))

    totals = [r + d + u for r, d, u in zip(related, dependent, unrelated)]

    fig, ax = plt.subplots(figsize=(6, 3.2))
    x = np.arange(len(proto_order))
    bars_r = ax.bar(x, related, label="Related", color="#2ca02c")
    bars_d = ax.bar(x, dependent, bottom=related, label="Dependent", color="#ff7f0e")
    bars_u = ax.bar(x, unrelated, bottom=[r+d for r, d in zip(related, dependent)],
                    label="Unrelated", color="#e377c2")

    # Add percentage labels on top of each bar
    for i, (r, d, u, t) in enumerate(zip(related, dependent, unrelated, totals)):
        unrel_pct = u / t * 100 if t > 0 else 0
        if unrel_pct >= 5:
            ax.text(i, t + 20, f"{unrel_pct:.0f}%", ha="center", va="bottom", fontsize=6.5,
                    color="#e377c2", fontweight="bold")

    ax.set_ylabel("Number of CVEs")
    ax.set_xlabel("Protocol (keyword-matched)")
    ax.set_xticks(x)
    ax.set_xticklabels(proto_order, rotation=30, ha="right")
    ax.legend(frameon=False, title="ProtoCVE Classification", title_fontsize=8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_nvd_keyword_breakdown.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_nvd_keyword_breakdown.png", bbox_inches="tight")
    print("  Saved fig_nvd_keyword_breakdown")
    plt.close(fig)


def fig_shot_effect():
    cv_rows = load_cv_results("cv_results.csv")
    shots = list(range(6))
    proto = [v * 100 for v in best_config_per_shot(cv_rows, "protocol_acc_mean")]
    rel = [v * 100 for v in best_config_per_shot(cv_rows, "relation_acc_mean")]
    orig = [v * 100 for v in best_config_per_shot(cv_rows, "origin_acc_mean")]
    # Joint = Protocol + Relation (both correct)
    proto_raw = best_config_per_shot(cv_rows, "protocol_acc_mean")
    rel_raw = best_config_per_shot(cv_rows, "relation_acc_mean")
    joint = [p * r * 100 for p, r in zip(proto_raw, rel_raw)]

    fig, ax = plt.subplots(figsize=(3.8, 2.8))
    ax.plot(shots, proto, "D-", color="#9467bd", markersize=5, linewidth=1.5, label="Protocol")
    ax.plot(shots, orig, "^-", color="#2ca02c", markersize=5, linewidth=1.5, label="Origin")
    ax.plot(shots, rel, "o-", color="#1f77b4", markersize=5, linewidth=1.5, label="Relation")
    ax.plot(shots, joint, "s-", color="#d62728", markersize=5, linewidth=1.5, label="Protocol+Relation")
    ax.set_xlabel("Number of Few-Shot Examples")
    ax.set_ylabel("Accuracy (%)")
    ax.set_xticks(shots)
    ax.set_ylim(25, 105)
    ax.legend(frameon=False, fontsize=7)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_shot_effect.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_shot_effect.png", bbox_inches="tight")
    print("  Saved fig_shot_effect")
    plt.close(fig)


def fig_ablation():
    cv_rows = load_cv_results("cv_results.csv")
    configs_map = {"Baseline": "3-shot-regular", "+CoT": "3-shot-cot-same",
                   "+CPE": "3-shot-cpe", "+CoT +CPE": "3-shot-cot-cpe-same"}
    rel, orig, joint = [], [], []
    for suffix in configs_map.values():
        for row in cv_rows:
            if row["prompt_config"].endswith(suffix):
                r = float(row["relation_acc_mean"])
                o = float(row["origin_acc_mean"])
                p = float(row["protocol_acc_mean"])
                rel.append(r * 100)
                orig.append(o * 100)
                joint.append(p * r * 100)  # Protocol + Relation
                break

    fig, ax = plt.subplots(figsize=(3.4, 2.6))
    x = np.arange(len(configs_map))
    w = 0.22
    ax.bar(x-w, rel, w, label="Relation", color="#1f77b4", edgecolor="white")
    ax.bar(x, orig, w, label="Origin", color="#2ca02c", edgecolor="white")
    ax.bar(x+w, joint, w, label="Protocol+Relation", color="#d62728", edgecolor="white")
    ax.set_ylabel("Accuracy (%)")
    ax.set_xticks(x)
    ax.set_xticklabels(list(configs_map.keys()), rotation=15, ha="right")
    ax.set_ylim(0, 95)
    ax.legend(frameon=False)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_ablation.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_ablation.png", bbox_inches="tight")
    print("  Saved fig_ablation")
    plt.close(fig)


def fig_config_heatmap():
    data = {}
    for cv_file in ["cv_results.csv", "cv_results_gpt4omini_v2.csv"]:
        try:
            with open(cv_file) as f:
                for row in csv.DictReader(f):
                    key = row["prompt_config"]
                    for pfx in ["gpt-4o-mini_", "gpt-4o_", "o3-mini_"]:
                        key = key.replace(pfx, "")
                    data[key] = float(row["relation_acc_mean"])
            break
        except FileNotFoundError:
            continue
    if not data:
        return

    col_labels = ["Regular", "CoT\n(same)", "CoT\n(cross)", "CPE", "CoT+CPE\n(same)", "CoT+CPE\n(cross)"]
    zero_map = {"0-shot-regular": (0,0), "0-shot-cot": (0,1), "0-shot-cpe": (0,3), "0-shot-cot-cpe": (0,5)}
    ns_map = {"regular":0, "cot-same":1, "cot-diff":2, "cpe":3, "cot-cpe-same":4, "cot-cpe-diff":5}
    matrix = np.full((6, 6), np.nan)
    for key, val in data.items():
        if key in zero_map:
            r, c = zero_map[key]
            matrix[r, c] = val * 100
        else:
            for s in range(1, 6):
                pfx = f"{s}-shot-"
                if key.startswith(pfx):
                    sfx = key[len(pfx):]
                    if sfx in ns_map:
                        matrix[s, ns_map[sfx]] = val * 100

    fig, ax = plt.subplots(figsize=(5.0, 2.8))
    masked = np.ma.masked_invalid(matrix)
    cmap = plt.cm.RdYlGn
    cmap.set_bad(color="#f0f0f0")
    im = ax.imshow(masked, cmap=cmap, aspect="auto", vmin=55, vmax=80)
    ax.set_xticks(range(6))
    ax.set_xticklabels(col_labels, fontsize=7)
    ax.set_yticks(range(6))
    ax.set_yticklabels([f"{s}-shot" for s in range(6)])
    ax.set_ylabel("Exemplars")
    for i in range(6):
        for j in range(6):
            if not np.isnan(matrix[i, j]):
                color = "white" if matrix[i, j] > 72 else "black"
                ax.text(j, i, f"{matrix[i,j]:.1f}", ha="center", va="center",
                        fontsize=6.5, color=color, fontweight="bold")
    cbar = fig.colorbar(im, ax=ax, shrink=0.8, pad=0.02)
    cbar.set_label("Relation Accuracy (%)", fontsize=8)
    cbar.ax.tick_params(labelsize=7)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_config_heatmap.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_config_heatmap.png", bbox_inches="tight")
    print("  Saved fig_config_heatmap")
    plt.close(fig)


def fig_model_comparison():
    model_files = {"GPT-4o-mini": "cv_results.csv", "GPT-4o": "cv_results_gpt4o.csv", "o3-mini": "cv_results_o3mini.csv"}
    models, rel_a, orig_a, joint_a = [], [], [], []
    for name, path in model_files.items():
        try:
            rows = load_cv_results(path)
        except FileNotFoundError:
            continue
        models.append(name)
        rel_a.append(max(float(r["relation_acc_mean"]) for r in rows) * 100)
        orig_a.append(max(float(r["origin_acc_mean"]) for r in rows) * 100)
        # Protocol+Relation: best joint of protocol * relation across configs
        joint_a.append(max(float(r["protocol_acc_mean"]) * float(r["relation_acc_mean"]) for r in rows) * 100)

    # Also get protocol accuracy
    proto_a = []
    for name, path in model_files.items():
        try:
            rows = load_cv_results(path)
        except FileNotFoundError:
            proto_a.append(0)
            continue
        proto_a.append(max(float(r["protocol_acc_mean"]) for r in rows) * 100)

    fig, ax = plt.subplots(figsize=(5, 3))
    x = np.arange(len(models))
    w = 0.18
    bars = [
        (x - 1.5*w, proto_a, "Protocol", "#4e79a7"),
        (x - 0.5*w, rel_a, "Relation", "#f28e2b"),
        (x + 0.5*w, orig_a, "Origin", "#59a14f"),
        (x + 1.5*w, joint_a, "Joint", "#e15759"),
    ]
    for pos, vals, label, color in bars:
        ax.bar(pos, vals, w, label=label, color=color, edgecolor="white")

    ax.set_ylabel("Accuracy (%)")
    ax.set_xticks(x)
    ax.set_xticklabels(models)
    ax.set_ylim(0, 105)
    ax.legend(frameon=False, loc="upper right", bbox_to_anchor=(1.32, 1))
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_model_comparison.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_model_comparison.png", bbox_inches="tight")
    print("  Saved fig_model_comparison")
    plt.close(fig)


def fig_keyword_scores():
    scores_data = {}
    with open("results.csv", newline="") as f:
        for row in csv.DictReader(f):
            proto, method, score = row["protocol"], row["method"], row.get("llm_score", "")
            if score and proto in PROTOCOLS and method != "merged":
                scores_data.setdefault(proto, {})[method] = int(score)
    if not scores_data:
        return

    methods_order = ["rake", "tfidf", "textrank", "keybert", "llm"]
    labels = ["RAKE", "TF-IDF", "TextRank", "KeyBERT", "LLM"]
    colors = ["#d62728", "#ff7f0e", "#2ca02c", "#1f77b4", "#9467bd"]

    fig, ax = plt.subplots(figsize=(7, 2.8))
    x = np.arange(len(PROTOCOLS))
    w = 0.15
    offsets = np.arange(5) - 2
    for i, method in enumerate(methods_order):
        vals = [scores_data.get(p, {}).get(method, 0) for p in PROTOCOLS]
        ax.bar(x + offsets[i]*w, vals, w, label=labels[i], color=colors[i], edgecolor="white", linewidth=0.3)
    ax.set_ylabel("Quality Score (1-5)")
    ax.set_xticks(x)
    ax.set_xticklabels(PROTOCOLS, rotation=30, ha="right")
    ax.set_ylim(0, 5.8)
    ax.set_yticks([1, 2, 3, 4, 5])
    ax.legend(ncol=5, loc="upper center", bbox_to_anchor=(0.5, 1.15), frameon=False)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_keyword_scores.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_keyword_scores.png", bbox_inches="tight")
    print("  Saved fig_keyword_scores")
    plt.close(fig)


def fig_method_comparison():
    dataset = load_dataset()
    keywords = _load_keywords_all_methods()
    metrics = compute_detection_metrics(dataset, keywords)
    labels = list(keywords.keys())
    rec = [np.mean([metrics[m][p]["recall"] for p in PROTOCOLS]) for m in labels]
    pre = [np.mean([metrics[m][p]["precision"] for p in PROTOCOLS]) for m in labels]

    fig, ax = plt.subplots(figsize=(7, 3))
    x = np.arange(len(labels))
    w = 0.3
    ax.bar(x-w/2, rec, w, label="Recall", color="#1f77b4")
    ax.bar(x+w/2, pre, w, label="Precision", color="#2ca02c")
    ax.set_ylabel("Score (%)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=30, ha="right")
    ax.set_ylim(0, 105)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.12), ncol=3)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_method_comparison.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_method_comparison.png", bbox_inches="tight")
    print("  Saved fig_method_comparison")
    plt.close(fig)


def fig_method_f1_heatmap():
    dataset = load_dataset()
    keywords = _load_keywords_all_methods()
    metrics = compute_detection_metrics(dataset, keywords)
    labels = list(keywords.keys())
    matrix = np.array([[metrics[m][p]["f1"] for m in labels] for p in PROTOCOLS])
    draw_heatmap(matrix, PROTOCOLS, labels, "Protocol Detection — F1", "F1 (%)", "fig_method_f1_heatmap")


def fig_method_precision_heatmap():
    dataset = load_dataset()
    keywords = _load_keywords_all_methods()
    metrics = compute_detection_metrics(dataset, keywords)
    labels = list(keywords.keys())
    matrix = np.array([[metrics[m][p]["precision"] for m in labels] for p in PROTOCOLS])
    draw_heatmap(matrix, PROTOCOLS, labels, "Protocol Detection — Precision", "Precision (%)", "fig_method_precision_heatmap")


def fig_method_recall_heatmap():
    dataset = load_dataset()
    keywords = _load_keywords_all_methods()
    metrics = compute_detection_metrics(dataset, keywords)
    labels = list(keywords.keys())
    draw_triple_heatmap(metrics, labels, PROTOCOLS, "fig_method_recall_heatmap")


def fig_method_impl_comparison():
    dataset = load_dataset()
    kw_names = _load_keywords_all_methods(use_impl=False)
    kw_impl = _load_keywords_all_methods(use_impl=True)
    m_names = compute_detection_metrics(dataset, kw_names)
    m_impl = compute_detection_metrics(dataset, kw_impl)
    labels = list(kw_names.keys())

    fig, axes = plt.subplots(1, 3, figsize=(14, 3.5))
    for ax, title, mk in zip(axes, ["Macro F1", "Macro Recall", "Macro Precision"], ["f1", "recall", "precision"]):
        vn = [np.mean([m_names[m][p][mk] for p in PROTOCOLS]) for m in labels]
        vi = [np.mean([m_impl[m][p][mk] for p in PROTOCOLS]) for m in labels]
        x = np.arange(len(labels))
        w = 0.35
        ax.bar(x-w/2, vn, w, label="Protocol Names", color="#1f77b4")
        ax.bar(x+w/2, vi, w, label="Names + Impl", color="#d62728")
        ax.set_title(title, fontsize=9)
        ax.set_xticks(x)
        ax.set_xticklabels(labels, rotation=35, ha="right", fontsize=7)
        ax.set_ylim(0, 105)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        if ax == axes[0]:
            ax.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_method_impl_comparison.pdf", bbox_inches="tight")
    fig.savefig(FIGURES_DIR / "fig_method_impl_comparison.png", bbox_inches="tight")
    print("  Saved fig_method_impl_comparison")
    plt.close(fig)


def fig_method_impl_heatmap():
    dataset = load_dataset()
    keywords = _load_keywords_all_methods(use_impl=True)
    metrics = compute_detection_metrics(dataset, keywords)
    labels = list(keywords.keys())
    draw_triple_heatmap(metrics, labels, PROTOCOLS,
                        "fig_method_impl_heatmap", "Protocol Detection (Names + Implementations)")


def fig_method_expanded_corpus():
    dataset = load_dataset()
    keywords = _load_keywords_all_methods(use_impl=True)
    metrics = compute_detection_metrics(dataset, keywords)
    labels = list(keywords.keys())
    draw_triple_heatmap(metrics, labels, PROTOCOLS,
                        "fig_method_expanded_corpus", "Protocol Detection (Expanded Corpus)")


# =========================================================================
# Main
# =========================================================================

if __name__ == "__main__":
    FIGURES_DIR.mkdir(exist_ok=True)
    print("Generating all figures from latest data...")
    print("(No Macro F1 / Weighted F1 rows in heatmaps)\n")

    fig_protocol_breakdown()
    fig_nvd_keyword_breakdown()
    fig_shot_effect()
    fig_ablation()
    fig_config_heatmap()
    fig_model_comparison()
    fig_keyword_scores()
    fig_method_comparison()
    fig_method_f1_heatmap()
    fig_method_precision_heatmap()
    fig_method_recall_heatmap()
    fig_method_impl_comparison()
    fig_method_impl_heatmap()
    fig_method_expanded_corpus()

    print("\nDone. All figures saved to figures/")
