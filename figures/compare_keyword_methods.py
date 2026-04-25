#!/usr/bin/env python3
"""
Compare all keyword generation methods against the labeled dataset
with ProtoCVE relation breakdown.
"""

import csv
import json
import re
from collections import defaultdict
from pathlib import Path

PROTOCOLS = ["ARP", "BGP", "ICMP", "POP3", "DHCP", "DNS", "FTP", "SMTP", "SSL", "SSH", "HTTP/2"]


def load_labeled_data():
    rows = []
    with open("cve_protocol_dataset_paper.csv") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("Protocol") in PROTOCOLS:
                rows.append(row)
    return rows


    # Protocol name patterns (abbreviation + full name only)
PROTO_NAME_PATTERNS = {
    "ARP": [r"\barp\b", r"\baddress resolution protocol\b"],
    "BGP": [r"\bbgp\b", r"\bborder gateway protocol\b"],
    "ICMP": [r"\bicmp\b", r"\binternet control message protocol\b"],
    "POP3": [r"\bpop3\b", r"\bpost office protocol\b"],
    "DHCP": [r"\bdhcp\b", r"\bdynamic host configuration protocol\b"],
    "DNS": [r"\bdns\b", r"\bdomain name system\b"],
    "FTP": [r"\bftp\b", r"\bfile transfer protocol\b"],
    "SMTP": [r"\bsmtp\b", r"\bsimple mail transfer protocol\b"],
    "SSL": [r"\bssl\b", r"\btls\b", r"\btransport layer security\b"],
    "SSH": [r"\bssh\b", r"\bsecure shell\b"],
    "HTTP/2": [r"\bhttp/2\b", r"\bhttp2\b"],
}


def load_method_keywords():
    """Load keywords from all methods: results.json (per_method) + expert_keywords.json.

    Each keyword method includes the protocol name patterns (regex baseline)
    plus its own keywords. Regex baseline is protocol names only.
    """
    methods = {}

    # Automated methods from results.json — each gets protocol names + its keywords
    with open("results.json") as f:
        data = json.load(f)

    for method_name in data["methods"]:
        methods[method_name] = {}
        for proto in PROTOCOLS:
            # Start with protocol name patterns
            kws = list(PROTO_NAME_PATTERNS.get(proto, []))
            # Add method-specific keywords as word-boundary patterns
            for kw in data["per_method"].get(method_name, {}).get(proto, []):
                escaped = re.escape(kw)
                kws.append(rf"\b{escaped}\b")
            methods[method_name][proto] = kws

    # Expert keywords — protocol names + expert terms
    with open("expert_keywords.json") as f:
        expert = json.load(f)

    methods["expert"] = {}
    for proto in PROTOCOLS:
        kws = list(PROTO_NAME_PATTERNS.get(proto, []))
        entry = expert.get(proto, {})
        for kw in list(entry.get("keywords", [])) + list(entry.get("products", [])):
            escaped = re.escape(kw)
            kws.append(rf"\b{escaped}\b")
        methods["expert"][proto] = kws

    # Regex baseline — protocol names/abbreviations only
    methods["regex"] = {}
    for proto in PROTOCOLS:
        methods["regex"][proto] = PROTO_NAME_PATTERNS.get(proto, [])

    return methods


def normalize_relation(relation_str):
    rels = [r.strip() for r in relation_str.split(",")]
    r = rels[0] if rels else "Unknown"
    if r == "Directly Related":
        return "Related"
    return r


def evaluate_method(method_keywords, labeled_data):
    """
    For a given method's keywords, check which labeled CVEs are matched
    and track relation breakdown.

    Returns: {
        "matched": int, "total": int,
        "by_relation": {"Related": int, "Dependent": int, "Unrelated": int},
        "true_positives": int (Related+Dependent matched),
        "false_positives": int (Unrelated matched),
        "false_negatives": int (Related+Dependent not matched),
        "per_protocol": {proto: {matched, total, by_relation}}
    }
    """
    # Compile patterns per protocol (all are regex now)
    compiled = {}
    for proto, kws in method_keywords.items():
        patterns = []
        for kw in kws:
            try:
                patterns.append(re.compile(kw, re.IGNORECASE))
            except re.error:
                continue
        compiled[proto] = patterns

    total = 0
    matched = 0
    by_relation = defaultdict(int)
    by_relation_matched = defaultdict(int)
    per_protocol = {}

    # Group labeled data by protocol
    by_proto = defaultdict(list)
    for row in labeled_data:
        by_proto[row["Protocol"]].append(row)

    for proto in PROTOCOLS:
        rows = by_proto.get(proto, [])
        proto_matched = 0
        proto_total = len(rows)
        proto_by_rel = defaultdict(int)
        proto_by_rel_matched = defaultdict(int)

        for row in rows:
            desc = row.get("Description", "").lower()
            vendor = row.get("Vendor", "").lower()
            software = row.get("Software", "").lower()
            search_text = f"{desc} {vendor} {software}"
            relation = normalize_relation(row.get("Relation", ""))

            total += 1
            proto_by_rel[relation] += 1
            by_relation[relation] += 1

            # Check if any keyword matches
            if any(p.search(search_text) for p in compiled.get(proto, [])):
                matched += 1
                proto_matched += 1
                by_relation_matched[relation] += 1
                proto_by_rel_matched[relation] += 1

        per_protocol[proto] = {
            "matched": proto_matched,
            "total": proto_total,
            "by_relation_matched": dict(proto_by_rel_matched),
            "by_relation_total": dict(proto_by_rel),
        }

    # Compute precision/recall
    tp = by_relation_matched.get("Related", 0) + by_relation_matched.get("Dependent", 0)
    fp = by_relation_matched.get("Unrelated", 0)
    fn = (by_relation["Related"] - by_relation_matched.get("Related", 0)) + \
         (by_relation["Dependent"] - by_relation_matched.get("Dependent", 0))

    precision = tp / (tp + fp) * 100 if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) * 100 if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    return {
        "matched": matched,
        "total": total,
        "by_relation_matched": dict(by_relation_matched),
        "by_relation_total": dict(by_relation),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "per_protocol": per_protocol,
    }


def load_protocve_predictions():
    """Load ProtoCVE (LLM classifier) predictions."""
    predictions = {}
    with open("predictions/cv_predictions_gpt-4o_5-shot-cot-vendor-same.csv") as f:
        reader = csv.DictReader(f)
        for row in reader:
            predictions[row["cve_id"]] = row
    return predictions


def get_eval_cve_ids():
    """Get CVE IDs in the ProtoCVE eval subset (exclude training set)."""
    eval_ids = set()
    with open("predictions/cv_predictions_gpt-4o_5-shot-cot-vendor-same.csv") as f:
        for row in csv.DictReader(f):
            eval_ids.add(row["cve_id"])
    return eval_ids


def evaluate_protocve(predictions, labeled_data):
    """Evaluate ProtoCVE classifier — it predicts relation type, not just detection."""
    per_protocol = {}
    all_tp = all_fp = all_fn = 0

    by_proto = defaultdict(list)
    for row in labeled_data:
        by_proto[row["Protocol"]].append(row)

    by_relation_matched = defaultdict(int)
    by_relation_total = defaultdict(int)
    matched = 0

    for proto in PROTOCOLS:
        rows = by_proto.get(proto, [])
        proto_tp = proto_fp = proto_fn = 0
        proto_rel_matched = defaultdict(int)
        proto_rel_total = defaultdict(int)
        proto_matched = 0

        for row in rows:
            cve_id = row["CVE-ID"]
            true_rel = normalize_relation(row.get("Relation", ""))
            proto_rel_total[true_rel] += 1
            by_relation_total[true_rel] += 1

            is_positive = true_rel in ("Related", "Dependent")

            pred = predictions.get(cve_id)
            if pred is None:
                # Not in prediction set — count as missed
                if is_positive:
                    proto_fn += 1
                continue

            # ProtoCVE detects a CVE for a protocol if it correctly identifies the protocol
            predicted_positive = (pred.get("protocol_correct", "") == "True")

            if predicted_positive:
                matched += 1
                proto_matched += 1
                proto_rel_matched[true_rel] += 1
                by_relation_matched[true_rel] += 1
                if is_positive:
                    proto_tp += 1
                else:
                    proto_fp += 1
            else:
                if is_positive:
                    proto_fn += 1

        all_tp += proto_tp
        all_fp += proto_fp
        all_fn += proto_fn

        prec = proto_tp / (proto_tp + proto_fp) * 100 if (proto_tp + proto_fp) > 0 else 0
        rec = proto_tp / (proto_tp + proto_fn) * 100 if (proto_tp + proto_fn) > 0 else 0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0

        per_protocol[proto] = {
            "matched": proto_matched,
            "total": len(rows),
            "by_relation_matched": dict(proto_rel_matched),
            "by_relation_total": dict(proto_rel_total),
        }

    precision = all_tp / (all_tp + all_fp) * 100 if (all_tp + all_fp) > 0 else 0
    recall = all_tp / (all_tp + all_fn) * 100 if (all_tp + all_fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    return {
        "matched": matched,
        "total": sum(len(by_proto[p]) for p in PROTOCOLS),
        "by_relation_matched": dict(by_relation_matched),
        "by_relation_total": dict(by_relation_total),
        "tp": all_tp, "fp": all_fp, "fn": all_fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "per_protocol": per_protocol,
    }


def main():
    print("Loading labeled dataset...")
    all_labeled = load_labeled_data()
    print(f"  {len(all_labeled)} labeled CVEs across {len(PROTOCOLS)} protocols")

    # Filter to eval subset only (exclude ProtoCVE training data)
    print("Loading ProtoCVE predictions...")
    predictions = load_protocve_predictions()
    eval_ids = get_eval_cve_ids()
    print(f"  {len(predictions)} predictions loaded")

    labeled = [row for row in all_labeled if row["CVE-ID"] in eval_ids]
    print(f"  Filtered to eval subset: {len(labeled)} CVEs (excluded {len(all_labeled) - len(labeled)} training CVEs)")

    print("Loading keyword methods...")
    methods = load_method_keywords()
    print(f"  Methods: {list(methods.keys())}")

    # Evaluate each keyword method on eval subset only
    results = {}
    for method_name, keywords in methods.items():
        results[method_name] = evaluate_method(keywords, labeled)
    results["protocve"] = evaluate_protocve(predictions, labeled)

    # Print comparison table
    method_order = ["protocve", "expert", "llm", "tfidf", "textrank", "rake", "keybert", "regex"]

    print(f"\n{'Method':<12} {'Matched':>7} {'Related':>8} {'Dependent':>9} {'Unrelated':>9} {'Prec':>6} {'Recall':>7} {'F1':>6}")
    print("-" * 75)

    for method in method_order:
        r = results[method]
        rel = r["by_relation_matched"].get("Related", 0)
        dep = r["by_relation_matched"].get("Dependent", 0)
        unr = r["by_relation_matched"].get("Unrelated", 0)
        print(f"{method:<12} {r['matched']:>7} {rel:>8} {dep:>9} {unr:>9} "
              f"{r['precision']:>5.1f}% {r['recall']:>6.1f}% {r['f1']:>5.1f}%")

    # Macro metrics
    print(f"\n{'':=<75}")
    print("Macro averages (mean of per-protocol metrics):")
    for method in method_order:
        recalls = []
        precs = []
        f1s = []
        for proto in PROTOCOLS:
            pp = results[method]["per_protocol"].get(proto, {})
            rel_total = pp.get("by_relation_total", {})
            rel_matched = pp.get("by_relation_matched", {})
            pos_total = rel_total.get("Related", 0) + rel_total.get("Dependent", 0)
            pos_matched = rel_matched.get("Related", 0) + rel_matched.get("Dependent", 0)
            total_matched = pp.get("matched", 0)
            fp = rel_matched.get("Unrelated", 0)
            tp = pos_matched
            fn = pos_total - pos_matched

            rec = 100 * tp / (tp + fn) if (tp + fn) > 0 else 0
            prec = 100 * tp / (tp + fp) if (tp + fp) > 0 else 0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
            recalls.append(rec)
            precs.append(prec)
            f1s.append(f1)

        macro_rec = sum(recalls) / len(recalls)
        macro_prec = sum(precs) / len(precs)
        macro_f1 = sum(f1s) / len(f1s)
        print(f"  {method:<12} Macro-Prec: {macro_prec:>5.1f}%  Macro-Recall: {macro_rec:>5.1f}%  Macro-F1: {macro_f1:>5.1f}%")

    # Print per-protocol recall for each method
    print(f"\nPer-protocol recall (Related+Dependent matched / total Related+Dependent):")
    print(f"{'Protocol':<10}", end="")
    for method in method_order:
        print(f" {method:>10}", end="")
    print()
    print("-" * (10 + 11 * len(method_order)))

    for proto in PROTOCOLS:
        print(f"{proto:<10}", end="")
        for method in method_order:
            pp = results[method]["per_protocol"].get(proto, {})
            rel_total = pp.get("by_relation_total", {})
            rel_matched = pp.get("by_relation_matched", {})
            pos_total = rel_total.get("Related", 0) + rel_total.get("Dependent", 0)
            pos_matched = rel_matched.get("Related", 0) + rel_matched.get("Dependent", 0)
            if pos_total > 0:
                recall = 100 * pos_matched / pos_total
                print(f" {recall:>9.1f}%", end="")
            else:
                print(f"       N/A", end="")
        print()

    # Save results
    output = {method: {
        "matched": r["matched"],
        "by_relation_matched": r["by_relation_matched"],
        "by_relation_total": r["by_relation_total"],
        "precision": round(r["precision"], 1),
        "recall": round(r["recall"], 1),
        "f1": round(r["f1"], 1),
        "per_protocol": r["per_protocol"],
    } for method, r in results.items()}

    with open("keyword_method_comparison.json", "w") as f:
        json.dump(output, f, indent=2)
    print(f"\nSaved keyword_method_comparison.json")

    # Generate heatmap
    generate_heatmap(results, method_order)


def generate_heatmap(results, method_order):
    """Generate per-protocol recall heatmap with macro row and best highlighted."""
    import numpy as np
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    method_labels = {
        "protocve": "ProtoCVE",
        "expert": "Expert",
        "llm": "LLM-KW",
        "tfidf": "TF-IDF",
        "textrank": "TextRank",
        "rake": "RAKE",
        "keybert": "KeyBERT",
        "regex": "Regex",
    }
    labels = [method_labels.get(m, m) for m in method_order]
    row_labels = PROTOCOLS + ["Macro"]
    n_rows = len(row_labels)

    def build_matrix(metric):
        matrix = np.zeros((n_rows, len(method_order)))
        for j, method in enumerate(method_order):
            col_vals = []
            for i, proto in enumerate(PROTOCOLS):
                pp = results[method]["per_protocol"].get(proto, {})
                rel_total = pp.get("by_relation_total", {})
                rel_matched = pp.get("by_relation_matched", {})
                pos_total = rel_total.get("Related", 0) + rel_total.get("Dependent", 0)
                pos_matched = rel_matched.get("Related", 0) + rel_matched.get("Dependent", 0)
                matched = pp.get("matched", 0)
                fp = rel_matched.get("Unrelated", 0)
                tp = pos_matched
                fn = pos_total - pos_matched

                if metric == "recall":
                    val = 100 * tp / (tp + fn) if (tp + fn) > 0 else 0
                elif metric == "precision":
                    val = 100 * tp / (tp + fp) if (tp + fp) > 0 else 0
                else:  # f1
                    p = 100 * tp / (tp + fp) if (tp + fp) > 0 else 0
                    r = 100 * tp / (tp + fn) if (tp + fn) > 0 else 0
                    val = 2 * p * r / (p + r) if (p + r) > 0 else 0

                matrix[i, j] = val
                col_vals.append(val)

            # Macro average
            matrix[n_rows - 1, j] = sum(col_vals) / len(col_vals)
        return matrix

    recall_matrix = build_matrix("recall")
    prec_matrix = build_matrix("precision")
    f1_matrix = build_matrix("f1")

    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    macro_row = n_rows - 1

    for ax_idx, (matrix, title) in enumerate([
        (recall_matrix, "Recall"),
        (prec_matrix, "Precision"),
        (f1_matrix, "F1"),
    ]):
        ax = axes[ax_idx]
        im = ax.imshow(matrix, cmap=plt.cm.RdYlGn, aspect="auto", vmin=0, vmax=100)
        ax.set_xticks(range(len(labels)))
        ax.set_xticklabels(labels, rotation=35, ha="right", fontsize=8)
        ax.set_yticks(range(n_rows))
        ax.set_yticklabels(row_labels if ax_idx == 0 else [], fontsize=8)
        ax.set_title(title, fontsize=12, fontweight="bold")

        # Draw separator line before Macro row
        ax.axhline(y=len(PROTOCOLS) - 0.5, color="black", linewidth=2)

        # Highlight best in Macro row with thick colored frame (no fill)
        best_macro_j = int(np.argmax(matrix[macro_row, :]))

        for i in range(matrix.shape[0]):
            for j in range(matrix.shape[1]):
                val = matrix[i, j]
                color = "white" if val < 40 else "black"
                weight = "bold"
                if i == macro_row and j == best_macro_j and val > 0:
                    ax.add_patch(plt.Rectangle(
                        (j - 0.5, i - 0.5), 1, 1,
                        facecolor="none", edgecolor="#d62728", linewidth=3.5
                    ))
                ax.text(j, i, f"{val:.0f}", ha="center", va="center",
                        fontsize=6.5, color=color, fontweight=weight)

    # Colorbar on the right
    cbar = fig.colorbar(im, ax=axes[-1], shrink=0.8, pad=0.04, label="%")
    fig.suptitle("CVE Protocol Detection — Method Comparison",
                 fontsize=14, fontweight="bold", y=1.02)
    fig.tight_layout()

    Path("figures").mkdir(exist_ok=True)
    fig.savefig("figures/fig_keyword_method_heatmap.pdf", bbox_inches="tight")
    fig.savefig("figures/fig_keyword_method_heatmap.png", bbox_inches="tight", dpi=150)
    plt.close(fig)
    print("Saved figures/fig_keyword_method_heatmap.pdf")
    print("Saved figures/fig_keyword_method_heatmap.png")


if __name__ == "__main__":
    main()
