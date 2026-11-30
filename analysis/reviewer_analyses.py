#!/usr/bin/env python3
"""
Analyses to address reviewer feedback for ProtoCVE paper.
Generates precision/recall metrics and CVE age analysis.
"""

import csv
import re
from pathlib import Path
from collections import defaultdict, Counter

# Paths
PASS2_EVAL = Path(__file__).parent.parent / "evaluation" / "output" / "pass2_eval.csv"
DATASET = Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
NVD_CLASSIFICATIONS = Path(__file__).parent.parent / "nvd_classifications.json"


def load_pass2_results():
    """Load pass2 evaluation results."""
    results = []
    with open(PASS2_EVAL) as f:
        reader = csv.DictReader(f)
        for row in reader:
            results.append(row)
    return results


def load_dataset():
    """Load the annotated dataset with CWE info."""
    rows = []
    with open(DATASET) as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows


def extract_year(cve_id):
    """Extract year from CVE ID."""
    match = re.match(r"CVE-(\d{4})-", cve_id)
    return int(match.group(1)) if match else None


def calc_metrics(y_true, y_pred, labels):
    """Calculate precision, recall, F1 for each class."""
    metrics = {}
    for label in labels:
        tp = sum(1 for gt, pr in zip(y_true, y_pred) if gt == label and pr == label)
        fp = sum(1 for gt, pr in zip(y_true, y_pred) if gt != label and pr == label)
        fn = sum(1 for gt, pr in zip(y_true, y_pred) if gt == label and pr != label)
        support = sum(1 for gt in y_true if gt == label)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0
        )

        metrics[label] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "support": support,
        }
    return metrics


def precision_recall_analysis():
    """Calculate precision/recall/F1 for relation and origin classification."""
    results = load_pass2_results()

    gt_relations = [r["gt_relation"] for r in results]
    pred_relations = [r["pred_relation"] for r in results]
    gt_origins = [r["gt_origin"] for r in results]
    pred_origins = [r["pred_origin"] for r in results]

    print("=" * 60)
    print("PRECISION/RECALL ANALYSIS")
    print("=" * 60)

    # Relation metrics
    print("\n### Relation Classification")
    relation_labels = ["Directly Related", "Dependent", "Unrelated"]
    metrics = calc_metrics(gt_relations, pred_relations, relation_labels)

    print(
        f"\n{'Class':<20} {'Precision':>10} {'Recall':>10} {'F1':>10} {'Support':>10}"
    )
    print("-" * 60)
    for label in relation_labels:
        m = metrics[label]
        print(
            f"{label:<20} {m['precision']:>10.3f} {m['recall']:>10.3f} {m['f1']:>10.3f} {m['support']:>10}"
        )

    # Macro averages
    macro_p = sum(m["precision"] for m in metrics.values()) / len(metrics)
    macro_r = sum(m["recall"] for m in metrics.values()) / len(metrics)
    macro_f1 = sum(m["f1"] for m in metrics.values()) / len(metrics)
    total = sum(m["support"] for m in metrics.values())
    weighted_p = sum(m["precision"] * m["support"] for m in metrics.values()) / total
    weighted_r = sum(m["recall"] * m["support"] for m in metrics.values()) / total
    weighted_f1 = sum(m["f1"] * m["support"] for m in metrics.values()) / total

    print(f"\n{'Macro avg':<20} {macro_p:>10.3f} {macro_r:>10.3f} {macro_f1:>10.3f}")
    print(
        f"{'Weighted avg':<20} {weighted_p:>10.3f} {weighted_r:>10.3f} {weighted_f1:>10.3f}"
    )

    # Origin metrics
    print("\n\n### Origin Classification")
    origin_labels = ["Implementation", "Logic"]
    metrics = calc_metrics(gt_origins, pred_origins, origin_labels)

    print(
        f"\n{'Class':<20} {'Precision':>10} {'Recall':>10} {'F1':>10} {'Support':>10}"
    )
    print("-" * 60)
    for label in origin_labels:
        m = metrics[label]
        print(
            f"{label:<20} {m['precision']:>10.3f} {m['recall']:>10.3f} {m['f1']:>10.3f} {m['support']:>10}"
        )

    macro_p = sum(m["precision"] for m in metrics.values()) / len(metrics)
    macro_r = sum(m["recall"] for m in metrics.values()) / len(metrics)
    macro_f1 = sum(m["f1"] for m in metrics.values()) / len(metrics)
    print(f"\n{'Macro avg':<20} {macro_p:>10.3f} {macro_r:>10.3f} {macro_f1:>10.3f}")


def cve_age_analysis():
    """Analyze accuracy by CVE age/year."""
    results = load_pass2_results()

    # Group by year
    by_year = defaultdict(
        lambda: {
            "relation_correct": 0,
            "relation_total": 0,
            "origin_correct": 0,
            "origin_total": 0,
        }
    )

    for r in results:
        year = extract_year(r["cve_id"])
        if year:
            by_year[year]["relation_total"] += 1
            by_year[year]["origin_total"] += 1
            if r["relation_correct"] == "True":
                by_year[year]["relation_correct"] += 1
            if r["origin_correct"] == "True":
                by_year[year]["origin_correct"] += 1

    print("\n" + "=" * 60)
    print("CVE AGE ANALYSIS")
    print("=" * 60)

    print("\n### Accuracy by Year")
    print(f"{'Year':<8} {'Count':>8} {'Relation Acc':>14} {'Origin Acc':>14}")
    print("-" * 50)

    for year in sorted(by_year.keys()):
        data = by_year[year]
        rel_acc = (
            data["relation_correct"] / data["relation_total"]
            if data["relation_total"] > 0
            else 0
        )
        orig_acc = (
            data["origin_correct"] / data["origin_total"]
            if data["origin_total"] > 0
            else 0
        )
        print(
            f"{year:<8} {data['relation_total']:>8} {rel_acc:>14.1%} {orig_acc:>14.1%}"
        )

    # Group into periods
    periods = {
        "Pre-2010": (0, 2009),
        "2010-2014": (2010, 2014),
        "2015-2019": (2015, 2019),
        "2020-2024": (2020, 2024),
        "2025+": (2025, 9999),
    }

    print("\n### Accuracy by Period")
    print(f"{'Period':<12} {'Count':>8} {'Relation Acc':>14} {'Origin Acc':>14}")
    print("-" * 50)

    for period_name, (start, end) in periods.items():
        rel_correct = sum(
            by_year[y]["relation_correct"] for y in by_year if start <= y <= end
        )
        rel_total = sum(
            by_year[y]["relation_total"] for y in by_year if start <= y <= end
        )
        orig_correct = sum(
            by_year[y]["origin_correct"] for y in by_year if start <= y <= end
        )
        orig_total = sum(
            by_year[y]["origin_total"] for y in by_year if start <= y <= end
        )

        if rel_total > 0:
            rel_acc = rel_correct / rel_total
            orig_acc = orig_correct / orig_total
            print(
                f"{period_name:<12} {rel_total:>8} {rel_acc:>14.1%} {orig_acc:>14.1%}"
            )


def cwe_analysis():
    """Analyze CWE coverage between labeled dataset and full corpus."""
    dataset = load_dataset()

    # CWEs in labeled dataset
    labeled_cwes = Counter()
    for row in dataset:
        cwe = row.get("CWE-ID", "").strip()
        if cwe and cwe != "NVD-CWE-Other":
            labeled_cwes[cwe] += 1

    print("\n" + "=" * 60)
    print("CWE COVERAGE ANALYSIS")
    print("=" * 60)

    print("\n### Top CWEs in Labeled Dataset (n=373)")
    print(f"{'CWE':<20} {'Count':>8} {'%':>8}")
    print("-" * 40)
    for cwe, count in labeled_cwes.most_common(15):
        pct = count / len(dataset) * 100
        print(f"{cwe:<20} {count:>8} {pct:>7.1f}%")

    print(f"\nUnique CWE classes in labeled dataset: {len(labeled_cwes)}")


if __name__ == "__main__":
    precision_recall_analysis()
    cve_age_analysis()
    cwe_analysis()
