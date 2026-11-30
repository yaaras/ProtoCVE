#!/usr/bin/env python3
"""
CWE Coverage Analysis for ProtoCVE Dataset.

Compares CWE distribution in the labeled dataset (373 CVEs) vs the full
protocol-related CVE corpus to assess representativeness.

Addresses reviewer concern: "Analyze whether labeled dataset covers same
CWE classes as full corpus"

Output:
- Console report with distribution comparison
- Chi-square test for statistical similarity
- Identification of underrepresented CWE classes
- CSV export for paper table/figure
"""

import csv
import json
from collections import Counter
from pathlib import Path
from scipy import stats

# Paths
LABELED_DATASET = (
    Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
)
NVD_CLASSIFICATIONS = Path(__file__).parent.parent / "nvd_classifications.json"
OUTPUT_DIR = Path(__file__).parent.parent / "output" / "cwe_analysis"


def load_labeled_cwes() -> Counter:
    """Load CWE distribution from labeled dataset."""
    cwe_counts = Counter()

    with open(LABELED_DATASET, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cwe = row.get("CWE-ID", "").strip()
            if cwe and (cwe.startswith("CWE-") or cwe == "NVD-CWE-Other"):
                cwe_counts[cwe] += 1

    return cwe_counts


def load_corpus_cwes() -> Counter:
    """Load CWE distribution from full classified corpus."""
    cwe_counts = Counter()

    # Try the full corpus classifications
    full_corpus = Path(__file__).parent.parent / "docs" / "classifications_full.json"

    if full_corpus.exists():
        print(f"Loading from full corpus: {full_corpus}")
        with open(full_corpus, encoding="utf-8") as f:
            data = json.load(f)
            for record in data:
                cwe = record.get("cwe_id", "").strip()
                if cwe and (cwe.startswith("CWE-") or cwe == "NVD-CWE-Other"):
                    cwe_counts[cwe] += 1
    elif NVD_CLASSIFICATIONS.exists():
        print(f"Loading from NVD classifications: {NVD_CLASSIFICATIONS}")
        with open(NVD_CLASSIFICATIONS, encoding="utf-8") as f:
            data = json.load(f)
            for record in data:
                cwe = record.get("cwe_id", "").strip()
                if cwe and (cwe.startswith("CWE-") or cwe == "NVD-CWE-Other"):
                    cwe_counts[cwe] += 1
    else:
        print("Warning: No corpus data found. Using NVD classifications only.")

    return cwe_counts


def chi_square_test(labeled: Counter, corpus: Counter, top_n: int = 15) -> dict:
    """
    Perform chi-square goodness-of-fit test.

    Tests whether labeled dataset CWE distribution matches corpus distribution.
    H0: Labeled sample is drawn from same distribution as corpus
    """
    # Get top N CWEs from corpus
    top_cwes = [cwe for cwe, _ in corpus.most_common(top_n)]

    # Observed (labeled) and expected (corpus proportion * labeled total)
    labeled_total = sum(labeled.values())
    corpus_total = sum(corpus.values())

    observed = []
    expected = []

    for cwe in top_cwes:
        obs = labeled.get(cwe, 0)
        exp_prop = corpus.get(cwe, 0) / corpus_total
        exp_count = exp_prop * labeled_total

        observed.append(obs)
        expected.append(exp_count)

    # Add "Other" category for remaining CWEs
    obs_other = labeled_total - sum(observed)
    exp_other = labeled_total - sum(expected)

    observed.append(max(0, obs_other))
    expected.append(max(0.1, exp_other))  # Avoid division by zero

    # Chi-square test
    chi2, p_value = stats.chisquare(observed, expected)

    return {
        "chi2": chi2,
        "p_value": p_value,
        "df": len(observed) - 1,
        "significant": p_value < 0.05,
        "categories": top_cwes + ["Other"],
        "observed": observed,
        "expected": expected,
    }


def identify_gaps(labeled: Counter, corpus: Counter, threshold: float = 0.5) -> list:
    """
    Identify CWE classes underrepresented in labeled dataset.

    Returns CWEs where labeled proportion is < threshold * corpus proportion.
    """
    labeled_total = sum(labeled.values())
    corpus_total = sum(corpus.values())

    gaps = []

    for cwe, corpus_count in corpus.most_common(30):
        corpus_prop = corpus_count / corpus_total
        labeled_prop = labeled.get(cwe, 0) / labeled_total if labeled_total > 0 else 0

        if labeled_prop < threshold * corpus_prop and corpus_prop > 0.01:
            gaps.append(
                {
                    "cwe": cwe,
                    "corpus_pct": corpus_prop * 100,
                    "labeled_pct": labeled_prop * 100,
                    "ratio": labeled_prop / corpus_prop if corpus_prop > 0 else 0,
                    "corpus_count": corpus_count,
                    "labeled_count": labeled.get(cwe, 0),
                }
            )

    return sorted(gaps, key=lambda x: x["ratio"])


def generate_report(labeled: Counter, corpus: Counter) -> str:
    """Generate human-readable report."""
    lines = []
    lines.append("=" * 70)
    lines.append("CWE Coverage Analysis: Labeled Dataset vs Protocol-Related Corpus")
    lines.append("=" * 70)

    lines.append(f"\nLabeled dataset: {sum(labeled.values())} CVEs with CWE")
    lines.append(f"Corpus: {sum(corpus.values())} CVEs with CWE")

    lines.append("\n" + "-" * 50)
    lines.append("Top 15 CWE Distribution Comparison")
    lines.append("-" * 50)
    lines.append(f"{'CWE':<20} {'Labeled':<12} {'Corpus':<12} {'Ratio':<10}")
    lines.append("-" * 50)

    labeled_total = sum(labeled.values())
    corpus_total = sum(corpus.values())

    # Combine and sort by corpus frequency
    all_cwes = set(labeled.keys()) | set(corpus.keys())
    sorted_cwes = sorted(all_cwes, key=lambda x: corpus.get(x, 0), reverse=True)[:15]

    for cwe in sorted_cwes:
        labeled_pct = (
            (labeled.get(cwe, 0) / labeled_total * 100) if labeled_total > 0 else 0
        )
        corpus_pct = (
            (corpus.get(cwe, 0) / corpus_total * 100) if corpus_total > 0 else 0
        )
        ratio = labeled_pct / corpus_pct if corpus_pct > 0 else 0

        lines.append(
            f"{cwe:<20} {labeled_pct:>6.1f}% ({labeled.get(cwe, 0):>3}) "
            f"{corpus_pct:>6.1f}% ({corpus.get(cwe, 0):>5}) {ratio:>6.2f}x"
        )

    # Chi-square test
    lines.append("\n" + "-" * 50)
    lines.append("Statistical Test: Chi-Square Goodness-of-Fit")
    lines.append("-" * 50)

    result = chi_square_test(labeled, corpus)
    lines.append(f"Chi-square statistic: {result['chi2']:.2f}")
    lines.append(f"Degrees of freedom: {result['df']}")
    lines.append(f"P-value: {result['p_value']:.4f}")

    if result["significant"]:
        lines.append("Result: SIGNIFICANT difference (p < 0.05)")
        lines.append("        Labeled dataset CWE distribution differs from corpus")
    else:
        lines.append("Result: NOT significant (p >= 0.05)")
        lines.append(
            "        Labeled dataset CWE distribution is consistent with corpus"
        )

    # Gaps
    gaps = identify_gaps(labeled, corpus)
    if gaps:
        lines.append("\n" + "-" * 50)
        lines.append("Underrepresented CWE Classes (< 50% of expected)")
        lines.append("-" * 50)
        lines.append(f"{'CWE':<15} {'Corpus %':<12} {'Labeled %':<12} {'Gap':<10}")

        for gap in gaps[:10]:
            lines.append(
                f"{gap['cwe']:<15} {gap['corpus_pct']:>6.1f}% "
                f"{gap['labeled_pct']:>6.1f}% "
                f"{(1 - gap['ratio']) * 100:>5.0f}% under"
            )

    return "\n".join(lines)


def export_csv(labeled: Counter, corpus: Counter, output_path: Path):
    """Export comparison data to CSV for paper figure."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    labeled_total = sum(labeled.values())
    corpus_total = sum(corpus.values())

    all_cwes = set(labeled.keys()) | set(corpus.keys())
    sorted_cwes = sorted(all_cwes, key=lambda x: corpus.get(x, 0), reverse=True)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "CWE",
                "Labeled_Count",
                "Labeled_Pct",
                "Corpus_Count",
                "Corpus_Pct",
                "Ratio",
            ]
        )

        for cwe in sorted_cwes:
            labeled_count = labeled.get(cwe, 0)
            corpus_count = corpus.get(cwe, 0)
            labeled_pct = (
                (labeled_count / labeled_total * 100) if labeled_total > 0 else 0
            )
            corpus_pct = (corpus_count / corpus_total * 100) if corpus_total > 0 else 0
            ratio = labeled_pct / corpus_pct if corpus_pct > 0 else 0

            writer.writerow(
                [
                    cwe,
                    labeled_count,
                    f"{labeled_pct:.2f}",
                    corpus_count,
                    f"{corpus_pct:.2f}",
                    f"{ratio:.2f}",
                ]
            )

    print(f"CSV exported to: {output_path}")


def main():
    print("Loading labeled dataset CWEs...")
    labeled = load_labeled_cwes()
    print(f"  Found {sum(labeled.values())} CVEs with CWE labels")
    print(f"  Unique CWEs: {len(labeled)}")

    print("\nLoading corpus CWEs...")
    corpus = load_corpus_cwes()
    print(f"  Found {sum(corpus.values())} CVEs with CWE labels")
    print(f"  Unique CWEs: {len(corpus)}")

    if not corpus:
        print("\nWarning: No corpus data available. Using labeled dataset only.")
        corpus = labeled

    # Generate report
    report = generate_report(labeled, corpus)
    print("\n" + report)

    # Export CSV
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    export_csv(labeled, corpus, OUTPUT_DIR / "cwe_comparison.csv")

    # Save report
    report_path = OUTPUT_DIR / "cwe_coverage_report.txt"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\nReport saved to: {report_path}")


if __name__ == "__main__":
    main()
