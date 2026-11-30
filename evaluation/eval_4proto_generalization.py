#!/usr/bin/env python3
"""
Evaluate generalization: use few-shot examples from only 4 protocols (DNS, SSL, FTP, ARP)
to classify CVEs across all 11 protocols.

Tests whether few-shot examples from a subset of protocols generalize to unseen protocols.
"""

import argparse
import csv
import sys
from pathlib import Path
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

# Add paths for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent))  # cvep
sys.path.insert(0, str(Path(__file__).parent.parent))  # ProtoCVE


from data_utils import (
    load_few_shot_pool,
    sample_few_shot_examples,
    get_few_shot_cve_ids,
    normalize_protocol,
)
from prompts import get_config
from llm_classifier import LLMClassifier
from utils import log

DATASET_PATH = Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
OUTPUT_DIR = Path(__file__).parent / "output"

# Only use examples from these 4 protocols
ALLOWED_PROTOCOLS = {"DNS", "SSL", "FTP", "ARP"}


def load_annotated_dataset():
    """Load the annotated dataset."""
    rows = []
    with open(DATASET_PATH) as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(
                {
                    "cve_id": row["CVE-ID"],
                    "description": row["Description"],
                    "protocol": row["Protocol"].upper(),
                    "relation": row["Relation"],
                    "origin": row["Origin"],
                    "vendor": row.get("Vendor", ""),
                    "software": row.get("Software", ""),
                }
            )
    return rows


def normalize_relation(rel: str) -> str:
    """Normalize relation labels for comparison."""
    rel = rel.strip()
    if rel in ["Directly Related", "Related"]:
        return "Directly Related"
    return rel


def main():
    parser = argparse.ArgumentParser(description="Evaluate 4-protocol generalization")
    parser.add_argument("--limit", type=int, help="Limit CVEs to process")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument("--workers", type=int, default=5, help="Concurrent workers")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument(
        "--exclude-fewshot",
        action="store_true",
        default=True,
        help="Exclude few-shot examples from evaluation",
    )
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Use 3-shot CoT+CPE config but with cross-protocol examples (since we're using different protocols)
    config = get_config("3-shot-cot-cpe-diff")
    log(
        f"Config: {config.shot_count}-shot, CoT={config.use_cot}, CPE={config.include_cpe}"
    )

    # Load and filter few-shot pool to only 4 protocols
    full_pool = load_few_shot_pool()
    few_shot_pool = [
        r for r in full_pool if normalize_protocol(r.protocol) in ALLOWED_PROTOCOLS
    ]
    log(f"Few-shot pool: {len(few_shot_pool)} examples from {ALLOWED_PROTOCOLS}")

    # Show distribution
    proto_counts = Counter(r.protocol for r in few_shot_pool)
    log(f"  Distribution: {dict(proto_counts)}")

    # Load dataset
    dataset = load_annotated_dataset()

    # Exclude few-shot examples if requested
    if args.exclude_fewshot:
        few_shot_cve_ids = get_few_shot_cve_ids()
        original_count = len(dataset)
        dataset = [r for r in dataset if r["cve_id"] not in few_shot_cve_ids]
        log(f"Excluded {original_count - len(dataset)} few-shot examples from eval")

    if args.limit:
        dataset = dataset[: args.limit]
    log(f"Evaluating {len(dataset)} CVEs across all protocols")

    # Show protocol distribution in eval set
    eval_protos = Counter(r["protocol"] for r in dataset)
    log(f"Eval set protocols: {dict(eval_protos)}")

    # Initialize classifier
    classifier = LLMClassifier(model=args.model, request_delay=0.1)

    results = []

    def classify_cve(row):
        # Sample examples from the 4-protocol pool (cross-protocol style)
        examples = sample_few_shot_examples(
            few_shot_pool,
            n_per_class=config.shot_count,
            seed=args.seed,
            protocol=row["protocol"],
            example_source="any",  # Don't filter by protocol since pool is already filtered
        )

        result = classifier.classify(
            cve_id=row["cve_id"],
            description=row["description"],
            protocol=row["protocol"],
            config=config,
            few_shot_examples=examples,
            vendor=row["vendor"],
            software=row["software"],
        )

        pred_rel = normalize_relation(result.predicted_relation)
        gt_rel = normalize_relation(row["relation"])

        return {
            "cve_id": row["cve_id"],
            "protocol": row["protocol"],
            "gt_relation": gt_rel,
            "pred_relation": pred_rel,
            "relation_correct": pred_rel == gt_rel,
            "gt_origin": row["origin"],
            "pred_origin": result.predicted_origin,
            "origin_correct": result.predicted_origin == row["origin"],
            "reasoning": result.reasoning or "",
        }

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(classify_cve, row): row for row in dataset}
        for future in as_completed(futures):
            try:
                result = future.result()
                results.append(result)
                if len(results) % 50 == 0:
                    log(f"Progress: {len(results)}/{len(dataset)}")
            except Exception as e:
                row = futures[future]
                log(f"Error classifying {row['cve_id']}: {e}")

    # Calculate metrics
    rel_correct = sum(1 for r in results if r["relation_correct"])
    orig_correct = sum(1 for r in results if r["origin_correct"])
    both_correct = sum(
        1 for r in results if r["relation_correct"] and r["origin_correct"]
    )

    log("\n=== 4-Protocol Generalization Results ===")
    log(f"Few-shot examples from: {ALLOWED_PROTOCOLS}")
    log(f"Evaluated on: {len(results)} CVEs across {len(eval_protos)} protocols")
    log("\nOverall:")
    log(
        f"  Relation accuracy: {rel_correct}/{len(results)} ({100 * rel_correct / len(results):.1f}%)"
    )
    log(
        f"  Origin accuracy:   {orig_correct}/{len(results)} ({100 * orig_correct / len(results):.1f}%)"
    )
    log(
        f"  Both correct:      {both_correct}/{len(results)} ({100 * both_correct / len(results):.1f}%)"
    )

    # Per-protocol breakdown
    log("\nPer-protocol relation accuracy:")
    proto_results = defaultdict(list)
    for r in results:
        proto_results[r["protocol"]].append(r)

    for proto in sorted(proto_results.keys()):
        pr = proto_results[proto]
        rel_acc = sum(1 for r in pr if r["relation_correct"]) / len(pr) * 100
        orig_acc = sum(1 for r in pr if r["origin_correct"]) / len(pr) * 100
        in_pool = "✓" if proto in ALLOWED_PROTOCOLS else " "
        log(
            f"  {in_pool} {proto:<8}: Rel={rel_acc:5.1f}%, Orig={orig_acc:5.1f}% (n={len(pr)})"
        )

    # Confusion matrix
    rel_confusion = defaultdict(Counter)
    for r in results:
        rel_confusion[r["gt_relation"]][r["pred_relation"]] += 1

    log("\nRelation confusion matrix:")
    log(
        f"  {'GT \\ Pred':<20} {'Directly Related':>18} {'Dependent':>12} {'Unrelated':>12}"
    )
    for gt in ["Directly Related", "Dependent", "Unrelated"]:
        row = rel_confusion[gt]
        log(
            f"  {gt:<20} {row.get('Directly Related', 0):>18} {row.get('Dependent', 0):>12} {row.get('Unrelated', 0):>12}"
        )

    # Save results
    with open(OUTPUT_DIR / "4proto_generalization.csv", "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "cve_id",
                "protocol",
                "gt_relation",
                "pred_relation",
                "relation_correct",
                "gt_origin",
                "pred_origin",
                "origin_correct",
                "reasoning",
            ],
        )
        writer.writeheader()
        writer.writerows(results)

    log(f"\nResults saved to {OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
