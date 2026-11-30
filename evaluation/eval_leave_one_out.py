#!/usr/bin/env python3
"""
Leave-One-Protocol-Out (LOPO) evaluation.

For each protocol, train on all other protocols and test on the held-out one.
Shows how well the method generalizes to completely unseen protocols.
"""

import argparse
import csv
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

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


def load_annotated_dataset():
    rows = []
    with open(DATASET_PATH) as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row["Protocol"].strip():  # Skip empty protocols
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
    rel = rel.strip()
    if rel in ["Directly Related", "Related"]:
        return "Directly Related"
    return rel


def main():
    parser = argparse.ArgumentParser(description="Leave-One-Protocol-Out evaluation")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    config = get_config("3-shot-cot-cpe-diff")
    log(
        f"Config: {config.shot_count}-shot, CoT={config.use_cot}, CPE={config.include_cpe}"
    )

    # Load full few-shot pool
    full_pool = load_few_shot_pool()
    log(f"Full few-shot pool: {len(full_pool)} examples")

    # Get protocols in the pool
    pool_protocols = set(normalize_protocol(r.protocol) for r in full_pool)
    log(f"Protocols with examples: {pool_protocols}")

    # Load dataset and exclude few-shot CVEs
    dataset = load_annotated_dataset()
    few_shot_cve_ids = get_few_shot_cve_ids()
    dataset = [r for r in dataset if r["cve_id"] not in few_shot_cve_ids]
    log(f"Evaluation set: {len(dataset)} CVEs")

    # Get protocols in eval set (normalized to match pool)
    eval_protocols = set(normalize_protocol(r["protocol"]) for r in dataset)
    log(f"Protocols in eval set: {eval_protocols}")

    # Only test protocols that have both examples AND test CVEs
    test_protocols = pool_protocols & eval_protocols
    log(f"Protocols to test (LOPO): {test_protocols}")

    classifier = LLMClassifier(model=args.model, request_delay=0.1)

    all_results = []
    lopo_summary = []

    for held_out_proto in sorted(test_protocols):
        log(f"\n=== Holding out: {held_out_proto} ===")

        # Create pool excluding held-out protocol
        train_pool = [
            r for r in full_pool if normalize_protocol(r.protocol) != held_out_proto
        ]
        train_protos = set(normalize_protocol(r.protocol) for r in train_pool)
        log(f"Training on {len(train_pool)} examples from {train_protos}")

        # Get test CVEs for held-out protocol
        test_cves = [
            r for r in dataset if normalize_protocol(r["protocol"]) == held_out_proto
        ]
        log(f"Testing on {len(test_cves)} CVEs")

        if not test_cves:
            log(f"No test CVEs for {held_out_proto}, skipping")
            continue

        results = []

        def classify_cve(row):
            examples = sample_few_shot_examples(
                train_pool,
                n_per_class=config.shot_count,
                seed=args.seed,
                protocol=row["protocol"],
                example_source="any",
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
                "held_out_protocol": held_out_proto,
                "protocol": row["protocol"],
                "gt_relation": gt_rel,
                "pred_relation": pred_rel,
                "relation_correct": pred_rel == gt_rel,
                "gt_origin": row["origin"],
                "pred_origin": result.predicted_origin,
                "origin_correct": result.predicted_origin == row["origin"],
            }

        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {executor.submit(classify_cve, row): row for row in test_cves}
            for future in as_completed(futures):
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    row = futures[future]
                    log(f"Error: {row['cve_id']}: {e}")

        # Calculate metrics for this protocol
        rel_correct = sum(1 for r in results if r["relation_correct"])
        orig_correct = sum(1 for r in results if r["origin_correct"])

        rel_acc = rel_correct / len(results) * 100 if results else 0
        orig_acc = orig_correct / len(results) * 100 if results else 0

        log(
            f"Results: Relation={rel_acc:.1f}%, Origin={orig_acc:.1f}% (n={len(results)})"
        )

        lopo_summary.append(
            {
                "protocol": held_out_proto,
                "n": len(results),
                "relation_acc": rel_acc,
                "origin_acc": orig_acc,
            }
        )

        all_results.extend(results)

    # Overall summary
    log("\n" + "=" * 60)
    log("LEAVE-ONE-PROTOCOL-OUT SUMMARY")
    log("=" * 60)

    total_n = len(all_results)
    total_rel = sum(1 for r in all_results if r["relation_correct"])
    total_orig = sum(1 for r in all_results if r["origin_correct"])

    log("\nOverall (macro-averaged across protocols):")
    macro_rel = sum(s["relation_acc"] for s in lopo_summary) / len(lopo_summary)
    macro_orig = sum(s["origin_acc"] for s in lopo_summary) / len(lopo_summary)
    log(f"  Macro Relation: {macro_rel:.1f}%")
    log(f"  Macro Origin: {macro_orig:.1f}%")

    log("\nOverall (micro-averaged):")
    log(f"  Micro Relation: {total_rel}/{total_n} ({total_rel / total_n * 100:.1f}%)")
    log(f"  Micro Origin: {total_orig}/{total_n} ({total_orig / total_n * 100:.1f}%)")

    log("\nPer-protocol:")
    log(f"{'Protocol':<10} {'N':>5} {'Relation':>10} {'Origin':>10}")
    log(f"{'-' * 10} {'-' * 5} {'-' * 10} {'-' * 10}")
    for s in sorted(lopo_summary, key=lambda x: x["relation_acc"], reverse=True):
        log(
            f"{s['protocol']:<10} {s['n']:>5} {s['relation_acc']:>9.1f}% {s['origin_acc']:>9.1f}%"
        )

    # Save results
    with open(OUTPUT_DIR / "lopo_results.csv", "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "cve_id",
                "held_out_protocol",
                "protocol",
                "gt_relation",
                "pred_relation",
                "relation_correct",
                "gt_origin",
                "pred_origin",
                "origin_correct",
            ],
        )
        writer.writeheader()
        writer.writerows(all_results)

    with open(OUTPUT_DIR / "lopo_summary.csv", "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["protocol", "n", "relation_acc", "origin_acc"]
        )
        writer.writeheader()
        writer.writerows(lopo_summary)

    log(f"\nResults saved to {OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
