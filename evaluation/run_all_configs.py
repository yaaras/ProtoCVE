#!/usr/bin/env python3
"""Run all prompt configurations on annotated data and save results."""

import csv
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from prompts import list_configs, get_config
from data_utils import (
    load_few_shot_pool,
    sample_few_shot_examples,
    get_few_shot_cve_ids,
)
from llm_classifier import LLMClassifier
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse

DATASET_PATH = Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
OUTPUT_DIR = Path(__file__).parent / "output"


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")


def load_dataset():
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


def normalize_relation(rel):
    rel = rel.strip()
    if rel in ["Directly Related", "Related"]:
        return "Directly Related"
    return rel


def run_config(config_name, dataset, few_shot_pool, model, seed, workers):
    config = get_config(config_name)
    classifier = LLMClassifier(model=model, request_delay=0.05)

    results = []

    def classify_one(row):
        examples = (
            sample_few_shot_examples(
                few_shot_pool,
                n_per_class=config.shot_count,
                seed=seed,
                protocol=row["protocol"],
                example_source=config.example_source,
            )
            if config.shot_count > 0
            else None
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
            "gt_relation": gt_rel,
            "pred_relation": pred_rel,
            "relation_correct": pred_rel == gt_rel,
            "gt_origin": row["origin"],
            "pred_origin": result.predicted_origin,
            "origin_correct": result.predicted_origin == row["origin"],
        }

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(classify_one, row): row for row in dataset}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as e:
                log(f"Error: {e}")

    # Calculate metrics
    n = len(results)
    rel_correct = sum(1 for r in results if r["relation_correct"])
    orig_correct = sum(1 for r in results if r["origin_correct"])
    both_correct = sum(
        1 for r in results if r["relation_correct"] and r["origin_correct"]
    )

    return {
        "config": config_name,
        "n": n,
        "relation_acc": rel_correct / n if n else 0,
        "origin_acc": orig_correct / n if n else 0,
        "joint_acc": both_correct / n if n else 0,
        "rel_correct": rel_correct,
        "orig_correct": orig_correct,
        "both_correct": both_correct,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="gpt-4o-mini")
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--configs", help="Comma-separated config names (default: all)")
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Load data
    log("Loading dataset and few-shot pool...")
    dataset = load_dataset()
    few_shot_pool = load_few_shot_pool()
    few_shot_ids = get_few_shot_cve_ids()

    # Exclude few-shot examples
    dataset = [r for r in dataset if r["cve_id"] not in few_shot_ids]
    log(f"Dataset: {len(dataset)} CVEs (after excluding {len(few_shot_ids)} few-shot)")

    # Get configs to run
    if args.configs:
        config_names = [c.strip() for c in args.configs.split(",")]
    else:
        config_names = list_configs()

    log(f"Running {len(config_names)} configurations...")

    all_results = []
    for i, config_name in enumerate(config_names):
        log(f"[{i + 1}/{len(config_names)}] {config_name}...")
        result = run_config(
            config_name, dataset, few_shot_pool, args.model, args.seed, args.workers
        )
        all_results.append(result)
        log(
            f"  -> Rel: {result['relation_acc']:.1%}, Orig: {result['origin_acc']:.1%}, Joint: {result['joint_acc']:.1%}"
        )

    # Save results
    output_file = (
        OUTPUT_DIR
        / f"all_configs_{args.model}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "config",
                "n",
                "relation_acc",
                "origin_acc",
                "joint_acc",
                "rel_correct",
                "orig_correct",
                "both_correct",
            ],
        )
        writer.writeheader()
        writer.writerows(all_results)

    log(f"\nResults saved to: {output_file}")

    # Print summary table
    print(f"\n{'Config':<30} {'Rel':>7} {'Orig':>7} {'Joint':>7}")
    print("-" * 55)
    for r in sorted(all_results, key=lambda x: -x["joint_acc"]):
        print(
            f"{r['config']:<30} {r['relation_acc']:>6.1%} {r['origin_acc']:>6.1%} {r['joint_acc']:>6.1%}"
        )


if __name__ == "__main__":
    main()
