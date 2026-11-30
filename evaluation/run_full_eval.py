#!/usr/bin/env python3
"""Run all configurations across all models and save results for paper."""

import csv
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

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

MODELS = ["gpt-4o-mini", "gpt-4o", "o3-mini"]

# Key configurations to test (subset for faster runs)
KEY_CONFIGS = [
    "0-shot-regular",
    "0-shot-cot",
    "0-shot-cpe",
    "0-shot-cot-cpe",
    "1-shot-cot-cpe-same",
    "1-shot-cot-cpe-diff",
    "2-shot-cot-cpe-same",
    "2-shot-cot-cpe-diff",
    "3-shot-cot-cpe-same",
    "3-shot-cot-cpe-diff",
]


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
        "model": model,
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
    parser.add_argument(
        "--models", default=",".join(MODELS), help="Comma-separated models"
    )
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--configs", help="Comma-separated config names (default: key configs)"
    )
    parser.add_argument(
        "--all-configs", action="store_true", help="Run all configurations"
    )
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

    # Get configs and models to run
    models = [m.strip() for m in args.models.split(",")]

    if args.configs:
        config_names = [c.strip() for c in args.configs.split(",")]
    elif args.all_configs:
        config_names = list_configs()
    else:
        config_names = KEY_CONFIGS

    total_runs = len(models) * len(config_names)
    log(
        f"Running {len(config_names)} configurations x {len(models)} models = {total_runs} total runs"
    )

    all_results = []
    run_num = 0

    # Create output file with header upfront
    output_file = (
        OUTPUT_DIR / f"full_eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    fieldnames = [
        "model",
        "config",
        "n",
        "relation_acc",
        "origin_acc",
        "joint_acc",
        "rel_correct",
        "orig_correct",
        "both_correct",
    ]
    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

    for model in models:
        log(f"\n=== Model: {model} ===")
        for config_name in config_names:
            run_num += 1
            log(f"[{run_num}/{total_runs}] {model} / {config_name}...")
            try:
                result = run_config(
                    config_name, dataset, few_shot_pool, model, args.seed, args.workers
                )
                all_results.append(result)
                log(
                    f"  -> Rel: {result['relation_acc']:.1%}, Orig: {result['origin_acc']:.1%}, Joint: {result['joint_acc']:.1%}"
                )
                # Write result immediately
                with open(output_file, "a", newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writerow(result)
            except Exception as e:
                log(f"  -> ERROR: {e}")

    log(f"\nResults saved to: {output_file}")

    # Print summary table by model
    print(f"\n{'Model':<15} {'Config':<25} {'Rel':>7} {'Orig':>7} {'Joint':>7}")
    print("-" * 65)
    for r in sorted(all_results, key=lambda x: (-x["joint_acc"], x["model"])):
        print(
            f"{r['model']:<15} {r['config']:<25} {r['relation_acc']:>6.1%} {r['origin_acc']:>6.1%} {r['joint_acc']:>6.1%}"
        )

    # Best config per model
    print("\n=== Best Config Per Model ===")
    for model in models:
        model_results = [r for r in all_results if r["model"] == model]
        if model_results:
            best = max(model_results, key=lambda x: x["joint_acc"])
            print(f"{model}: {best['config']} (Joint: {best['joint_acc']:.1%})")


if __name__ == "__main__":
    main()
