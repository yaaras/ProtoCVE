#!/usr/bin/env python3
"""
Pass 2: Protocol Classification (using paper's methodology)

Uses the same few-shot + CoT approach as the paper evaluation.
Reads discovered protocols from Pass 1, classifies each.

Usage:
    uv run pass2_classify_v2.py [--limit N] [--config CONFIG]
"""

import argparse
import csv
import json
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# Add parent directories to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))  # ProtoCVE
sys.path.insert(0, str(Path(__file__).parent.parent.parent))  # cvep

from data_utils import load_few_shot_pool, sample_few_shot_examples
from prompts import CONFIG_BY_NAME, get_config
from llm_classifier import LLMClassifier

DEFAULT_OUTPUT_DIR = Path(__file__).parent.parent / "output"
DEFAULT_CONFIG = "3-shot-cot-vendor-same"

FIELDNAMES = [
    "cve_id",
    "protocol",
    "relationship",
    "origin",
    "reasoning",
    "description",
    "vendor",
    "product",
    "model",
    "config",
]


def log(msg: str):
    from datetime import datetime

    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}")


def load_pass1_results(pass1_file: Path) -> list[dict]:
    """Load Pass 1 detection results."""
    if not pass1_file.exists():
        return []

    results = []
    with open(pass1_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            protocols = json.loads(row.get("protocols", "[]"))
            if protocols:
                results.append(
                    {
                        "cve_id": row["cve_id"],
                        "description": row["description"],
                        "vendor": row.get("vendor", ""),
                        "product": row.get("product", ""),
                        "protocols": protocols,
                    }
                )
    return results


def load_checkpoint(checkpoint_file: Path) -> set[tuple[str, str]]:
    """Load already-classified (cve_id, protocol) pairs."""
    if not checkpoint_file.exists():
        return set()

    processed = set()
    with open(checkpoint_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            processed.add((row["cve_id"], row["protocol"]))
    return processed


def append_result(filepath: Path, row: dict):
    """Append a result row to CSV."""
    file_exists = filepath.exists()
    with open(filepath, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description="Pass 2: Protocol Classification")
    parser.add_argument("--limit", type=int, help="Limit classifications")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="Prompt config name")
    parser.add_argument("--workers", type=int, default=5, help="Concurrent workers")
    parser.add_argument(
        "--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Output directory"
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    pass1_file = output_dir / "pass1_discovery.csv"
    checkpoint_file = output_dir / "pass2_classification.csv"

    # Load prompt config
    if args.config not in CONFIG_BY_NAME:
        log(f"Unknown config: {args.config}. Available: {list(CONFIG_BY_NAME.keys())}")
        sys.exit(1)
    config = get_config(args.config)
    log(f"Using config: {args.config} ({config.shot_count}-shot, CoT={config.use_cot})")

    # Load few-shot pool
    few_shot_pool = load_few_shot_pool()
    log(f"Loaded {len(few_shot_pool)} few-shot examples")

    # Load Pass 1 results
    pass1_results = load_pass1_results(pass1_file)
    log(f"Loaded {len(pass1_results)} CVEs with protocols from Pass 1")

    if not pass1_results:
        log("No Pass 1 results. Run pass1_detect.py first.")
        sys.exit(1)

    # Load checkpoint
    processed = load_checkpoint(checkpoint_file)
    log(f"Checkpoint: {len(processed)} already classified")

    # Build classification queue
    to_classify = []
    for cve in pass1_results:
        for protocol in cve["protocols"]:
            if (cve["cve_id"], protocol) not in processed:
                to_classify.append(
                    {
                        "cve_id": cve["cve_id"],
                        "description": cve["description"],
                        "vendor": cve["vendor"],
                        "product": cve["product"],
                        "protocol": protocol,
                    }
                )

    if args.limit:
        to_classify = to_classify[: args.limit]

    log(f"Classifications to perform: {len(to_classify)}")
    if not to_classify:
        log("Nothing to classify")
        return

    # Initialize classifier
    classifier = LLMClassifier(model=args.model, request_delay=0.1)
    log(f"Model: {args.model}, Workers: {args.workers}")

    # Process
    completed = 0
    stats = {"Related": 0, "Dependent": 0, "Unrelated": 0}

    def classify_one(item: dict) -> dict:
        # Sample few-shot examples for this protocol
        examples = sample_few_shot_examples(
            few_shot_pool,
            n_per_class=config.shot_count,
            seed=args.seed,
            protocol=item["protocol"],
            example_source=config.example_source,
        )

        result = classifier.classify(
            cve_id=item["cve_id"],
            description=item["description"],
            protocol=item["protocol"],
            config=config,
            few_shot_examples=examples,
            vendor=item["vendor"],
            software=item["product"],
        )

        return {
            "cve_id": item["cve_id"],
            "protocol": item["protocol"],
            "relationship": result.predicted_relation,
            "origin": result.predicted_origin,
            "reasoning": result.reasoning or "",
            "description": item["description"][:300],
            "vendor": item["vendor"],
            "product": item["product"],
            "model": args.model,
            "config": args.config,
        }

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(classify_one, item): item for item in to_classify}

        for future in as_completed(futures):
            try:
                result = future.result()
                append_result(checkpoint_file, result)

                rel = result["relationship"]
                if rel in stats:
                    stats[rel] += 1

                completed += 1
                if completed % 50 == 0:
                    log(
                        f"Progress: {completed}/{len(to_classify)} | "
                        f"R:{stats['Related']} D:{stats['Dependent']} U:{stats['Unrelated']}"
                    )

            except Exception as e:
                item = futures[future]
                log(f"Failed: {item['cve_id']}/{item['protocol']}: {e}")

    log(f"Complete: {completed} classifications")
    log(
        f"Related: {stats['Related']}, Dependent: {stats['Dependent']}, Unrelated: {stats['Unrelated']}"
    )
    log(f"Results: {checkpoint_file}")


if __name__ == "__main__":
    main()
