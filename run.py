#!/usr/bin/env python3
"""
ProtoCVE - Protocol CVE enrichment CLI.

Usage:
    uv run run.py classify --cve "CVE-2023-44487" --description "HTTP/2 Rapid Reset attack"
    uv run run.py evaluate --best-config
    uv run run.py evaluate --config 3-shot-cot-cpe-same
"""

import argparse
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / "src"))

from openai import OpenAI
from prompts import get_config, list_configs
from prompts.templates import (
    SYSTEM_PROMPT_DISCOVERY,
    USER_PROMPT_DISCOVERY,
)
from data_utils import (
    load_few_shot_pool,
    sample_few_shot_examples,
    get_few_shot_cve_ids,
)
from llm_classifier import LLMClassifier
from utils import log

# Paper's best configuration
BEST_CONFIG = "3-shot-cot-cpe-same"
PAPER_SEED = 42
DATASET_PATH = Path(__file__).parent / "data" / "cve_protocol_dataset_paper.csv"


def classify_cve(
    cve_id: str,
    description: str,
    vendor: str = "",
    product: str = "",
    model: str = "gpt-4o-mini",
    config_name: str = BEST_CONFIG,
) -> dict:
    """Classify a single CVE."""
    import json

    client = OpenAI()
    config = get_config(config_name)
    few_shot_pool = load_few_shot_pool()
    classifier = LLMClassifier(model=model)

    # Pass 1: Protocol Detection
    log(f"Pass 1: Detecting protocols for {cve_id}...")
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
            {
                "role": "user",
                "content": USER_PROMPT_DISCOVERY.format(
                    cve_id=cve_id, description=description
                ),
            },
        ],
        temperature=0,
        max_tokens=256,
    )
    content = response.choices[0].message.content.strip()
    if content.startswith("```"):
        content = content.split("```")[1]
        if content.startswith("json"):
            content = content[4:]
        content = content.strip()

    protocols = json.loads(content).get("protocols", [])
    protocols = [p.strip().upper() for p in protocols if p]
    log(f"  Detected protocols: {protocols}")

    if not protocols:
        return {"cve_id": cve_id, "protocols": [], "classifications": []}

    # Pass 2: Classification for each protocol
    log(f"Pass 2: Classifying with {config_name}...")
    classifications = []
    for protocol in protocols:
        examples = sample_few_shot_examples(
            few_shot_pool,
            n_per_class=config.shot_count,
            seed=PAPER_SEED,
            protocol=protocol,
            example_source=config.example_source,
        )
        result = classifier.classify(
            cve_id=cve_id,
            description=description,
            protocol=protocol,
            config=config,
            few_shot_examples=examples,
            vendor=vendor,
            software=product,
        )
        classifications.append(
            {
                "protocol": protocol,
                "relationship": result.predicted_relation,
                "origin": result.predicted_origin,
                "protocol_vector": f"PV:1.0/{protocol}:{'DR' if 'Related' in result.predicted_relation else 'DP'}.{'IM' if result.predicted_origin == 'Implementation' else 'LG'}",
            }
        )
        log(f"  {protocol}: {result.predicted_relation}, {result.predicted_origin}")

    return {
        "cve_id": cve_id,
        "protocols": protocols,
        "classifications": classifications,
    }


def run_evaluation(
    config_name: str, model: str, exclude_fewshot: bool, limit: int = None
):
    """Run evaluation on annotated dataset."""
    import csv
    from concurrent.futures import ThreadPoolExecutor, as_completed

    client = OpenAI()
    config = get_config(config_name)
    few_shot_pool = load_few_shot_pool()
    classifier = LLMClassifier(model=model)

    log(
        f"Config: {config_name} ({config.shot_count}-shot, CoT={config.use_cot}, CPE={config.include_cpe})"
    )
    log(f"Model: {model}, Seed: {PAPER_SEED}")

    # Load dataset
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

    # Exclude few-shot examples from evaluation
    if exclude_fewshot:
        few_shot_ids = get_few_shot_cve_ids()
        original = len(rows)
        rows = [r for r in rows if r["cve_id"] not in few_shot_ids]
        log(f"Excluded {original - len(rows)} few-shot examples, {len(rows)} test CVEs")

    if limit:
        rows = rows[:limit]

    log(f"Evaluating on {len(rows)} CVEs...")

    # Pass 2 evaluation
    correct_relation = 0
    correct_origin = 0
    correct_both = 0

    def normalize_relation(r):
        if r in ["Directly Related", "Related"]:
            return "Directly Related"
        return r

    def classify_one(row):
        examples = sample_few_shot_examples(
            few_shot_pool,
            n_per_class=config.shot_count,
            seed=PAPER_SEED,
            protocol=row["protocol"],
            example_source=config.example_source,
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
        return row, result

    results = []
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = {executor.submit(classify_one, row): row for row in rows}
        for i, future in enumerate(as_completed(futures)):
            row, result = future.result()
            results.append((row, result))
            if (i + 1) % 50 == 0:
                log(f"Progress: {i + 1}/{len(rows)}")

    for row, result in results:
        pred_rel = normalize_relation(result.predicted_relation)
        gt_rel = normalize_relation(row["relation"])

        rel_correct = pred_rel == gt_rel
        ori_correct = result.predicted_origin == row["origin"]

        if rel_correct:
            correct_relation += 1
        if ori_correct:
            correct_origin += 1
        if rel_correct and ori_correct:
            correct_both += 1

    n = len(rows)
    log(f"\n=== Results ({config_name}) ===")
    log(
        f"Relation accuracy: {correct_relation}/{n} ({100 * correct_relation / n:.1f}%)"
    )
    log(f"Origin accuracy:   {correct_origin}/{n} ({100 * correct_origin / n:.1f}%)")
    log(f"Joint accuracy:    {correct_both}/{n} ({100 * correct_both / n:.1f}%)")


def main():
    parser = argparse.ArgumentParser(description="ProtoCVE - Protocol CVE Enrichment")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Classify command
    classify_parser = subparsers.add_parser("classify", help="Classify a single CVE")
    classify_parser.add_argument("--cve", required=True, help="CVE ID")
    classify_parser.add_argument("--description", required=True, help="CVE description")
    classify_parser.add_argument("--vendor", default="", help="Vendor name")
    classify_parser.add_argument("--product", default="", help="Product name")
    classify_parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    classify_parser.add_argument(
        "--best-config", action="store_true", help="Use paper's best config"
    )
    classify_parser.add_argument("--config", default=BEST_CONFIG, help="Config name")

    # Evaluate command
    eval_parser = subparsers.add_parser(
        "evaluate", help="Evaluate on annotated dataset"
    )
    eval_parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    eval_parser.add_argument(
        "--best-config", action="store_true", help="Use paper's best config"
    )
    eval_parser.add_argument("--config", default=BEST_CONFIG, help="Config name")
    eval_parser.add_argument("--limit", type=int, help="Limit CVEs to evaluate")
    eval_parser.add_argument(
        "--include-fewshot",
        action="store_true",
        help="Include few-shot examples in eval",
    )

    # List configs
    list_parser = subparsers.add_parser("list-configs", help="List available configs")

    args = parser.parse_args()

    if args.command == "classify":
        config = BEST_CONFIG if args.best_config else args.config
        result = classify_cve(
            args.cve, args.description, args.vendor, args.product, args.model, config
        )
        print("\n=== Protocol Vector ===")
        for c in result["classifications"]:
            print(f"  {c['protocol_vector']}")

    elif args.command == "evaluate":
        config = BEST_CONFIG if args.best_config else args.config
        run_evaluation(config, args.model, not args.include_fewshot, args.limit)

    elif args.command == "list-configs":
        print("Available configurations:")
        for name in list_configs():
            print(f"  {name}")
        print(f"\nBest config (paper): {BEST_CONFIG}")


if __name__ == "__main__":
    main()
