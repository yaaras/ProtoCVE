#!/usr/bin/env python3
"""
Evaluate the two-pass pipeline on the annotated dataset.

Compares:
- Pass 1: Detected protocols vs ground truth Protocol column
- Pass 2: Predicted relationship/origin vs ground truth Relation/Origin

Uses the same few-shot + CoT methodology as the paper.

Usage:
    python eval_annotated.py [--limit N] [--model MODEL] [--config CONFIG]
"""

import argparse
import csv
import json
import sys
from pathlib import Path
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

# Add parent directories to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))  # ProtoCVE
sys.path.insert(0, str(Path(__file__).parent.parent.parent))  # cvep

from openai import OpenAI

from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY
from data_utils import (
    load_few_shot_pool,
    sample_few_shot_examples,
    get_few_shot_cve_ids,
)
from prompts import CONFIG_BY_NAME, get_config
from llm_classifier import LLMClassifier
from utils import log

DATASET_PATH = Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
DEFAULT_OUTPUT_DIR = Path(__file__).parent / "output"
DEFAULT_CONFIG = "3-shot-cot-cpe-same"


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


def discover_protocols(
    client: OpenAI, cve_id: str, description: str, model: str
) -> list[str]:
    """Pass 1: Discover protocols."""
    try:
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
        result = json.loads(content)
        return [p.strip().upper() for p in result.get("protocols", []) if p]
    except Exception as e:
        log(f"Error discovering {cve_id}: {e}")
        return []


def normalize_relation(rel: str) -> str:
    """Normalize relation labels for comparison."""
    rel = rel.strip()
    if rel in ["Directly Related", "Related"]:
        return "Directly Related"
    return rel


def main():
    parser = argparse.ArgumentParser(description="Evaluate on annotated dataset")
    parser.add_argument("--limit", type=int, help="Limit CVEs to process")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="Prompt config name")
    parser.add_argument("--workers", type=int, default=5, help="Concurrent workers")
    parser.add_argument(
        "--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Output directory"
    )
    parser.add_argument(
        "--seed", type=int, default=42, help="Random seed for few-shot sampling"
    )
    parser.add_argument(
        "--skip-pass1", action="store_true", help="Skip Pass 1 (protocol detection)"
    )
    parser.add_argument(
        "--exclude-fewshot",
        action="store_true",
        help="Exclude few-shot examples from evaluation",
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load prompt config
    if args.config not in CONFIG_BY_NAME:
        log(f"Unknown config: {args.config}. Available: {list(CONFIG_BY_NAME.keys())}")
        sys.exit(1)
    config = get_config(args.config)
    log(
        f"Using config: {args.config} ({config.shot_count}-shot, CoT={config.use_cot}, CPE={config.include_cpe})"
    )

    # Load few-shot pool
    few_shot_pool = load_few_shot_pool()
    log(f"Loaded {len(few_shot_pool)} few-shot examples")

    # Load dataset
    dataset = load_annotated_dataset()

    # Exclude few-shot examples if requested
    if args.exclude_fewshot:
        few_shot_cve_ids = get_few_shot_cve_ids()
        original_count = len(dataset)
        dataset = [r for r in dataset if r["cve_id"] not in few_shot_cve_ids]
        log(f"Excluded {original_count - len(dataset)} few-shot examples")

    if args.limit:
        dataset = dataset[: args.limit]
    log(f"Loaded {len(dataset)} CVEs from annotated dataset")

    client = OpenAI()

    # Pass 1: Protocol Detection
    if not args.skip_pass1:
        log("Running Pass 1: Protocol Detection...")
        pass1_results = []

        def normalize_protocol_name(p):
            """Normalize protocol names for matching."""
            p = p.upper().strip()
            # SSL/TLS variants -> SSL
            if p in ("TLS", "SSL/TLS", "TLS/SSL", "HTTPS"):
                return "SSL"
            # HTTP/2 variants
            if p in ("HTTP2", "HTTP/2"):
                return "HTTP/2"
            # DHCP variants
            if p in ("DHCPV6", "DHCP6"):
                return "DHCP"
            # DNS variants
            if p in ("MDNS", "DNSSEC"):
                return "DNS"
            return p.replace("/", "")

        def run_pass1(row):
            protocols = discover_protocols(
                client, row["cve_id"], row["description"], args.model
            )
            gt_protocol = row["protocol"]
            gt_norm = normalize_protocol_name(gt_protocol)
            discovered_norm = {normalize_protocol_name(p) for p in protocols}
            # Check if ground truth found
            # Empty GT is always a miss
            if not gt_protocol:
                gt_found = False
            else:
                gt_found = (
                    gt_norm in discovered_norm
                    or
                    # HTTP/2 also matches if HTTP found
                    (gt_norm == "HTTP/2" and "HTTP" in discovered_norm)
                )
            return {
                "cve_id": row["cve_id"],
                "ground_truth_protocol": gt_protocol,
                "discovered_protocols": protocols,
                "gt_found": gt_found,
            }

        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {executor.submit(run_pass1, row): row for row in dataset}
            for future in as_completed(futures):
                result = future.result()
                pass1_results.append(result)
                if len(pass1_results) % 50 == 0:
                    log(f"Pass 1 progress: {len(pass1_results)}/{len(dataset)}")

        # Pass 1 metrics
        gt_found_count = sum(1 for r in pass1_results if r["gt_found"])
        log("\nPass 1 Results:")
        log(
            f"  Ground truth protocol found: {gt_found_count}/{len(pass1_results)} ({100 * gt_found_count / len(pass1_results):.1f}%)"
        )

        # Count discovered protocols
        all_discovered = Counter()
        for r in pass1_results:
            for p in r["discovered_protocols"]:
                all_discovered[p] += 1
        log(f"  Top discovered protocols: {all_discovered.most_common(10)}")

        # Save Pass 1 results
        with open(output_dir / "pass1_eval.csv", "w", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "cve_id",
                    "ground_truth_protocol",
                    "discovered_protocols",
                    "gt_found",
                ],
            )
            writer.writeheader()
            for r in pass1_results:
                writer.writerow(
                    {
                        "cve_id": r["cve_id"],
                        "ground_truth_protocol": r["ground_truth_protocol"],
                        "discovered_protocols": json.dumps(r["discovered_protocols"]),
                        "gt_found": r["gt_found"],
                    }
                )

    # Pass 2: Classification using LLMClassifier with few-shot examples
    log(f"\nRunning Pass 2: Classification ({args.config})...")

    # Initialize classifier
    classifier = LLMClassifier(model=args.model, request_delay=0.1)

    pass2_results = []

    def run_pass2(row):
        # Sample few-shot examples for this protocol
        examples = sample_few_shot_examples(
            few_shot_pool,
            n_per_class=config.shot_count,
            seed=args.seed,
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
        futures = {executor.submit(run_pass2, row): row for row in dataset}
        for future in as_completed(futures):
            try:
                result = future.result()
                pass2_results.append(result)
                if len(pass2_results) % 50 == 0:
                    log(f"Pass 2 progress: {len(pass2_results)}/{len(dataset)}")
            except Exception as e:
                row = futures[future]
                log(f"Error classifying {row['cve_id']}: {e}")

    # Pass 2 metrics
    rel_correct = sum(1 for r in pass2_results if r["relation_correct"])
    orig_correct = sum(1 for r in pass2_results if r["origin_correct"])
    both_correct = sum(
        1 for r in pass2_results if r["relation_correct"] and r["origin_correct"]
    )

    log(f"\nPass 2 Results ({args.config}):")
    log(
        f"  Relation accuracy: {rel_correct}/{len(pass2_results)} ({100 * rel_correct / len(pass2_results):.1f}%)"
    )
    log(
        f"  Origin accuracy:   {orig_correct}/{len(pass2_results)} ({100 * orig_correct / len(pass2_results):.1f}%)"
    )
    log(
        f"  Both correct:      {both_correct}/{len(pass2_results)} ({100 * both_correct / len(pass2_results):.1f}%)"
    )

    # Confusion matrix for relation
    rel_confusion = defaultdict(Counter)
    for r in pass2_results:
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

    # Origin confusion matrix
    orig_confusion = defaultdict(Counter)
    for r in pass2_results:
        orig_confusion[r["gt_origin"]][r["pred_origin"]] += 1

    log("\nOrigin confusion matrix:")
    log(f"  {'GT \\ Pred':<15} {'Implementation':>15} {'Logic':>10}")
    for gt in ["Implementation", "Logic"]:
        row = orig_confusion[gt]
        log(f"  {gt:<15} {row.get('Implementation', 0):>15} {row.get('Logic', 0):>10}")

    # Save Pass 2 results
    with open(output_dir / "pass2_eval.csv", "w", newline="") as f:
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
        writer.writerows(pass2_results)

    log(f"\nResults saved to {output_dir}/")


if __name__ == "__main__":
    main()
