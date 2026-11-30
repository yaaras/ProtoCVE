#!/usr/bin/env python3
"""
Run ProtoCVE two-pass pipeline on the full CVE corpus.

Pass 1: Protocol detection (zero-shot) - identifies protocols for each CVE
Pass 2: Classification (3-shot CoT+CPE cross-protocol) - classifies relation/origin

Saves:
- input/all_cves.csv: All CVEs with descriptions and CPE metadata
- output/pass1_checkpoint.csv: Pass 1 results (incremental)
- output/pass2_checkpoint.csv: Pass 2 results (incremental)

Usage:
    python run_full_corpus.py                    # Full run
    python run_full_corpus.py --pass1-only       # Only Pass 1
    python run_full_corpus.py --pass2-only       # Only Pass 2 (requires Pass 1 done)
    python run_full_corpus.py --limit 1000       # Test with first 1000 CVEs
"""

import argparse
import csv
import json
import sys
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Add paths for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent))  # cvep
sys.path.insert(0, str(Path(__file__).parent.parent))  # ProtoCVE
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))  # ProtoCVE/src (prompts, data_utils, ...)

from openai import OpenAI
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY
from prompts import get_config
from data_utils import load_few_shot_pool, sample_few_shot_examples
from llm_classifier import LLMClassifier
from utils import log

# Paths
CVELIST_DIR = Path(__file__).parent.parent.parent / "cvelistV5" / "cves"
OUTPUT_DIR = Path(__file__).parent.parent / "output"
INPUT_DIR = OUTPUT_DIR / "input"
PASS1_DIR = OUTPUT_DIR / "pass1"
PASS2_DIR = OUTPUT_DIR / "pass2"

# Config
MODEL = "gpt-4o-mini"
PASS2_CONFIG = "3-shot-cot-cpe-diff"


def extract_cve_data(cve_json: dict) -> dict | None:
    """Extract CVE ID, description, and CPE metadata from CVE JSON."""
    try:
        cve_id = cve_json.get("cveMetadata", {}).get("cveId", "")
        if not cve_id:
            return None

        cna = cve_json.get("containers", {}).get("cna", {})

        # Get English description
        description = ""
        for desc in cna.get("descriptions", []):
            if desc.get("lang", "").startswith("en"):
                description = desc.get("value", "")
                break
        if not description:
            return None

        # Get vendor/product (CPE data)
        vendor = ""
        product = ""
        affected = cna.get("affected", [])
        if affected:
            vendor = affected[0].get("vendor", "")
            product = affected[0].get("product", "")

        # Get severity
        severity = ""
        cvss_score = None
        for m in cna.get("metrics", []):
            for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
                if key in m:
                    cvss = m[key]
                    severity = cvss.get("baseSeverity", "").upper()
                    cvss_score = cvss.get("baseScore")
                    break
            if severity:
                break

        # Get CWE
        cwe_id = ""
        for pt in cna.get("problemTypes", []):
            for d in pt.get("descriptions", []):
                cwe = d.get("cweId", "")
                if cwe:
                    cwe_id = cwe
                    break
            if cwe_id:
                break

        return {
            "cve_id": cve_id,
            "description": description,
            "vendor": vendor,
            "product": product,
            "severity": severity,
            "cvss_score": cvss_score,
            "cwe_id": cwe_id,
        }
    except Exception:
        return None


def load_all_cves(limit: int | None = None) -> list[dict]:
    """Load all CVEs from cvelistV5."""
    cves = []
    count = 0
    files_checked = 0

    for year_dir in sorted(CVELIST_DIR.iterdir()):
        if not year_dir.is_dir() or year_dir.name.startswith("."):
            continue

        for bucket_dir in sorted(year_dir.iterdir()):
            if not bucket_dir.is_dir():
                continue

            for cve_file in sorted(bucket_dir.glob("CVE-*.json")):
                files_checked += 1
                if files_checked % 10000 == 0:
                    log(
                        f"  Checked {files_checked} files, found {len(cves)} valid CVEs..."
                    )

                try:
                    cve_json = json.loads(cve_file.read_text())
                    data = extract_cve_data(cve_json)
                    if data:
                        cves.append(data)
                        count += 1
                        if limit and count >= limit:
                            return cves
                except Exception:
                    continue

    return cves


def save_input_csv(cves: list[dict], path: Path):
    """Save all CVEs to input CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "cve_id",
                "description",
                "vendor",
                "product",
                "severity",
                "cvss_score",
                "cwe_id",
            ],
        )
        writer.writeheader()
        writer.writerows(cves)
    log(f"Saved {len(cves)} CVEs to {path}")


def load_checkpoint(path: Path, key_field: str = "cve_id") -> dict:
    """Load existing checkpoint as {key: row}."""
    if not path.exists():
        return {}
    results = {}
    with open(path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if key_field == "cve_id|protocol":
                key = f"{row['cve_id']}|{row['protocol']}"
            else:
                key = row[key_field]
            results[key] = row
    return results


def save_checkpoint(results: list[dict], path: Path, fieldnames: list[str]):
    """Save results to checkpoint CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)


def run_pass1(
    cves: list[dict], checkpoint_path: Path, workers: int = 10, save_interval: int = 500
) -> list[dict]:
    """Run Pass 1: Protocol detection on all CVEs."""
    log(f"\n{'=' * 60}")
    log("PASS 1: Protocol Detection")
    log(f"{'=' * 60}")

    client = OpenAI()
    existing = load_checkpoint(checkpoint_path)
    log(f"Checkpoint: {len(existing)} already processed")

    # Filter to unprocessed
    to_process = [c for c in cves if c["cve_id"] not in existing]
    log(f"Remaining: {len(to_process)} CVEs")

    if not to_process:
        log("Nothing to process!")
        return list(existing.values())

    results = list(existing.values())
    results_lock = threading.Lock()
    processed = 0
    errors = 0

    fieldnames = ["cve_id", "protocols", "success", "error"]

    def discover_one(cve: dict) -> dict:
        try:
            response = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
                    {
                        "role": "user",
                        "content": USER_PROMPT_DISCOVERY.format(
                            cve_id=cve["cve_id"], description=cve["description"]
                        ),
                    },
                ],
                temperature=0,
                max_tokens=256,
            )
            content = response.choices[0].message.content.strip()

            # Parse JSON response
            if content.startswith("```"):
                content = content.split("```")[1]
                if content.startswith("json"):
                    content = content[4:]
                content = content.strip()

            data = json.loads(content)
            protocols = [p.strip().upper() for p in data.get("protocols", []) if p]

            return {
                "cve_id": cve["cve_id"],
                "protocols": json.dumps(protocols),
                "success": True,
                "error": "",
            }
        except Exception as e:
            return {
                "cve_id": cve["cve_id"],
                "protocols": "[]",
                "success": False,
                "error": str(e)[:100],
            }

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(discover_one, cve): cve for cve in to_process}

        for future in as_completed(futures):
            result = future.result()
            with results_lock:
                results.append(result)
                processed += 1
                if not result["success"]:
                    errors += 1

                if processed % 100 == 0:
                    protocols = json.loads(result["protocols"])
                    log(
                        f"  [{len(results)}/{len(cves)}] {result['cve_id']} -> {protocols}"
                    )

                if processed % save_interval == 0:
                    save_checkpoint(results, checkpoint_path, fieldnames)
                    log(f"  -- checkpoint saved ({len(results)} results) --")

    # Final save
    save_checkpoint(results, checkpoint_path, fieldnames)
    log(f"\nPass 1 complete: {processed} processed, {errors} errors")
    log(f"Results saved to {checkpoint_path}")

    return results


def run_pass2(
    cves: list[dict],
    pass1_results: list[dict],
    checkpoint_path: Path,
    workers: int = 10,
    save_interval: int = 100,
) -> list[dict]:
    """Run Pass 2: Classification on protocol-related CVEs."""
    log(f"\n{'=' * 60}")
    log("PASS 2: Classification (3-shot CoT+CPE cross-protocol)")
    log(f"{'=' * 60}")

    # Build CVE lookup
    cve_lookup = {c["cve_id"]: c for c in cves}

    # Filter to CVEs with protocols
    protocol_cves = []
    for r in pass1_results:
        protocols = json.loads(r.get("protocols", "[]"))
        if protocols and r["cve_id"] in cve_lookup:
            cve = cve_lookup[r["cve_id"]]
            for proto in protocols:
                protocol_cves.append(
                    {
                        **cve,
                        "protocol": proto,
                    }
                )

    log(f"CVEs with protocols: {len(protocol_cves)}")

    existing = load_checkpoint(checkpoint_path, key_field="cve_id|protocol")
    # Keep only checkpoint rows whose (CVE, protocol) unit is still produced by the
    # current Pass 1 (a re-seeded checkpoint from an older Pass-1 prompt may hold
    # units, e.g. TCP, that no longer exist).
    current_keys = {f"{c['cve_id']}|{c['protocol']}" for c in protocol_cves}
    stale = len(existing)
    existing = {k: v for k, v in existing.items() if k in current_keys}
    stale -= len(existing)
    log(f"Checkpoint: {len(existing)} reusable, {stale} stale units dropped")

    # Filter to unprocessed
    to_process = [
        c for c in protocol_cves if f"{c['cve_id']}|{c['protocol']}" not in existing
    ]
    log(f"Remaining: {len(to_process)} CVE-protocol pairs")

    if not to_process:
        log("Nothing to process!")
        return list(existing.values())

    # Setup classifier
    config = get_config(PASS2_CONFIG)
    classifier = LLMClassifier(model=MODEL, request_delay=0.05)
    few_shot_pool = load_few_shot_pool()
    log(f"Config: {PASS2_CONFIG}")
    log(f"Few-shot pool: {len(few_shot_pool)} examples")

    results = list(existing.values())
    results_lock = threading.Lock()
    processed = 0
    errors = 0

    fieldnames = [
        "cve_id",
        "protocol",
        "predicted_relation",
        "predicted_origin",
        "predicted_protocols",
        "reasoning",
        "vendor",
        "product",
        "severity",
        "cvss_score",
        "cwe_id",
        "success",
        "error",
    ]

    def classify_one(cve: dict) -> dict:
        try:
            examples = sample_few_shot_examples(
                few_shot_pool,
                n_per_class=config.shot_count,
                seed=42,
                protocol=cve["protocol"],
                example_source=config.example_source,
            )

            result = classifier.classify(
                cve_id=cve["cve_id"],
                description=cve["description"],
                protocol=cve["protocol"],
                config=config,
                few_shot_examples=examples,
                vendor=cve["vendor"],
                software=cve["product"],
            )

            return {
                "cve_id": cve["cve_id"],
                "protocol": cve["protocol"],
                "predicted_relation": result.predicted_relation,
                "predicted_origin": result.predicted_origin,
                "predicted_protocols": json.dumps(result.predicted_protocols),
                "reasoning": result.reasoning or "",
                "vendor": cve["vendor"],
                "product": cve["product"],
                "severity": cve["severity"],
                "cvss_score": cve["cvss_score"],
                "cwe_id": cve["cwe_id"],
                "success": result.success,
                "error": "",
            }
        except Exception as e:
            return {
                "cve_id": cve["cve_id"],
                "protocol": cve["protocol"],
                "predicted_relation": "",
                "predicted_origin": "",
                "predicted_protocols": "[]",
                "reasoning": "",
                "vendor": cve["vendor"],
                "product": cve["product"],
                "severity": cve["severity"],
                "cvss_score": cve["cvss_score"],
                "cwe_id": cve["cwe_id"],
                "success": False,
                "error": str(e)[:100],
            }

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(classify_one, cve): cve for cve in to_process}

        for future in as_completed(futures):
            result = future.result()
            with results_lock:
                results.append(result)
                processed += 1
                if not result["success"]:
                    errors += 1

                if processed % 50 == 0:
                    log(
                        f"  [{len(results)}/{len(protocol_cves)}] {result['cve_id']} ({result['protocol']}) "
                        f"-> {result['predicted_relation']}/{result['predicted_origin']}"
                    )

                if processed % save_interval == 0:
                    save_checkpoint(results, checkpoint_path, fieldnames)
                    log(f"  -- checkpoint saved ({len(results)} results) --")

    # Final save
    save_checkpoint(results, checkpoint_path, fieldnames)
    log(f"\nPass 2 complete: {processed} processed, {errors} errors")
    log(f"Results saved to {checkpoint_path}")

    return results


def main():
    parser = argparse.ArgumentParser(description="Run ProtoCVE on full CVE corpus")
    parser.add_argument("--limit", type=int, help="Limit CVEs (for testing)")
    parser.add_argument("--workers", type=int, default=10, help="Parallel workers")
    parser.add_argument("--pass1-only", action="store_true", help="Only run Pass 1")
    parser.add_argument("--pass2-only", action="store_true", help="Only run Pass 2")
    parser.add_argument(
        "--save-interval", type=int, default=500, help="Checkpoint interval"
    )
    parser.add_argument(
        "--input", default="",
        help="Input CSV (cve_id,description,vendor,product,severity,cvss_score,cwe_id); default output/input/all_cves.csv",
    )
    parser.add_argument(
        "--out-subdir", default="",
        help="Write pass1/pass2 under output/<subdir>/ (input CSV is shared), e.g. v3",
    )
    args = parser.parse_args()

    global PASS1_DIR, PASS2_DIR
    if args.out_subdir:
        PASS1_DIR = OUTPUT_DIR / args.out_subdir / "pass1"
        PASS2_DIR = OUTPUT_DIR / args.out_subdir / "pass2"

    # Create output directories
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    INPUT_DIR.mkdir(parents=True, exist_ok=True)
    PASS1_DIR.mkdir(parents=True, exist_ok=True)
    PASS2_DIR.mkdir(parents=True, exist_ok=True)

    log("ProtoCVE Full Corpus Pipeline")
    log(f"Started: {datetime.now().isoformat()}")
    log(f"Output: {OUTPUT_DIR}")

    # Paths
    input_csv = Path(args.input).resolve() if args.input else INPUT_DIR / "all_cves.csv"
    pass1_csv = PASS1_DIR / "pass1_results.csv"
    pass2_csv = PASS2_DIR / "pass2_results.csv"

    # Load or create input CSV
    if args.input and not input_csv.exists():
        raise SystemExit(f"--input not found: {input_csv}")
    if input_csv.exists() and not args.limit:
        log(f"\nLoading existing input from {input_csv}")
        cves = []
        with open(input_csv, encoding="utf-8") as f:
            reader = csv.DictReader(f)
            cves = list(reader)
        log(f"Loaded {len(cves)} CVEs")
    else:
        log("\nLoading CVEs from cvelistV5...")
        cves = load_all_cves(limit=args.limit)
        log(f"Loaded {len(cves)} CVEs")
        save_input_csv(cves, input_csv)

    # Pass 1
    if not args.pass2_only:
        pass1_results = run_pass1(
            cves, pass1_csv, workers=args.workers, save_interval=args.save_interval
        )
    else:
        log("\nSkipping Pass 1 (--pass2-only)")
        pass1_results = list(load_checkpoint(pass1_csv).values())
        log(f"Loaded {len(pass1_results)} Pass 1 results")

    # Pass 2
    if not args.pass1_only:
        pass2_results = run_pass2(
            cves,
            pass1_results,
            pass2_csv,
            workers=args.workers,
            save_interval=args.save_interval // 5,
        )

        # Summary
        log(f"\n{'=' * 60}")
        log("SUMMARY")
        log(f"{'=' * 60}")
        log(f"Total CVEs: {len(cves)}")
        log(f"Pass 1 (protocol detection): {len(pass1_results)}")

        # Count CVEs with protocols
        with_protocols = sum(
            1 for r in pass1_results if json.loads(r.get("protocols", "[]"))
        )
        log(f"CVEs with protocols: {with_protocols}")
        log(f"Pass 2 (classification): {len(pass2_results)}")

    log(f"\nCompleted: {datetime.now().isoformat()}")


if __name__ == "__main__":
    main()
