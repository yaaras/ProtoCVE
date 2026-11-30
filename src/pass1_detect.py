#!/usr/bin/env python3
"""
Pass 1: Protocol Detection

Detects all network protocols mentioned in CVE descriptions.
Saves results with checkpointing to allow resume on interruption.

Usage:
    python pass1_detect.py [--limit N] [--model MODEL]
"""

import argparse
import json
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# Add parent directories to path
sys.path.insert(0, str(Path(__file__).parent.parent))  # ProtoCVE
sys.path.insert(0, str(Path(__file__).parent.parent.parent))  # cvep

from openai import OpenAI

from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY
from utils import (
    load_checkpoint,
    append_to_csv,
    iter_cve_files,
    parse_cve_json,
    log,
)


DEFAULT_OUTPUT_DIR = Path(__file__).parent.parent / "output"
FIELDNAMES = ["cve_id", "description", "vendor", "product", "protocols", "model"]


def discover_protocols(
    client: OpenAI,
    cve_id: str,
    description: str,
    model: str = "gpt-4o-mini",
) -> list[str]:
    """Call LLM to discover protocols in a CVE description."""
    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
                {
                    "role": "user",
                    "content": USER_PROMPT_DISCOVERY.format(
                        cve_id=cve_id,
                        description=description,
                    ),
                },
            ],
            temperature=0,
            max_tokens=256,
        )

        content = response.choices[0].message.content.strip()

        # Parse JSON response
        # Handle markdown code blocks if present
        if content.startswith("```"):
            content = content.split("```")[1]
            if content.startswith("json"):
                content = content[4:]
            content = content.strip()

        result = json.loads(content)
        protocols = result.get("protocols", [])

        # Normalize protocol names
        protocols = [p.strip().upper() for p in protocols if p and p.strip()]

        return protocols

    except Exception as e:
        log(f"Error processing {cve_id}: {e}")
        return []


def process_cve(
    client: OpenAI,
    cve_data: dict,
    model: str,
) -> dict:
    """Process a single CVE and return result row."""
    protocols = discover_protocols(
        client,
        cve_data["cve_id"],
        cve_data["description"],
        model,
    )

    return {
        "cve_id": cve_data["cve_id"],
        "description": cve_data["description"][:500],  # Truncate for CSV
        "vendor": cve_data["vendor"],
        "product": cve_data["product"],
        "protocols": json.dumps(protocols),
        "model": model,
    }


FIELDNAMES = ["cve_id", "description", "vendor", "product", "protocols", "model"]


def main():
    parser = argparse.ArgumentParser(description="Pass 1: Protocol Detection")
    parser.add_argument("--limit", type=int, help="Limit number of CVEs to process")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument(
        "--cve-dir", default="../cvelistV5/cves", help="CVE data directory"
    )
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers")
    parser.add_argument(
        "--checkpoint-interval", type=int, default=100, help="Log interval"
    )
    parser.add_argument(
        "--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Output directory"
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_file = output_dir / "pass1_discovery.csv"

    # Load checkpoint
    processed = load_checkpoint(checkpoint_file)
    log(f"Loaded checkpoint: {len(processed)} CVEs already processed")

    # Initialize OpenAI client
    client = OpenAI()

    cve_dir = Path(args.cve_dir)
    if not cve_dir.exists():
        log(f"CVE directory not found: {cve_dir}")
        sys.exit(1)

    log("Starting Pass 1: Protocol Detection")
    log(f"Model: {args.model}, Workers: {args.workers}")

    # Collect CVEs to process
    cves_to_process = []
    for json_path in iter_cve_files(cve_dir, args.limit):
        cve_data = parse_cve_json(json_path)
        if cve_data and cve_data["cve_id"] not in processed:
            cves_to_process.append(cve_data)

    log(f"CVEs to process: {len(cves_to_process)}")

    if not cves_to_process:
        log("No new CVEs to process")
        return

    # Process with thread pool
    completed = 0
    protocols_found = 0

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {
            executor.submit(process_cve, client, cve, args.model): cve
            for cve in cves_to_process
        }

        for future in as_completed(futures):
            try:
                result = future.result()
                append_to_csv(checkpoint_file, result, FIELDNAMES)

                protocols = json.loads(result["protocols"])
                if protocols:
                    protocols_found += 1

                completed += 1

                if completed % args.checkpoint_interval == 0:
                    log(
                        f"Progress: {completed}/{len(cves_to_process)} "
                        f"({100 * completed / len(cves_to_process):.1f}%) | "
                        f"Protocols found: {protocols_found}"
                    )

            except Exception as e:
                cve = futures[future]
                log(f"Failed to process {cve['cve_id']}: {e}")

    log(
        f"Pass 1 complete: {completed} CVEs processed, {protocols_found} with protocols"
    )
    log(f"Results saved to: {checkpoint_file}")


if __name__ == "__main__":
    main()
