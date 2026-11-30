#!/usr/bin/env python3
"""
Evaluate Phase 1 on truly local-only negative examples.
Expected: Phase 1 should return empty protocol list for these.
"""

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from openai import OpenAI
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY

NEGATIVES_PATH = Path(__file__).parent.parent / "data" / "negative_examples_local.csv"


def load_negatives(limit=50):
    """Load negative examples."""
    rows = []
    with open(NEGATIVES_PATH) as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if limit and i >= limit:
                break
            rows.append(
                {
                    "cve_id": row["CVE-ID"],
                    "description": row["Description"],
                    "expected": "Unrelated",
                }
            )
    return rows


def detect_protocols(client, cve_id, description, model="gpt-4o-mini"):
    """Run Phase 1 protocol detection."""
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
        return result.get("protocols", [])
    except Exception as e:
        print(f"Error for {cve_id}: {e}")
        return ["ERROR"]


def main():
    client = OpenAI()
    negatives = load_negatives(limit=75)  # Test 75 local-only CVEs

    print(f"Testing Phase 1 on {len(negatives)} truly local-only negative examples...")
    print("Expected: empty protocol list (correctly rejecting non-protocol CVEs)\n")

    results = []
    correct = 0
    false_positives = []

    for row in negatives:
        protocols = detect_protocols(client, row["cve_id"], row["description"])
        is_correct = len(protocols) == 0
        if is_correct:
            correct += 1
        else:
            false_positives.append((row["cve_id"], row["description"][:100], protocols))
        results.append(
            {
                "cve_id": row["cve_id"],
                "detected_protocols": protocols,
                "correct": is_correct,
            }
        )
        status = "OK" if is_correct else "FP"
        print(f"  {row['cve_id']}: {protocols if protocols else '(none)'} [{status}]")

    print(f"\n{'=' * 60}")
    print(
        f"Phase 1 Local-Only Negative Example Rejection Rate: {correct}/{len(negatives)} ({100 * correct / len(negatives):.1f}%)"
    )

    if false_positives:
        print(f"\nFalse positives ({len(false_positives)}):")
        for cve_id, desc_preview, protocols in false_positives:
            print(f"\n  {cve_id}: {protocols}")
            print(f"    '{desc_preview}...'")


if __name__ == "__main__":
    main()
