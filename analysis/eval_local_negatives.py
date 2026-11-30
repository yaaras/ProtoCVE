#!/usr/bin/env python3
"""Test Phase 1 rejection on truly local-only CVEs."""

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from openai import OpenAI
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY

NEGATIVES_PATH = Path(__file__).parent.parent / "data" / "negative_examples_local.csv"


def detect_protocols(client, cve_id, description, model="gpt-4o-mini"):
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
        return json.loads(content).get("protocols", [])
    except Exception:
        return ["ERROR"]


def main():
    client = OpenAI()
    rows = []
    with open(NEGATIVES_PATH) as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if i >= 50:
                break
            rows.append(row)

    print(f"Testing Phase 1 on {len(rows)} local-only CVEs...")
    print("Expected: empty protocol list (correctly rejecting local vulnerabilities)\n")

    correct = 0
    false_positives = []
    for row in rows:
        protocols = detect_protocols(client, row["CVE-ID"], row["Description"])
        is_correct = len(protocols) == 0
        if is_correct:
            correct += 1
        else:
            false_positives.append((row["CVE-ID"], protocols))
        print(
            f"  {row['CVE-ID']}: {protocols if protocols else '(none)'} {'✓' if is_correct else '✗'}"
        )

    print(f"\n{'=' * 60}")
    print(
        f"Phase 1 Local-Only Rejection Rate: {correct}/{len(rows)} ({100 * correct / len(rows):.1f}%)"
    )
    if false_positives:
        print(f"\nFalse positives ({len(false_positives)}):")
        for cve_id, protocols in false_positives[:5]:
            print(f"  {cve_id}: {protocols}")


if __name__ == "__main__":
    main()
