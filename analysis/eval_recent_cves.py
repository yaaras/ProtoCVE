#!/usr/bin/env python3
"""
Evaluate ProtoCVE on recent CVEs (2024-2025) to test timeliness.
These CVEs may not be in the LLM's training data.
"""

import csv
import json
import sys
from pathlib import Path
from collections import Counter

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from openai import OpenAI
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY

RECENT_PATH = Path(__file__).parent.parent / "data" / "recent_cves_test.csv"
OUTPUT_PATH = Path(__file__).parent / "recent_cves_eval_results.csv"


def load_recent_cves(limit=100):
    """Load recent CVEs."""
    rows = []
    with open(RECENT_PATH) as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if limit and i >= limit:
                break
            # Skip rows with empty descriptions
            if not row.get("Description", "").strip():
                continue
            rows.append(
                {
                    "cve_id": row["CVE-ID"],
                    "description": row["Description"],
                    "cwe": row.get("CWE-ID", ""),
                    "vendor": row.get("Vendor", ""),
                    "product": row.get("Product", ""),
                    "year": row.get("Year", ""),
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


def infer_expected_protocol(description):
    """Heuristically infer expected protocol from description."""
    desc_lower = description.lower()

    if any(
        x in desc_lower
        for x in [
            "wordpress",
            "web application",
            "xss",
            "csrf",
            "sql injection",
            "http request",
        ]
    ):
        return "HTTP"
    if "ssh" in desc_lower:
        return "SSH"
    if "tls" in desc_lower or "ssl" in desc_lower or "certificate" in desc_lower:
        return "TLS"
    if "dns" in desc_lower:
        return "DNS"
    if "smtp" in desc_lower or "mail server" in desc_lower:
        return "SMTP"
    if "ftp" in desc_lower:
        return "FTP"
    if "linux kernel" in desc_lower and "local" in desc_lower:
        return "LOCAL"  # No protocol needed
    if "local attacker" in desc_lower or "local user" in desc_lower:
        return "LOCAL"

    return "UNKNOWN"


def main():
    client = OpenAI()
    recent_cves = load_recent_cves(limit=50)

    print(f"Testing Phase 1 on {len(recent_cves)} recent CVEs (2024-2025)...")
    print("This tests whether the LLM can classify CVEs not in its training data.\n")

    results = []
    protocol_counts = Counter()
    matches = 0
    total_with_expected = 0

    for row in recent_cves:
        protocols = detect_protocols(client, row["cve_id"], row["description"])
        expected = infer_expected_protocol(row["description"])

        # Check if detected matches expected
        detected_upper = [p.upper() for p in protocols]
        match = False
        if expected == "LOCAL":
            match = len(protocols) == 0
        elif expected != "UNKNOWN":
            match = expected.upper() in detected_upper or any(
                expected.upper() in p for p in detected_upper
            )
            total_with_expected += 1
            if match:
                matches += 1

        for p in protocols:
            protocol_counts[p.upper()] += 1

        results.append(
            {
                "cve_id": row["cve_id"],
                "year": row["year"],
                "cwe": row["cwe"],
                "detected_protocols": ",".join(protocols) if protocols else "(none)",
                "expected_protocol": expected,
                "match": match,
            }
        )

        status = "✓" if match else ("?" if expected == "UNKNOWN" else "✗")
        print(
            f"  {row['cve_id']}: {protocols if protocols else '(none)'} [expected: {expected}] {status}"
        )

    # Save results
    with open(OUTPUT_PATH, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "cve_id",
                "year",
                "cwe",
                "detected_protocols",
                "expected_protocol",
                "match",
            ],
        )
        writer.writeheader()
        writer.writerows(results)

    print(f"\n{'=' * 60}")
    print(f"Results saved to {OUTPUT_PATH}")
    print("\nProtocol Detection Summary:")
    print(f"  Total CVEs tested: {len(recent_cves)}")
    print(
        f"  CVEs with detected protocols: {sum(1 for r in results if r['detected_protocols'] != '(none)')}"
    )
    print(
        f"  CVEs with no protocols: {sum(1 for r in results if r['detected_protocols'] == '(none)')}"
    )

    if total_with_expected > 0:
        print(
            f"\nHeuristic Match Rate: {matches}/{total_with_expected} ({100 * matches / total_with_expected:.1f}%)"
        )
        print(
            "(This compares detected protocols against heuristically inferred expected protocols)"
        )

    print("\nTop detected protocols:")
    for proto, count in protocol_counts.most_common(10):
        print(f"  {proto}: {count}")


if __name__ == "__main__":
    main()
