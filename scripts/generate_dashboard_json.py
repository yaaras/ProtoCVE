#!/usr/bin/env python3
"""
Generate dashboard JSON from corpus classification results.

Combines Pass 1 (protocol detection) and Pass 2 (classification) results
into a single JSON file for the web dashboard.

Usage:
    python scripts/generate_dashboard_json.py --pass1 output/pass1_results.csv --pass2 output/pass2_results.csv
"""

import argparse
import csv
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Generate dashboard JSON")
    parser.add_argument("--pass1", required=True, help="Pass 1 results CSV")
    parser.add_argument("--pass2", required=True, help="Pass 2 results CSV")
    parser.add_argument("--output", default="dashboard/classifications.json", help="Output JSON path")
    args = parser.parse_args()

    # Load Pass 1 results (cve_id -> detected protocols)
    pass1_data = {}
    with open(args.pass1, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row["cve_id"]
            protocols = json.loads(row.get("protocols", "[]")) if row.get("protocols") else []
            pass1_data[cve_id] = {
                "predicted_protocols": protocols,
                "description": row.get("description", ""),
                "vendor": row.get("vendor", ""),
                "product": row.get("product", ""),
                "severity": row.get("severity", ""),
                "cvss_score": float(row["cvss_score"]) if row.get("cvss_score") else None,
                "cwe_id": row.get("cwe_id", ""),
            }

    # Load Pass 2 results and merge
    records = []
    with open(args.pass2, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row["cve_id"]
            p1 = pass1_data.get(cve_id, {})

            record = {
                "cve_id": cve_id,
                "protocol": row.get("protocol", ""),
                "description": p1.get("description", row.get("description", "")),
                "predicted_relation": row.get("predicted_relation", row.get("relation", "")),
                "predicted_origin": row.get("predicted_origin", row.get("origin", "")),
                "predicted_protocols": p1.get("predicted_protocols", []),
                "reasoning": row.get("reasoning", ""),
                "vendor": p1.get("vendor", row.get("vendor", "")),
                "product": p1.get("product", row.get("product", "")),
                "severity": p1.get("severity", row.get("severity", "")),
                "cvss_score": p1.get("cvss_score"),
                "cwe_id": p1.get("cwe_id", row.get("cwe_id", "")),
                "model": row.get("model", "gpt-4o-mini"),
                "prompt_config": row.get("prompt_config", "3-shot-cot-cpe-same"),
                "success": True,
            }
            records.append(record)

    # Write output
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(records, f)

    print(f"Generated {len(records)} records -> {output_path}")
    print(f"  Unique CVEs: {len(set(r['cve_id'] for r in records))}")
    print(f"  Protocols: {len(set(r['protocol'] for r in records))}")


if __name__ == "__main__":
    main()
