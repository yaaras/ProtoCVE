#!/usr/bin/env python3
"""
Generate dashboard JSON from corpus classification results.

Combines Phase 1 (protocol detection) and Phase 2 (classification) results
into a single JSON file for the web dashboard.

Each CVE appears once with a combined protocol vector containing all protocols.

Usage:
    python scripts/generate_dashboard_json.py --pass1 output/pass1_results.csv --pass2 output/pass2_results.csv
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path


def relation_code(rel: str) -> str:
    """Convert relation to PV code."""
    if rel == "Directly Related":
        return "DR"
    elif rel == "Dependent":
        return "DP"
    return "UN"


def origin_code(ori: str) -> str:
    """Convert origin to PV code."""
    if ori == "Logic":
        return "LG"
    return "IM"


def build_protocol_vector(protocol_entries: list) -> str:
    """Build a combined protocol vector string from multiple protocol classifications.

    Format: PV:1.0/PROTO1:REL.ORI&PROTO2:REL.ORI
    """
    if not protocol_entries:
        return "PV:1.0/NONE"

    parts = []
    for entry in protocol_entries:
        proto = entry["protocol"]
        rel = relation_code(entry["relation"])
        ori = origin_code(entry["origin"])
        parts.append(f"{proto}:{rel}.{ori}")

    return "PV:1.0/" + "&".join(parts)


def main():
    parser = argparse.ArgumentParser(description="Generate dashboard JSON")
    parser.add_argument("--pass1", required=True, help="Phase 1 results CSV")
    parser.add_argument("--pass2", required=True, help="Phase 2 results CSV")
    parser.add_argument(
        "--input",
        required=False,
        help="Input CVE metadata CSV (description, vendor, etc.)",
    )
    parser.add_argument(
        "--output", default="docs/classifications.json", help="Output JSON path"
    )
    parser.add_argument(
        "--yearly", action="store_true", help="Also generate yearly split files"
    )
    parser.add_argument(
        "--docs-dir", default="docs", help="Docs directory for yearly files"
    )
    parser.add_argument(
        "--split-reasoning",
        action="store_true",
        help="Keep reasoning out of the yearly files; write per-protocol reasoning to data/reasoning_<year>.json "
        "(loaded by the dashboard on demand)",
    )
    args = parser.parse_args()

    # Load CVE metadata from input file if provided
    cve_metadata = {}
    if args.input:
        with open(args.input, encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                cve_id = row["cve_id"]
                cvss = row.get("cvss_score", "")
                cve_metadata[cve_id] = {
                    "description": row.get("description", ""),
                    "vendor": row.get("vendor", ""),
                    "product": row.get("product", ""),
                    "severity": row.get("severity", ""),
                    "cvss_score": float(cvss) if cvss else None,
                    "cwe_id": row.get("cwe_id", ""),
                }

    # Load Phase 1 results (cve_id -> detected protocols)
    pass1_data = {}
    with open(args.pass1, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row["cve_id"]
            protocols = (
                json.loads(row.get("protocols", "[]")) if row.get("protocols") else []
            )
            # Merge with metadata if available
            meta = cve_metadata.get(cve_id, {})
            pass1_data[cve_id] = {
                "predicted_protocols": protocols,
                "description": meta.get("description", row.get("description", "")),
                "vendor": meta.get("vendor", row.get("vendor", "")),
                "product": meta.get("product", row.get("product", "")),
                "severity": meta.get("severity", row.get("severity", "")),
                "cvss_score": meta.get("cvss_score")
                if meta.get("cvss_score") is not None
                else (float(row["cvss_score"]) if row.get("cvss_score") else None),
                "cwe_id": meta.get("cwe_id", row.get("cwe_id", "")),
            }

    # Load Phase 2 results and group by CVE
    cve_protocols = defaultdict(list)
    cve_reasonings = {}
    cve_reasonings_by_proto = defaultdict(dict)

    with open(args.pass2, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row["cve_id"]
            relation = row.get("predicted_relation", row.get("relation", ""))

            # Skip Unrelated entries for dashboard (only show Related/Dependent)
            if relation == "Unrelated" or not relation:
                continue

            protocol = row.get("protocol", "")
            origin = row.get("predicted_origin", row.get("origin", ""))
            reasoning = row.get("reasoning", "")

            cve_protocols[cve_id].append(
                {
                    "protocol": protocol,
                    "relation": relation,
                    "origin": origin,
                }
            )

            if reasoning and protocol not in cve_reasonings_by_proto[cve_id]:
                cve_reasonings_by_proto[cve_id][protocol] = reasoning

            # Keep first non-empty reasoning
            if reasoning and cve_id not in cve_reasonings:
                cve_reasonings[cve_id] = reasoning

    # Build final records (one per CVE)
    records = []
    for cve_id, protocol_entries in cve_protocols.items():
        p1 = pass1_data.get(cve_id, {})

        # Build combined protocol vector
        protocol_vector = build_protocol_vector(protocol_entries)
        all_protocols = [e["protocol"] for e in protocol_entries]

        # Determine overall relation (DR if any DR, else DP)
        has_dr = any(e["relation"] == "Directly Related" for e in protocol_entries)
        predicted_relation = "Directly Related" if has_dr else "Dependent"

        # Determine overall origin (LG if any LG, else IM)
        has_logic = any(e["origin"] == "Logic" for e in protocol_entries)
        predicted_origin = "Logic" if has_logic else "Implementation"

        record = {
            "cve_id": cve_id,
            "protocol": all_protocols[0] if all_protocols else "",
            "protocol_vector": protocol_vector,
            "all_protocols": all_protocols,
            "predicted_relation": predicted_relation,
            "predicted_origin": predicted_origin,
            "description": p1.get("description", ""),
            "reasoning": cve_reasonings.get(cve_id, ""),
            "vendor": p1.get("vendor", ""),
            "product": p1.get("product", ""),
            "severity": p1.get("severity", ""),
            "cvss_score": p1.get("cvss_score"),
            "cwe_id": p1.get("cwe_id", ""),
        }
        records.append(record)

    # Sort by CVE ID descending (newest first)
    records.sort(key=lambda r: r["cve_id"], reverse=True)

    # Write main output
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(records, f)

    print(f"Generated {len(records)} CVE records -> {output_path}")

    # Generate yearly split files if requested
    if args.yearly:
        docs_dir = Path(args.docs_dir)
        data_dir = docs_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)

        # Group by year
        by_year = defaultdict(list)
        for r in records:
            year = r["cve_id"].split("-")[1] if "-" in r["cve_id"] else "unknown"
            by_year[year].append(r)

        # Write yearly files
        years_index = []
        for year in sorted(by_year.keys()):
            year_records = by_year[year]
            year_file = data_dir / f"cves_{year}.json"
            entry = {"year": year, "count": len(year_records), "file": f"data/cves_{year}.json"}
            if args.split_reasoning:
                with open(data_dir / f"reasoning_{year}.json", "w", encoding="utf-8") as f:
                    json.dump({r["cve_id"]: cve_reasonings_by_proto.get(r["cve_id"], {}) for r in year_records}, f)
                year_records = [{k: v for k, v in r.items() if k != "reasoning"} for r in year_records]
                entry["reasoning_file"] = f"data/reasoning_{year}.json"
            with open(year_file, "w", encoding="utf-8") as f:
                json.dump(year_records, f)
            years_index.append(entry)
            print(f"  {year}: {len(year_records)} CVEs")

        # Write index.json
        index_path = docs_dir / "index.json"
        with open(index_path, "w", encoding="utf-8") as f:
            json.dump({"years": years_index, "total_cves": len(records)}, f, indent=2)
        print(f"  Index: {index_path}")

    # Summary stats
    print(
        f"  Directly Related: {sum(1 for r in records if r['predicted_relation'] == 'Directly Related')}"
    )
    print(
        f"  Dependent: {sum(1 for r in records if r['predicted_relation'] == 'Dependent')}"
    )


if __name__ == "__main__":
    main()
