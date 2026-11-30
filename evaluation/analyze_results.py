#!/usr/bin/env python3
"""
Analyze ProtoCVE results.

Generates summary statistics and figures from Pass 1 and Pass 2 results.

Usage:
    python analyze_results.py [--output-dir OUTPUT_DIR]
"""

import argparse
import json
import csv
from pathlib import Path
from collections import Counter, defaultdict

DEFAULT_OUTPUT_DIR = Path(__file__).parent.parent / "output"

# Protocol Vector encoding (paper format)
# Only include Directly Related (DR) and Dependent (DP) - Unrelated protocols are filtered out
REL_CODES = {"Related": "DR", "Directly Related": "DR", "Dependent": "DP"}
REL_LABELS = {
    "Related": "Directly Related",
    "Directly Related": "Directly Related",
    "Dependent": "Dependent",
}
ORIGIN_CODES = {"Implementation": "IM", "Logic": "LG", "Unknown": "UC", "Unclear": "UC"}
ORIGIN_LABELS = {
    "Implementation": "Implementation",
    "Logic": "Logic",
    "Unknown": "Unclear",
    "Unclear": "Unclear",
}


def analyze_pass1(pass1_file: Path):
    """Analyze protocol detection results."""
    if not pass1_file.exists():
        print("Pass 1 results not found")
        return None

    total_cves = 0
    cves_with_protocols = 0
    protocol_counts = Counter()
    protocols_per_cve = []

    with open(pass1_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_cves += 1
            protocols = json.loads(row.get("protocols", "[]"))

            if protocols:
                cves_with_protocols += 1
                protocols_per_cve.append(len(protocols))
                for p in protocols:
                    protocol_counts[p] += 1

    stats = {
        "total_cves": total_cves,
        "cves_with_protocols": cves_with_protocols,
        "pct_with_protocols": 100 * cves_with_protocols / total_cves
        if total_cves
        else 0,
        "unique_protocols": len(protocol_counts),
        "top_protocols": protocol_counts.most_common(30),
        "avg_protocols_per_cve": sum(protocols_per_cve) / len(protocols_per_cve)
        if protocols_per_cve
        else 0,
    }

    return stats


def analyze_pass2(pass2_file: Path):
    """Analyze classification results."""
    if not pass2_file.exists():
        print("Pass 2 results not found")
        return None

    total_classifications = 0
    relationship_counts = Counter()
    origin_counts = Counter()
    protocol_relationship = defaultdict(Counter)
    protocol_origin = defaultdict(Counter)

    with open(pass2_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_classifications += 1
            protocol = row["protocol"]
            relationship = row["relationship"]
            origin = row["origin"]

            relationship_counts[relationship] += 1
            origin_counts[origin] += 1
            protocol_relationship[protocol][relationship] += 1
            protocol_origin[protocol][origin] += 1

    # Compute per-protocol stats
    protocol_stats = {}
    for protocol in protocol_relationship:
        rel = protocol_relationship[protocol]
        orig = protocol_origin[protocol]
        total = sum(rel.values())

        protocol_stats[protocol] = {
            "total": total,
            "related": rel.get("Related", 0),
            "dependent": rel.get("Dependent", 0),
            "unrelated": rel.get("Unrelated", 0),
            "pct_related": 100 * rel.get("Related", 0) / total if total else 0,
            "implementation": orig.get("Implementation", 0),
            "logic": orig.get("Logic", 0),
            "pct_logic": 100 * orig.get("Logic", 0) / total if total else 0,
        }

    # Sort by total count
    sorted_protocols = sorted(
        protocol_stats.items(), key=lambda x: x[1]["total"], reverse=True
    )

    stats = {
        "total_classifications": total_classifications,
        "relationship_distribution": dict(relationship_counts),
        "origin_distribution": dict(origin_counts),
        "top_protocols": sorted_protocols[:30],
        "all_protocols": dict(sorted_protocols),
    }

    return stats


def generate_protocol_vectors(pass2_file: Path, pv_file: Path):
    """Generate Protocol Vector (PV) for each CVE from Pass 2 results.

    Formats:
      Compact: PV:1.0/HTTP:DR.IM/TLS:D.IM
      Human:   HTTP (Implementation, Directly Related) | TLS (Implementation, Dependent)

    Unrelated protocols are filtered out (not relevant for network reachability).
    Uses & to group protocols, | as main separator.
    """
    if not pass2_file.exists():
        print("Pass 2 results not found")
        return None

    # Group classifications by CVE
    cve_protocols = defaultdict(list)
    cve_descriptions = {}

    with open(pass2_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row["cve_id"]
            protocol = row["protocol"]
            relationship = row["relationship"]
            origin = row["origin"]

            # Skip Unrelated protocols (not relevant for network reachability)
            if relationship == "Unrelated":
                continue

            rel_code = REL_CODES.get(relationship, "?")
            orig_code = ORIGIN_CODES.get(origin, "UK")
            rel_label = REL_LABELS.get(relationship, relationship)
            orig_label = ORIGIN_LABELS.get(origin, origin)

            cve_protocols[cve_id].append(
                {
                    "protocol": protocol,
                    "relationship": relationship,
                    "origin": origin,
                    "rel_code": rel_code,
                    "orig_code": orig_code,
                    "rel_label": rel_label,
                    "orig_label": orig_label,
                }
            )

            if cve_id not in cve_descriptions:
                cve_descriptions[cve_id] = row.get("description", "")[:200]

    # Build protocol vectors
    results = []
    for cve_id, protocols in cve_protocols.items():
        if not protocols:
            continue

        # Sort: Directly Related first, then Dependent; alphabetically within each
        protocols.sort(
            key=lambda x: (
                0 if x["relationship"] in ["Related", "Directly Related"] else 1,
                x["protocol"],
            )
        )

        # Build compact PV string: PV:1.0/HTTP:DR.IM/TLS:D.IM
        pv_parts = [
            f"{p['protocol']}:{p['rel_code']}.{p['orig_code']}" for p in protocols
        ]
        pv_compact = "PV:1.0/" + "/".join(pv_parts)

        # Build human-readable: HTTP (Implementation, Directly Related) | TLS (Implementation, Dependent)
        # Group by relationship type using &, separate groups with |
        related_protos = [
            p for p in protocols if p["relationship"] in ["Related", "Directly Related"]
        ]
        dependent_protos = [p for p in protocols if p["relationship"] == "Dependent"]

        human_parts = []
        if related_protos:
            related_strs = [
                f"{p['protocol']} ({p['orig_label']}, {p['rel_label']})"
                for p in related_protos
            ]
            human_parts.append(" & ".join(related_strs))
        if dependent_protos:
            dep_strs = [
                f"{p['protocol']} ({p['orig_label']}, {p['rel_label']})"
                for p in dependent_protos
            ]
            human_parts.append(" & ".join(dep_strs))

        pv_human = " | ".join(human_parts)

        # Count relationships
        related_count = len(related_protos)
        dependent_count = len(dependent_protos)

        results.append(
            {
                "cve_id": cve_id,
                "protocol_vector": pv_compact,
                "protocol_vector_human": pv_human,
                "protocol_count": len(protocols),
                "related_count": related_count,
                "dependent_count": dependent_count,
                "protocols": json.dumps([p["protocol"] for p in protocols]),
                "description": cve_descriptions.get(cve_id, ""),
            }
        )

    # Save to CSV
    fieldnames = [
        "cve_id",
        "protocol_vector",
        "protocol_vector_human",
        "protocol_count",
        "related_count",
        "dependent_count",
        "protocols",
        "description",
    ]

    with open(pv_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    print(f"\nProtocol Vectors saved to: {pv_file}")
    print(f"Total CVEs with vectors: {len(results)}")

    # Print examples
    print("\nExample Protocol Vectors:")
    for row in results[:5]:
        print(f"  {row['cve_id']}:")
        print(f"    Compact: {row['protocol_vector']}")
        print(f"    Human:   {row['protocol_vector_human']}")

    return results


def print_summary(pass1_stats, pass2_stats):
    """Print human-readable summary."""
    print("\n" + "=" * 70)
    print("PROTOCVE RESULTS SUMMARY")
    print("=" * 70)

    if pass1_stats:
        print("\n--- Pass 1: Protocol Detection ---")
        print(f"Total CVEs analyzed:        {pass1_stats['total_cves']:,}")
        print(
            f"CVEs with protocols:        {pass1_stats['cves_with_protocols']:,} ({pass1_stats['pct_with_protocols']:.1f}%)"
        )
        print(f"Unique protocols found:     {pass1_stats['unique_protocols']}")
        print(f"Avg protocols per CVE:      {pass1_stats['avg_protocols_per_cve']:.2f}")
        print("\nTop 15 protocols:")
        for proto, count in pass1_stats["top_protocols"][:15]:
            print(f"  {proto:<20} {count:>6,}")

    if pass2_stats:
        print("\n--- Pass 2: Classification ---")
        print(f"Total classifications:      {pass2_stats['total_classifications']:,}")

        print("\nRelationship distribution:")
        for rel, count in sorted(pass2_stats["relationship_distribution"].items()):
            pct = 100 * count / pass2_stats["total_classifications"]
            print(f"  {rel:<15} {count:>6,} ({pct:.1f}%)")

        print("\nOrigin distribution:")
        for orig, count in sorted(pass2_stats["origin_distribution"].items()):
            pct = 100 * count / pass2_stats["total_classifications"]
            print(f"  {orig:<15} {count:>6,} ({pct:.1f}%)")

        print("\nTop 15 protocols by classification count:")
        print(
            f"{'Protocol':<15} {'Total':>7} {'Related':>8} {'Dependent':>10} {'Unrelated':>10} {'Logic%':>8}"
        )
        print("-" * 65)
        for proto, stats in pass2_stats["top_protocols"][:15]:
            print(
                f"{proto:<15} {stats['total']:>7,} {stats['related']:>8,} "
                f"{stats['dependent']:>10,} {stats['unrelated']:>10,} "
                f"{stats['pct_logic']:>7.1f}%"
            )

    print("\n" + "=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Analyze ProtoCVE results")
    parser.add_argument(
        "--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Output directory"
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    pass1_file = output_dir / "pass1_discovery.csv"
    pass2_file = output_dir / "pass2_classification.csv"
    pv_file = output_dir / "protocol_vectors.csv"
    stats_file = output_dir / "measurement_stats.json"

    print("Analyzing ProtoCVE results...")

    pass1_stats = analyze_pass1(pass1_file)
    pass2_stats = analyze_pass2(pass2_file)

    # Print summary
    print_summary(pass1_stats, pass2_stats)

    # Generate Protocol Vectors
    pv_results = generate_protocol_vectors(pass2_file, pv_file)

    # Save to JSON
    combined_stats = {
        "pass1": pass1_stats,
        "pass2": pass2_stats,
    }

    with open(stats_file, "w") as f:
        json.dump(combined_stats, f, indent=2, default=str)

    print(f"\nDetailed stats saved to: {stats_file}")


if __name__ == "__main__":
    main()
