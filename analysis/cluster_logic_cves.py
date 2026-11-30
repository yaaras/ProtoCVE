#!/usr/bin/env python3
"""Cluster logic CVEs to find unique protocol bugs.

Same protocol bug often gets multiple CVEs (one per vendor).
This script clusters them by:
1. Same protocol
2. Published within 7-day window
3. Shared reference URL domain
"""

import json
import csv
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse


class UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        if x not in self.parent:
            self.parent[x] = x
        if self.parent[x] != x:
            self.parent[x] = self.find(self.parent[x])
        return self.parent[x]

    def union(self, x, y):
        px, py = self.find(x), self.find(y)
        if px != py:
            self.parent[px] = py


def load_logic_cves(corpus_path: Path) -> dict[str, set[str]]:
    """Load logic CVEs grouped by protocol."""
    protocol_cves = defaultdict(set)

    with open(corpus_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("predicted_origin", "").lower() == "logic":
                protocol = row["protocol"].upper()
                protocol_cves[protocol].add(row["cve_id"])

    return protocol_cves


def load_nvd_index(nvd_path: Path, cve_ids: set[str]) -> dict:
    """Load NVD data for specific CVEs (streaming to avoid memory issues)."""
    nvd_data = {}

    print(f"Loading NVD data for {len(cve_ids)} CVEs...")
    with open(nvd_path) as f:
        data = json.load(f)

    for item in data.get("cve_items", []):
        cve_id = item.get("id")
        if cve_id not in cve_ids:
            continue

        published = item.get("published", "")
        refs = [r.get("url", "") for r in item.get("references", [])]

        nvd_data[cve_id] = {
            "published": published[:10] if published else None,
            "refs": refs,
            "ref_domains": set(urlparse(r).netloc for r in refs if r),
        }

    print(f"Loaded {len(nvd_data)} CVEs from NVD")
    return nvd_data


def cluster_by_date_and_refs(
    cve_ids: set[str], nvd_data: dict, days_window: int = 7
) -> list[set[str]]:
    """Cluster CVEs by published date proximity and shared references."""
    uf = UnionFind()
    cve_list = list(cve_ids)

    for i, cve1 in enumerate(cve_list):
        data1 = nvd_data.get(cve1, {})
        pub1 = data1.get("published")
        refs1 = data1.get("ref_domains", set())

        if not pub1:
            continue

        try:
            date1 = datetime.strptime(pub1, "%Y-%m-%d")
        except ValueError:
            continue

        for cve2 in cve_list[i + 1 :]:
            data2 = nvd_data.get(cve2, {})
            pub2 = data2.get("published")
            refs2 = data2.get("ref_domains", set())

            if not pub2:
                continue

            try:
                date2 = datetime.strptime(pub2, "%Y-%m-%d")
            except ValueError:
                continue

            within_window = abs((date1 - date2).days) <= days_window
            shared_refs = refs1 & refs2 - {"", "nvd.nist.gov", "cve.mitre.org"}

            if within_window and shared_refs:
                uf.union(cve1, cve2)

    clusters = defaultdict(set)
    for cve in cve_ids:
        clusters[uf.find(cve)].add(cve)

    return list(clusters.values())


def main():
    base = Path("/Users/yaara.shriki/wiz/cvep/ProtoCVE")
    corpus_path = base / "output/pass2/pass2_results.csv"
    nvd_path = Path("/Users/yaara.shriki/wiz/cvep/nvd/CVE-all.json")

    print("Loading logic CVEs from corpus...")
    protocol_cves = load_logic_cves(corpus_path)

    all_cves = set()
    for cves in protocol_cves.values():
        all_cves.update(cves)

    print("\nProtocol distribution (Logic CVEs):")
    for proto, cves in sorted(protocol_cves.items(), key=lambda x: -len(x[1])):
        print(f"  {proto}: {len(cves)} CVEs")
    print(f"  Total unique CVE-IDs: {len(all_cves)}")

    nvd_data = load_nvd_index(nvd_path, all_cves)

    print("\n" + "=" * 60)
    print("CLUSTERING RESULTS")
    print("=" * 60)

    total_original = 0
    total_clusters = 0

    results = []
    for proto, cves in sorted(protocol_cves.items(), key=lambda x: -len(x[1])):
        clusters = cluster_by_date_and_refs(cves, nvd_data)
        multi_cve_clusters = [c for c in clusters if len(c) > 1]

        total_original += len(cves)
        total_clusters += len(clusters)

        results.append(
            {
                "protocol": proto,
                "original": len(cves),
                "clusters": len(clusters),
                "multi_cve": len(multi_cve_clusters),
                "reduction": f"{(1 - len(clusters) / len(cves)) * 100:.1f}%",
            }
        )

        print(f"\n{proto}:")
        print(
            f"  Original: {len(cves)} → Unique bugs: {len(clusters)} ({results[-1]['reduction']} reduction)"
        )

        if multi_cve_clusters:
            print(f"  Multi-CVE clusters: {len(multi_cve_clusters)}")
            for cluster in sorted(multi_cve_clusters, key=len, reverse=True)[:3]:
                dates = [nvd_data.get(c, {}).get("published", "?") for c in cluster]
                print(f"    - {len(cluster)} CVEs: {', '.join(sorted(cluster)[:3])}...")
                print(
                    f"      Published: {min(d for d in dates if d != '?')} to {max(d for d in dates if d != '?')}"
                )

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Total Logic CVE rows: {sum(len(c) for c in protocol_cves.values())}")
    print(f"Unique CVE-IDs: {len(all_cves)}")
    print(f"Unique bugs (after clustering): {total_clusters}")
    print(f"Overall reduction: {(1 - total_clusters / len(all_cves)) * 100:.1f}%")


if __name__ == "__main__":
    main()
