#!/usr/bin/env python3
"""
Generate treemap of expert keywords on the labeled dataset,
showing ProtoCVE relation breakdown per keyword.
"""

import csv
import json
import re
from pathlib import Path
from collections import defaultdict

import plotly.graph_objects as go

PROTOCOL_COLORS = {
    "ARP": "#a8d8ea",
    "BGP": "#f6c6a8",
    "ICMP": "#f9b4c4",
    "POP3": "#c3b1e1",
    "DHCP": "#b5ead7",
    "DNS": "#95b8d1",
    "FTP": "#e2cfc4",
    "SMTP": "#f7d9c4",
    "SSL": "#8fcaca",
    "SSH": "#d4a5a5",
    "HTTP/2": "#a0c4ff",
}

RELATION_COLORS = {
    "Directly Related": "#2ecc71",
    "Related": "#2ecc71",
    "Dependent": "#f39c12",
    "Unrelated": "#e74c3c",
}


def load_expert_keywords():
    with open("expert_keywords.json") as f:
        data = json.load(f)
    keywords = {}
    for proto, entry in data.items():
        terms = list(entry.get("keywords", []))
        terms.extend(entry.get("products", []))
        keywords[proto] = terms
    return keywords


def load_labeled_data():
    rows = []
    with open("cve_protocol_dataset_paper.csv") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows


def normalize_relations(relation_str):
    """Parse relation field, normalize to primary relation."""
    rels = [r.strip() for r in relation_str.split(",")]
    # Take the first/primary relation
    return rels[0] if rels else "Unknown"


def match_keywords_to_labeled(keywords, labeled_data):
    """
    For each keyword, find matching CVEs in the labeled dataset
    and track their relations.
    Returns: {protocol: {keyword: {relation: count}}}
    """
    # Compile patterns
    patterns = {}
    for proto, kw_list in keywords.items():
        patterns[proto] = {}
        for kw in kw_list:
            escaped = re.escape(kw)
            patterns[proto][kw] = re.compile(rf"\b{escaped}\b", re.IGNORECASE)

    results = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))

    for row in labeled_data:
        desc = row.get("Description", "").lower()
        vendor = row.get("Vendor", "").lower()
        software = row.get("Software", "").lower()
        search_text = f"{desc} {vendor} {software}"
        relation = normalize_relations(row.get("Relation", ""))

        for proto, kw_patterns in patterns.items():
            for kw, pattern in kw_patterns.items():
                if pattern.search(search_text):
                    results[proto][kw][relation] += 1

    return results


def build_treemap(match_results):
    """Build hierarchical treemap: Protocol -> Keyword -> Relation breakdown."""
    ids = []
    labels = []
    parents = []
    values = []
    colors = []
    hover_texts = []

    for proto in sorted(match_results.keys()):
        kw_data = match_results[proto]
        kw_data = {kw: rels for kw, rels in kw_data.items() if sum(rels.values()) > 0}
        if not kw_data:
            continue

        proto_total = sum(sum(rels.values()) for rels in kw_data.values())

        # Protocol node
        ids.append(proto)
        labels.append(proto)
        parents.append("")
        values.append(proto_total)
        colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))
        hover_texts.append(f"<b>{proto}</b><br>{proto_total} CVE matches")

        for kw, rels in sorted(kw_data.items(), key=lambda x: sum(x[1].values()), reverse=True):
            kw_total = sum(rels.values())
            kw_id = f"{proto}/{kw}"

            # Keyword node
            ids.append(kw_id)
            labels.append(kw)
            parents.append(proto)
            values.append(kw_total)
            colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))
            hover_texts.append(f"<b>{kw}</b> ({proto})<br>{kw_total} matches")

            # Relation children inside each keyword
            rel_count = rels.get("Related", 0) + rels.get("Directly Related", 0)
            dep_count = rels.get("Dependent", 0)
            unr_count = rels.get("Unrelated", 0)

            for rel_name, count, color in [
                ("Related", rel_count, RELATION_COLORS["Related"]),
                ("Dependent", dep_count, RELATION_COLORS["Dependent"]),
                ("Unrelated", unr_count, RELATION_COLORS["Unrelated"]),
            ]:
                if count == 0:
                    continue
                rel_id = f"{proto}/{kw}/{rel_name}"
                ids.append(rel_id)
                labels.append(f"{rel_name}<br>{count}")
                parents.append(kw_id)
                values.append(count)
                colors.append(color)
                hover_texts.append(
                    f"<b>{kw}</b> ({proto})<br>{rel_name}: {count}/{kw_total} "
                    f"({100*count/kw_total:.0f}%)"
                )

    fig = go.Figure(go.Treemap(
        ids=ids,
        labels=labels,
        parents=parents,
        values=values,
        branchvalues="total",
        marker=dict(
            colors=colors,
            line=dict(width=2, color="white"),
        ),
        textinfo="label",
        textfont=dict(size=16, family="Arial Black", color="#2d3436"),
        hovertext=hover_texts,
        hoverinfo="text",
        textposition="middle center",
        maxdepth=3,
    ))

    fig.update_layout(
        title=dict(
            text="Expert Keyword Matches on Labeled Dataset (with ProtoCVE Relation)",
            font=dict(size=22, family="Arial Black"),
            x=0.5,
        ),
        width=1600,
        height=900,
        margin=dict(t=60, l=10, r=10, b=10),
    )

    Path("figures").mkdir(exist_ok=True)
    fig.write_html("figures/treemap_keyword_relation.html")
    print("  saved figures/treemap_keyword_relation.html")
    try:
        fig.write_image("figures/treemap_keyword_relation.png", scale=2)
        print("  saved figures/treemap_keyword_relation.png")
        fig.write_image("figures/treemap_keyword_relation.pdf")
        print("  saved figures/treemap_keyword_relation.pdf")
    except Exception as e:
        print(f"  (skipped static export: {e})")


def build_relation_treemap(match_results):
    """Build treemap: Protocol -> Keyword -> Relation type breakdown."""
    ids = []
    labels = []
    parents = []
    values = []
    colors = []
    hover_texts = []

    for proto in sorted(match_results.keys()):
        kw_data = match_results[proto]
        kw_data = {kw: rels for kw, rels in kw_data.items() if sum(rels.values()) > 0}
        if not kw_data:
            continue

        proto_total = sum(sum(rels.values()) for rels in kw_data.values())

        # Protocol node
        ids.append(proto)
        labels.append(proto)
        parents.append("")
        values.append(proto_total)
        colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))
        hover_texts.append(f"<b>{proto}</b><br>{proto_total} CVE matches")

        for kw, rels in sorted(kw_data.items(), key=lambda x: sum(x[1].values()), reverse=True):
            kw_total = sum(rels.values())
            kw_id = f"{proto}/{kw}"

            # Keyword node
            ids.append(kw_id)
            labels.append(kw)
            parents.append(proto)
            values.append(kw_total)
            colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))
            hover_texts.append(f"<b>{kw}</b> ({proto})<br>{kw_total} matches")

            # Relation children
            for rel in ["Directly Related", "Related", "Dependent", "Unrelated"]:
                count = rels.get(rel, 0)
                if count == 0:
                    continue
                rel_id = f"{proto}/{kw}/{rel}"
                ids.append(rel_id)
                labels.append(f"{rel}<br>{count}")
                parents.append(kw_id)
                values.append(count)
                colors.append(RELATION_COLORS.get(rel, "#cccccc"))
                hover_texts.append(
                    f"<b>{kw}</b> ({proto})<br>{rel}: {count}/{kw_total} "
                    f"({100*count/kw_total:.0f}%)"
                )

    fig = go.Figure(go.Treemap(
        ids=ids,
        labels=labels,
        parents=parents,
        values=values,
        branchvalues="total",
        marker=dict(
            colors=colors,
            line=dict(width=2, color="white"),
        ),
        textinfo="label",
        textfont=dict(size=14, family="Arial Black", color="#2d3436"),
        hovertext=hover_texts,
        hoverinfo="text",
        textposition="middle center",
        maxdepth=3,
    ))

    fig.update_layout(
        title=dict(
            text="Expert Keywords × ProtoCVE Relation on Labeled Dataset",
            font=dict(size=22, family="Arial Black"),
            x=0.5,
        ),
        width=1600,
        height=900,
        margin=dict(t=60, l=10, r=10, b=10),
    )

    Path("figures").mkdir(exist_ok=True)
    fig.write_html("figures/treemap_keyword_relation_breakdown.html")
    print("  saved figures/treemap_keyword_relation_breakdown.html")
    try:
        fig.write_image("figures/treemap_keyword_relation_breakdown.png", scale=2)
        print("  saved figures/treemap_keyword_relation_breakdown.png")
        fig.write_image("figures/treemap_keyword_relation_breakdown.pdf")
        print("  saved figures/treemap_keyword_relation_breakdown.pdf")
    except Exception as e:
        print(f"  (skipped static export: {e})")


def main():
    print("Loading expert keywords...")
    keywords = load_expert_keywords()
    print(f"  {sum(len(v) for v in keywords.values())} terms across {len(keywords)} protocols")

    print("Loading labeled dataset...")
    labeled = load_labeled_data()
    print(f"  {len(labeled)} labeled CVEs")

    print("Matching keywords to labeled CVEs...")
    results = match_keywords_to_labeled(keywords, labeled)

    # Print summary
    print(f"\n{'Keyword':<30} {'Protocol':<10} {'Total':>5} {'Related':>8} {'Dependent':>9} {'Unrelated':>9}")
    print("-" * 75)
    all_kws = []
    for proto, kw_data in results.items():
        for kw, rels in kw_data.items():
            total = sum(rels.values())
            if total > 0:
                all_kws.append((kw, proto, total, rels))

    all_kws.sort(key=lambda x: x[2], reverse=True)
    for kw, proto, total, rels in all_kws:
        rel = rels.get("Related", 0) + rels.get("Directly Related", 0)
        dep = rels.get("Dependent", 0)
        unr = rels.get("Unrelated", 0)
        print(f"{kw:<30} {proto:<10} {total:>5} {rel:>8} {dep:>9} {unr:>9}")

    print(f"\nTotal keywords with matches: {len(all_kws)}")

    # Generate both treemaps
    print("\nGenerating treemaps...")
    build_treemap(results)
    build_relation_treemap(results)


if __name__ == "__main__":
    main()
