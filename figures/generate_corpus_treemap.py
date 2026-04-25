#!/usr/bin/env python3
"""
Generate treemap of ProtoCVE results on the full CVE corpus,
showing protocol distribution with relation breakdown.
"""

import csv
from pathlib import Path
from collections import defaultdict

import plotly.graph_objects as go

RELATION_COLORS = {
    "Directly Related": "#2ecc71",
    "Dependent": "#f39c12",
    "Unrelated": "#e74c3c",
}

PROTOCOL_COLORS = {
    "HTTP": "#3498db",
    "SSL": "#8fcaca",
    "DNS": "#95b8d1",
    "FTP": "#e2cfc4",
    "SSH": "#d4a5a5",
    "TCP": "#a0c4ff",
    "Bluetooth": "#c3b1e1",
    "IPv6": "#b5ead7",
    "MySQL": "#f6c6a8",
    "SMTP": "#f7d9c4",
    "LDAP": "#f9b4c4",
    "SIP": "#a8d8ea",
    "SNMP": "#dfe6e9",
    "SMB": "#ffeaa7",
    "DHCP": "#b5ead7",
}


def load_corpus_data():
    """Load ProtoCVE results from enriched CSV."""
    proto_relations = defaultdict(lambda: {'Directly Related': 0, 'Dependent': 0, 'Unrelated': 0})

    # Map CSV values to display names
    rel_map = {'Related': 'Directly Related', 'Dependent': 'Dependent', 'Unrelated': 'Unrelated'}

    with open('classifications_all_cvelistv5_enriched.csv') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row['predicted_protocols']:
                for proto in row['predicted_protocols'].split('|'):
                    if proto and proto != 'Unknown':
                        rel = rel_map.get(row['predicted_relation'])
                        if rel:
                            proto_relations[proto][rel] += 1

    return proto_relations


def build_treemap(proto_relations, top_n=10):
    """Build hierarchical treemap: Protocol -> Relation breakdown."""
    ids = []
    labels = []
    parents = []
    values = []
    colors = []
    hover_texts = []

    # Calculate grand total from ALL protocols (full corpus)
    grand_total = sum(sum(rels.values()) for rels in proto_relations.values())

    # Sort protocols by total count
    sorted_protos = sorted(
        proto_relations.items(),
        key=lambda x: sum(x[1].values()),
        reverse=True
    )[:top_n]

    for proto, rels in sorted_protos:
        proto_total = sum(rels.values())
        proto_pct = 100 * proto_total / grand_total if grand_total else 0

        # Protocol node
        ids.append(proto)
        labels.append(f"{proto} ({proto_pct:.1f}%)")
        parents.append("")
        values.append(proto_total)
        colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))

        rel_pct = 100 * rels['Directly Related'] / proto_total if proto_total else 0
        dep_pct = 100 * rels['Dependent'] / proto_total if proto_total else 0
        unr_pct = 100 * rels['Unrelated'] / proto_total if proto_total else 0

        hover_texts.append(
            f"<b>{proto}</b><br>"
            f"Total: {proto_total:,} CVEs<br>"
            f"Directly Related: {rels['Directly Related']:,} ({rel_pct:.1f}%)<br>"
            f"Dependent: {rels['Dependent']:,} ({dep_pct:.1f}%)<br>"
            f"Unrelated: {rels['Unrelated']:,} ({unr_pct:.1f}%)"
        )

        # Relation children
        for rel_name in ["Directly Related", "Dependent", "Unrelated"]:
            count = rels.get(rel_name, 0)
            if count == 0:
                continue
            rel_id = f"{proto}/{rel_name}"
            pct = 100 * count / proto_total

            ids.append(rel_id)
            labels.append(f"{rel_name}<br>{count:,}")
            parents.append(proto)
            values.append(count)
            colors.append(RELATION_COLORS[rel_name])
            hover_texts.append(
                f"<b>{proto}</b><br>"
                f"{rel_name}: {count:,} ({pct:.1f}%)"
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
        maxdepth=2,
    ))

    fig.update_layout(
        title=dict(
            text="ProtoCVE: Protocol Distribution with Relation Breakdown (Top 10 Protocols)",
            font=dict(size=20, family="Arial Black"),
            x=0.5,
        ),
        width=1400,
        height=800,
        margin=dict(t=60, l=10, r=10, b=10),
    )

    # Add legend annotation
    fig.add_annotation(
        text="<b>Legend:</b> <span style='color:#2ecc71'>■</span> Directly Related  "
             "<span style='color:#f39c12'>■</span> Dependent  "
             "<span style='color:#e74c3c'>■</span> Unrelated",
        xref="paper", yref="paper",
        x=0.5, y=-0.02,
        showarrow=False,
        font=dict(size=14),
    )

    Path("paper/figures").mkdir(exist_ok=True)
    fig.write_html("paper/figures/fig_corpus_protocol_treemap.html")
    print("  saved paper/figures/fig_corpus_protocol_treemap.html")
    try:
        fig.write_image("paper/figures/fig_corpus_protocol_treemap.png", scale=2)
        print("  saved paper/figures/fig_corpus_protocol_treemap.png")
        fig.write_image("paper/figures/fig_corpus_protocol_treemap.pdf")
        print("  saved paper/figures/fig_corpus_protocol_treemap.pdf")
    except Exception as e:
        print(f"  (skipped static export: {e})")


def print_summary(proto_relations):
    """Print summary statistics."""
    total_cves = sum(sum(r.values()) for r in proto_relations.values())
    total_related = sum(r['Directly Related'] for r in proto_relations.values())
    total_dependent = sum(r['Dependent'] for r in proto_relations.values())
    total_unrelated = sum(r['Unrelated'] for r in proto_relations.values())

    print(f"\n=== CORPUS-WIDE PROTOCVE STATISTICS ===")
    print(f"Total CVEs with protocol identified: {total_cves:,}")
    print(f"Unique protocols: {len(proto_relations)}")
    print(f"\nRelation distribution:")
    print(f"  Directly Related:   {total_related:,} ({100*total_related/total_cves:.1f}%)")
    print(f"  Dependent: {total_dependent:,} ({100*total_dependent/total_cves:.1f}%)")
    print(f"  Unrelated: {total_unrelated:,} ({100*total_unrelated/total_cves:.1f}%)")

    print(f"\nTop 15 protocols:")
    sorted_protos = sorted(
        proto_relations.items(),
        key=lambda x: sum(x[1].values()),
        reverse=True
    )[:15]
    print(f"{'Protocol':<15} {'Total':>8} {'Directly Related':>8} {'Dependent':>9} {'Unrelated':>9}")
    print("-" * 55)
    for proto, rels in sorted_protos:
        total = sum(rels.values())
        print(f"{proto:<15} {total:>8,} {rels['Directly Related']:>8,} {rels['Dependent']:>9,} {rels['Unrelated']:>9,}")


def main():
    print("Loading ProtoCVE corpus results...")
    proto_relations = load_corpus_data()

    print_summary(proto_relations)

    print("\nGenerating treemap...")
    build_treemap(proto_relations)


if __name__ == "__main__":
    main()