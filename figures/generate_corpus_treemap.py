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
    "Dependent Related": "#f39c12",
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
    """Load ProtoCVE results from enriched CSV (Related CVEs only)."""
    import json
    proto_relations = defaultdict(lambda: {'Directly Related': 0, 'Dependent Related': 0})

    # Map CSV values to display names (exclude Unrelated)
    rel_map = {'Directly Related': 'Directly Related', 'Dependent': 'Dependent Related'}

    # Try multiple paths for the complete corpus results CSV
    csv_paths = [
        '../output_full_corpus/pass2/pass2_results.csv',
        '../../ProtoCVE/output_full_corpus/pass2/pass2_results.csv',
    ]
    csv_path = None
    for p in csv_paths:
        if Path(p).exists():
            csv_path = p
            break
    if not csv_path:
        raise FileNotFoundError("Cannot find pass2_results.csv or enriched CSV")

    with open(csv_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get('predicted_protocols'):
                # Handle JSON format ["proto1", "proto2"] or pipe-delimited
                protos_raw = row['predicted_protocols']
                if protos_raw.startswith('['):
                    try:
                        protos = json.loads(protos_raw)
                    except json.JSONDecodeError:
                        protos = []
                else:
                    protos = protos_raw.split('|')

                for proto in protos:
                    if proto and proto != 'Unknown':
                        rel = rel_map.get(row.get('predicted_relation'))
                        if rel:
                            proto_relations[proto][rel] += 1

    return proto_relations


def build_treemap(proto_relations, top_n=6):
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
        dep_pct = 100 * rels['Dependent Related'] / proto_total if proto_total else 0

        hover_texts.append(
            f"<b>{proto}</b><br>"
            f"Total: {proto_total:,} CVEs<br>"
            f"Directly Related: {rels['Directly Related']:,} ({rel_pct:.1f}%)<br>"
            f"Dependent Related: {rels['Dependent Related']:,} ({dep_pct:.1f}%)"
        )

        # Relation children
        for rel_name in ["Directly Related", "Dependent Related"]:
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
        textfont=dict(size=18, family="Arial Black", color="#2d3436"),
        hovertext=hover_texts,
        hoverinfo="text",
        textposition="middle center",
        maxdepth=2,
    ))

    fig.update_layout(
        width=1400,
        height=400,
        margin=dict(t=10, l=10, r=10, b=30),
    )

    # Add legend annotation
    fig.add_annotation(
        text="<b>Legend:</b> <span style='color:#2ecc71'>■</span> Directly Related  "
             "<span style='color:#f39c12'>■</span> Dependent Related",
        xref="paper", yref="paper",
        x=0.5, y=-0.04,
        showarrow=False,
        font=dict(size=16),
    )

    out_dir = Path(__file__).parent.parent.parent / "paper" / "figures"
    out_dir.mkdir(parents=True, exist_ok=True)
    fig.write_html(out_dir / "fig_corpus_protocol_treemap.html")
    print(f"  saved {out_dir}/fig_corpus_protocol_treemap.html")
    try:
        fig.write_image(out_dir / "fig_corpus_protocol_treemap.png", scale=2)
        print(f"  saved {out_dir}/fig_corpus_protocol_treemap.png")
        fig.write_image(out_dir / "fig_corpus_protocol_treemap.pdf")
        print(f"  saved {out_dir}/fig_corpus_protocol_treemap.pdf")
    except Exception as e:
        print(f"  (skipped static export: {e})")


def print_summary(proto_relations):
    """Print summary statistics (Related CVEs only)."""
    total_cves = sum(sum(r.values()) for r in proto_relations.values())
    total_related = sum(r['Directly Related'] for r in proto_relations.values())
    total_dependent = sum(r['Dependent Related'] for r in proto_relations.values())

    print(f"\n=== CORPUS-WIDE PROTOCVE STATISTICS (Related Only) ===")
    print(f"Total Related CVEs (protocol-CVE pairs): {total_cves:,}")
    print(f"Unique protocols: {len(proto_relations)}")
    print(f"\nRelation distribution:")
    print(f"  Directly Related: {total_related:,} ({100*total_related/total_cves:.1f}%)")
    print(f"  Dependent Related:        {total_dependent:,} ({100*total_dependent/total_cves:.1f}%)")

    print(f"\nTop 15 protocols:")
    sorted_protos = sorted(
        proto_relations.items(),
        key=lambda x: sum(x[1].values()),
        reverse=True
    )[:15]
    print(f"{'Protocol':<15} {'Total':>8} {'Directly Related':>16} {'Dependent Related':>10}")
    print("-" * 55)
    for proto, rels in sorted_protos:
        total = sum(rels.values())
        print(f"{proto:<15} {total:>8,} {rels['Directly Related']:>16,} {rels['Dependent Related']:>10,}")


def main():
    print("Loading ProtoCVE corpus results...")
    proto_relations = load_corpus_data()

    print_summary(proto_relations)

    print("\nGenerating treemap...")
    build_treemap(proto_relations)


if __name__ == "__main__":
    main()