#!/usr/bin/env python3
"""
Generate hierarchical treemap showing expert keyword prevalence across CVEs.
Protocols are parent groups, keywords are children sized by CVE match count.
"""

import json
import re
from pathlib import Path
from collections import defaultdict

import plotly.express as px
import plotly.io as pio

# Protocol color palette — distinct, colorblind-friendly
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

# Minimum CVE matches to include in treemap
MIN_MATCH_THRESHOLD = 20


def load_keywords():
    """Load expert keywords and products from expert_keywords.json."""
    with open("expert_keywords.json") as f:
        data = json.load(f)

    keywords = {}
    for proto, entry in data.items():
        terms = list(entry.get("keywords", []))
        terms.extend(entry.get("products", []))
        keywords[proto] = terms

    return keywords


def scan_cves_per_keyword(cve_dir: Path, keywords: dict):
    """
    Scan CVEs and count matches for each individual keyword.
    Returns dict: {protocol: {keyword: count}}
    """
    keyword_counts = defaultdict(lambda: defaultdict(int))

    keyword_patterns = {}
    for proto, kw_list in keywords.items():
        keyword_patterns[proto] = {}
        for kw in kw_list:
            escaped = re.escape(kw)
            pattern = re.compile(rf"\b{escaped}\b", re.IGNORECASE)
            keyword_patterns[proto][kw] = pattern

    processed = 0
    for json_file in cve_dir.rglob("*.json"):
        processed += 1
        if processed % 50000 == 0:
            print(f"  scanned {processed} files...")

        try:
            with open(json_file) as f:
                cve_data = json.load(f)

            if not isinstance(cve_data, dict):
                continue

            cna = cve_data.get("containers", {}).get("cna", {})
            if not cna:
                continue

            desc = ""
            descriptions = cna.get("descriptions", [])
            if descriptions:
                desc = descriptions[0].get("value", "").lower()

            products = []
            for a in cna.get("affected", []):
                vendor = a.get("vendor", "")
                product = a.get("product", "")
                if vendor:
                    products.append(vendor.lower())
                if product:
                    products.append(product.lower())
            products_text = " ".join(products)

            search_text = f"{desc} {products_text}"
            if not search_text.strip():
                continue

            for proto, patterns in keyword_patterns.items():
                for kw, pattern in patterns.items():
                    if pattern.search(search_text):
                        keyword_counts[proto][kw] += 1

        except (json.JSONDecodeError, KeyError, AttributeError):
            continue

    print(f"  scanned {processed} files total")
    return keyword_counts


def draw_treemap(keyword_counts: dict, output_prefix: str):
    """Draw hierarchical treemap with protocols as parents, keywords as children."""
    import plotly.graph_objects as go

    ids = []
    labels = []
    parents = []
    values = []
    colors = []
    hover_texts = []

    # Build protocol and keyword entries
    for proto, kw_counts in keyword_counts.items():
        filtered = {kw: int(c) for kw, c in kw_counts.items() if int(c) >= MIN_MATCH_THRESHOLD}
        if not filtered:
            continue
        total = sum(filtered.values())

        # Protocol parent node
        ids.append(proto)
        labels.append(proto)
        parents.append("")
        values.append(total)
        colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))
        hover_texts.append(f"<b>{proto}</b><br>{total:,} CVEs matched")

        # Keyword children
        for kw, count in sorted(filtered.items(), key=lambda x: x[1], reverse=True):
            kid = f"{proto}/{kw}"
            ids.append(kid)
            labels.append(f"{kw}<br>{count:,}")
            parents.append(proto)
            values.append(count)
            colors.append(PROTOCOL_COLORS.get(proto, "#cccccc"))
            hover_texts.append(f"<b>{kw}</b> ({proto})<br>{count:,} CVEs")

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
    ))

    fig.update_layout(
        title=dict(
            text="Expert Keyword Prevalence in CVE Corpus",
            font=dict(size=24, family="Arial Black"),
            x=0.5,
        ),
        width=1600,
        height=900,
        margin=dict(t=60, l=10, r=10, b=10),
    )

    # Save HTML, PNG, PDF
    html_path = f"figures/{output_prefix}.html"
    png_path = f"figures/{output_prefix}.png"
    pdf_path = f"figures/{output_prefix}.pdf"

    Path("figures").mkdir(exist_ok=True)
    fig.write_html(html_path)
    print(f"  saved {html_path}")

    try:
        fig.write_image(png_path, scale=2)
        print(f"  saved {png_path}")
        fig.write_image(pdf_path)
        print(f"  saved {pdf_path}")
    except Exception as e:
        print(f"  (skipped static export: {e})")


def main():
    # Check if cached results exist
    cache_path = Path("keyword_prevalence_data.json")
    if cache_path.exists():
        print("Loading cached keyword counts from keyword_prevalence_data.json...")
        with open(cache_path) as f:
            cached = json.load(f)
        keyword_counts = cached["keyword_counts"]
    else:
        keywords = load_keywords()
        print(f"Loaded keywords for {len(keywords)} protocols")
        cve_dir = Path("cvelistV5/cves")
        print(f"\nScanning {cve_dir} for individual keyword matches...")
        keyword_counts = scan_cves_per_keyword(cve_dir, keywords)

    # Print summary
    print("\nKeyword prevalence summary:")
    print(f"{'Keyword':<40} {'Protocol':<10} {'CVEs':<8}")
    print("-" * 60)

    all_keywords = []
    for proto, kw_counts in keyword_counts.items():
        for kw, count in kw_counts.items():
            all_keywords.append((kw, proto, int(count)))

    all_keywords.sort(key=lambda x: x[2], reverse=True)

    for kw, proto, count in all_keywords[:50]:
        print(f"{kw:<40} {proto:<10} {count:<8}")

    print(f"\nTotal keywords with matches: {sum(1 for _, _, c in all_keywords if c > 0)}")
    print(f"Total keywords (>= {MIN_MATCH_THRESHOLD}): {sum(1 for _, _, c in all_keywords if c >= MIN_MATCH_THRESHOLD)}")

    # Generate treemap
    print("\nGenerating treemap...")
    draw_treemap(keyword_counts, "treemap_keyword_prevalence")

    # Save detailed data
    output_data = {
        "keyword_counts": {
            proto: dict(kw_counts)
            for proto, kw_counts in keyword_counts.items()
        },
        "sorted_keywords": [
            {"keyword": kw, "protocol": proto, "count": count}
            for kw, proto, count in all_keywords
        ]
    }

    with open("keyword_prevalence_data.json", "w") as f:
        json.dump(output_data, f, indent=2)
    print(f"  saved keyword_prevalence_data.json")


if __name__ == "__main__":
    main()
