#!/usr/bin/env python3
"""
Run ProtoCVE evaluation on test datasets:
1. Negative examples (should be classified as Unrelated or no protocols)
2. Recent CVEs (2024-2026) for timeliness analysis

Generates HTML report for verification.
"""

import csv
import json
import sys
from pathlib import Path
from datetime import datetime
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from openai import OpenAI
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY

# Paths
DATA_DIR = Path(__file__).parent.parent / "data"
OUTPUT_DIR = Path(__file__).parent.parent / "output" / "evaluation_tests"
NEGATIVE_EXAMPLES = DATA_DIR / "negative_examples.csv"
RECENT_CVES = DATA_DIR / "recent_cves_test.csv"

# Config
MODEL = "gpt-4o-mini"
MAX_WORKERS = 5
SAMPLE_SIZE = 50  # Process a sample for quick verification


def detect_protocols(client: OpenAI, cve_id: str, description: str) -> dict:
    """Run Phase 1 protocol detection on a CVE."""
    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
                {
                    "role": "user",
                    "content": USER_PROMPT_DISCOVERY.format(
                        cve_id=cve_id,
                        description=description,
                    ),
                },
            ],
            temperature=0,
            max_tokens=256,
        )
        content = response.choices[0].message.content.strip()

        # Parse JSON response
        if content.startswith("```"):
            content = content.split("```")[1]
            if content.startswith("json"):
                content = content[4:]

        result = json.loads(content)
        return {
            "cve_id": cve_id,
            "protocols": result.get("protocols", []),
            "success": True,
            "error": None,
        }
    except Exception as e:
        return {
            "cve_id": cve_id,
            "protocols": [],
            "success": False,
            "error": str(e),
        }


def load_negative_examples(limit: int = None) -> list[dict]:
    """Load negative examples CSV."""
    records = []
    with open(NEGATIVE_EXAMPLES, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(
                {
                    "cve_id": row["CVE-ID"],
                    "description": row["Description"],
                    "source": row.get("Source", ""),
                    "expected": row.get("Expected-Relation", "Unrelated"),
                }
            )
            if limit and len(records) >= limit:
                break
    return records


def load_recent_cves(limit: int = None) -> list[dict]:
    """Load recent CVEs CSV."""
    records = []
    with open(RECENT_CVES, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(
                {
                    "cve_id": row["CVE-ID"],
                    "description": row["Description"],
                    "detected_protocol": row.get("Detected-Protocol", ""),
                    "year": row.get("Year", ""),
                }
            )
            if limit and len(records) >= limit:
                break
    return records


def run_detection(client: OpenAI, records: list[dict], desc: str) -> list[dict]:
    """Run protocol detection on a list of records."""
    results = []
    total = len(records)

    print(f"\nRunning {desc} ({total} CVEs)...")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(detect_protocols, client, r["cve_id"], r["description"]): r
            for r in records
        }

        for i, future in enumerate(as_completed(futures), 1):
            original = futures[future]
            result = future.result()
            result["original"] = original
            results.append(result)

            if i % 10 == 0:
                print(f"  Processed {i}/{total}...")

    return results


def generate_html_report(
    negative_results: list[dict],
    recent_results: list[dict],
    output_path: Path,
):
    """Generate HTML report for verification."""

    # Analyze negative examples
    neg_with_protocols = [r for r in negative_results if r["protocols"]]
    neg_without_protocols = [r for r in negative_results if not r["protocols"]]
    neg_errors = [r for r in negative_results if not r["success"]]

    neg_fp_rate = (
        len(neg_with_protocols) / len(negative_results) * 100 if negative_results else 0
    )

    # Analyze recent CVEs
    recent_with_protocols = [r for r in recent_results if r["protocols"]]
    recent_protocol_counts = Counter()
    for r in recent_with_protocols:
        for p in r["protocols"]:
            recent_protocol_counts[p] += 1

    recent_by_year = {}
    for r in recent_results:
        year = r["original"].get("year", "unknown")
        if year not in recent_by_year:
            recent_by_year[year] = {"total": 0, "with_protocols": 0}
        recent_by_year[year]["total"] += 1
        if r["protocols"]:
            recent_by_year[year]["with_protocols"] += 1

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ProtoCVE Evaluation Report</title>
    <style>
        :root {{
            --bg: #0d1117;
            --bg2: #161b22;
            --bg3: #21262d;
            --text: #c9d1d9;
            --text2: #8b949e;
            --accent: #58a6ff;
            --success: #3fb950;
            --warning: #d29922;
            --danger: #f85149;
            --border: #30363d;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: var(--bg);
            color: var(--text);
            padding: 2rem;
            line-height: 1.6;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{ margin-bottom: 0.5rem; }}
        h2 {{ margin: 2rem 0 1rem; color: var(--accent); }}
        h3 {{ margin: 1.5rem 0 0.75rem; }}
        .subtitle {{ color: var(--text2); margin-bottom: 2rem; }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        .stat-card {{
            background: var(--bg2);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            text-align: center;
        }}
        .stat-value {{
            font-size: 2rem;
            font-weight: bold;
        }}
        .stat-value.success {{ color: var(--success); }}
        .stat-value.warning {{ color: var(--warning); }}
        .stat-value.danger {{ color: var(--danger); }}
        .stat-label {{ color: var(--text2); font-size: 0.875rem; }}

        .section {{
            background: var(--bg2);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
        }}
        th, td {{
            padding: 0.75rem;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }}
        th {{
            background: var(--bg3);
            font-weight: 600;
            color: var(--text2);
            font-size: 0.75rem;
            text-transform: uppercase;
        }}
        tr:hover td {{ background: var(--bg3); }}

        .cve-id {{ font-family: monospace; color: var(--accent); }}
        .protocol-tag {{
            display: inline-block;
            background: var(--bg3);
            padding: 0.125rem 0.5rem;
            border-radius: 4px;
            font-size: 0.75rem;
            margin: 0.125rem;
        }}
        .fp {{ color: var(--danger); }}
        .tn {{ color: var(--success); }}

        .desc {{
            max-width: 500px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            font-size: 0.875rem;
            color: var(--text2);
        }}

        .bar {{
            height: 20px;
            background: var(--bg3);
            border-radius: 4px;
            overflow: hidden;
            margin: 0.5rem 0;
        }}
        .bar-fill {{
            height: 100%;
            background: var(--accent);
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>ProtoCVE Evaluation Report</h1>
        <p class="subtitle">Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")} | Model: {MODEL}</p>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{len(negative_results)}</div>
                <div class="stat-label">Negative Examples Tested</div>
            </div>
            <div class="stat-card">
                <div class="stat-value {"danger" if neg_fp_rate > 10 else "warning" if neg_fp_rate > 5 else "success"}">{neg_fp_rate:.1f}%</div>
                <div class="stat-label">False Positive Rate</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{len(recent_results)}</div>
                <div class="stat-label">Recent CVEs Tested</div>
            </div>
            <div class="stat-card">
                <div class="stat-value success">{len(recent_with_protocols)}</div>
                <div class="stat-label">With Detected Protocols</div>
            </div>
        </div>

        <h2>1. Negative Examples Analysis (False Positive Test)</h2>
        <div class="section">
            <p>These CVEs should NOT have network protocols detected (local vulnerabilities, non-network CWEs).</p>
            <p><strong>Goal:</strong> False positive rate &lt; 5%</p>

            <h3>Summary</h3>
            <ul>
                <li>Total tested: {len(negative_results)}</li>
                <li>Correctly identified as no-protocol (True Negatives): <span class="tn">{len(neg_without_protocols)}</span></li>
                <li>Incorrectly detected protocols (False Positives): <span class="fp">{len(neg_with_protocols)}</span></li>
                <li>Errors: {len(neg_errors)}</li>
            </ul>

            <h3>False Positives (CVEs incorrectly assigned protocols)</h3>
            <table>
                <thead>
                    <tr>
                        <th>CVE ID</th>
                        <th>Detected Protocols</th>
                        <th>Source</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
"""

    for r in neg_with_protocols[:20]:  # Show first 20
        protocols = " ".join(
            f'<span class="protocol-tag">{p}</span>' for p in r["protocols"]
        )
        desc = (
            r["original"]["description"][:100] + "..."
            if len(r["original"]["description"]) > 100
            else r["original"]["description"]
        )
        html += f"""
                    <tr>
                        <td class="cve-id">{r["cve_id"]}</td>
                        <td>{protocols}</td>
                        <td>{r["original"].get("source", "")}</td>
                        <td class="desc">{desc}</td>
                    </tr>
"""

    if len(neg_with_protocols) > 20:
        html += f'<tr><td colspan="4" style="text-align:center;color:var(--text2)">... and {len(neg_with_protocols) - 20} more</td></tr>'

    html += """
                </tbody>
            </table>
        </div>

        <h2>2. Recent CVEs Analysis (Timeliness Test)</h2>
        <div class="section">
            <p>CVEs from 2024-2026 to test performance on vulnerabilities that post-date model training.</p>

            <h3>Detection Rate by Year</h3>
            <table>
                <thead>
                    <tr>
                        <th>Year</th>
                        <th>Total CVEs</th>
                        <th>With Protocols</th>
                        <th>Detection Rate</th>
                    </tr>
                </thead>
                <tbody>
"""

    for year in sorted(recent_by_year.keys()):
        stats = recent_by_year[year]
        rate = (
            stats["with_protocols"] / stats["total"] * 100 if stats["total"] > 0 else 0
        )
        html += f"""
                    <tr>
                        <td>{year}</td>
                        <td>{stats["total"]}</td>
                        <td>{stats["with_protocols"]}</td>
                        <td>
                            <div class="bar"><div class="bar-fill" style="width:{rate}%"></div></div>
                            {rate:.1f}%
                        </td>
                    </tr>
"""

    html += """
                </tbody>
            </table>

            <h3>Protocol Distribution in Recent CVEs</h3>
            <table>
                <thead>
                    <tr>
                        <th>Protocol</th>
                        <th>Count</th>
                        <th>Percentage</th>
                    </tr>
                </thead>
                <tbody>
"""

    total_protocols = sum(recent_protocol_counts.values())
    for proto, count in recent_protocol_counts.most_common(15):
        pct = count / total_protocols * 100 if total_protocols > 0 else 0
        html += f"""
                    <tr>
                        <td><span class="protocol-tag">{proto}</span></td>
                        <td>{count}</td>
                        <td>{pct:.1f}%</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>

            <h3>Sample Recent CVE Classifications</h3>
            <table>
                <thead>
                    <tr>
                        <th>CVE ID</th>
                        <th>Year</th>
                        <th>Detected Protocols</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
"""

    for r in recent_with_protocols[:15]:
        protocols = " ".join(
            f'<span class="protocol-tag">{p}</span>' for p in r["protocols"]
        )
        desc = (
            r["original"]["description"][:80] + "..."
            if len(r["original"]["description"]) > 80
            else r["original"]["description"]
        )
        html += f"""
                    <tr>
                        <td class="cve-id">{r["cve_id"]}</td>
                        <td>{r["original"].get("year", "")}</td>
                        <td>{protocols}</td>
                        <td class="desc">{desc}</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>
        </div>

        <h2>3. Recommendations</h2>
        <div class="section">
            <ul>
"""

    if neg_fp_rate < 5:
        html += '<li class="tn">False positive rate is acceptable (&lt;5%)</li>'
    else:
        html += f'<li class="fp">False positive rate ({neg_fp_rate:.1f}%) exceeds 5% target - review false positives above</li>'

    html += """
                <li>Manually verify a sample of false positives to confirm they are truly non-protocol CVEs</li>
                <li>Manually verify a sample of recent CVE classifications for accuracy</li>
                <li>Add verified samples to the paper's evaluation section</li>
            </ul>
        </div>
    </div>
</body>
</html>
"""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"\nHTML report saved to: {output_path}")
    return html


def main():
    print("=" * 60)
    print("ProtoCVE Evaluation Tests")
    print("=" * 60)

    # Initialize OpenAI client
    client = OpenAI()

    # Load data
    print(f"\nLoading negative examples from {NEGATIVE_EXAMPLES}...")
    negative_records = load_negative_examples(limit=SAMPLE_SIZE)
    print(f"  Loaded {len(negative_records)} records")

    print(f"\nLoading recent CVEs from {RECENT_CVES}...")
    recent_records = load_recent_cves(limit=SAMPLE_SIZE)
    print(f"  Loaded {len(recent_records)} records")

    # Run detection
    negative_results = run_detection(client, negative_records, "Negative Examples")
    recent_results = run_detection(client, recent_records, "Recent CVEs")

    # Generate report
    output_path = OUTPUT_DIR / "evaluation_report.html"
    html = generate_html_report(negative_results, recent_results, output_path)

    # Print summary
    neg_fp = len([r for r in negative_results if r["protocols"]])
    print(f"\n{'=' * 60}")
    print("SUMMARY")
    print(f"{'=' * 60}")
    print(
        f"Negative Examples: {neg_fp}/{len(negative_results)} false positives ({neg_fp / len(negative_results) * 100:.1f}%)"
    )
    print(
        f"Recent CVEs: {len([r for r in recent_results if r['protocols']])}/{len(recent_results)} with protocols"
    )
    print(f"\nReport: {output_path}")

    return html


if __name__ == "__main__":
    main()
