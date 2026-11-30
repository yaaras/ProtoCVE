#!/usr/bin/env python3
"""
LLM-assisted classification for ProtoCVE evaluation datasets.

This script runs ProtoCVE's full pipeline (Phase 1 + Phase 2) on test datasets
and generates pre-labels for human verification.

Methodology (for paper documentation):
=======================================

1. PROTOCOL DETECTION (Phase 1)
   - Uses zero-shot prompt with in-context formatting guidance
   - Detects all network protocols mentioned or implied by CVE description
   - Output: JSON list of protocols (e.g., ["HTTP", "TLS"])

2. RELATION & ORIGIN CLASSIFICATION (Phase 2)
   - Uses few-shot chain-of-thought prompting
   - For each detected protocol, classifies:
     * Relation: Directly-Related (DR) | Dependent-Related (DP) | Unrelated (UN)
     * Origin: Implementation (IM) | Logic (LG)
   - Output: Protocol Vector (e.g., "PV:1.0/HTTP:DR.IM")

3. NEGATIVE EXAMPLE VALIDATION
   - CVEs from non-network CWE categories (CWE-22, CWE-269, CWE-416, etc.)
   - Expected: No protocols detected (false positive test)
   - Metric: False Positive Rate = % incorrectly assigned protocols

4. TIMELINESS VALIDATION
   - CVEs from 2024-2026 (post-model training cutoff)
   - Tests generalization to unseen vulnerabilities
   - Metric: Accuracy vs. manually verified ground truth

Prompts Used:
=============
See PROMPTS section below for exact prompt text used in evaluation.
"""

import csv
import json
import sys
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from openai import OpenAI

# ============================================================================
# PROMPTS - Document these in paper appendix
# ============================================================================

# Phase 1: Protocol Detection Prompt
PHASE1_SYSTEM_PROMPT = """You are an expert security analyst specializing in network protocols and CVE analysis.

Your task is to identify ALL network protocols that are relevant to a given CVE description.

NETWORK PROTOCOLS include:
- Transport layer: TCP, UDP
- Application layer: HTTP, HTTPS, DNS, DHCP, FTP, SSH, SMTP, POP3, IMAP, SNMP, NTP, SIP, RDP, SMB, LDAP, BGP, MQTT, etc.
- Security protocols: SSL, TLS, IPsec, WPA, WPA2
- Network/Link layer: ICMP, ARP, IPv4, IPv6

IMPORTANT:
- Infer protocols from context (e.g., "web server" implies HTTP, "mail server" implies SMTP)
- Include protocols mentioned explicitly AND those implied by the software type
- If no network protocols are relevant, return an empty list
- Output ONLY valid JSON

Example reasoning:
- "SQL injection in a WordPress plugin" -> ["HTTP", "HTTPS"] (web application)
- "Buffer overflow in BIND DNS server" -> ["DNS"] (DNS server software)
- "Local privilege escalation via sudo" -> [] (no network protocol involved)
- "Memory corruption in network driver" -> [] (driver-level, not protocol-level)
"""

PHASE1_USER_PROMPT = """Analyze this CVE and identify all relevant network protocols:

CVE-ID: {cve_id}
Description: {description}

Return a JSON object with this exact format:
{{"protocols": ["PROTOCOL1", "PROTOCOL2", ...]}}

If no network protocols are relevant, return:
{{"protocols": []}}
"""

# Phase 2: Classification Prompt
PHASE2_SYSTEM_PROMPT = """You are an expert security analyst classifying the relationship between CVEs and network protocols.

For each CVE-protocol pair, determine:

1. RELATIONSHIP (how the CVE relates to the protocol):
   - Directly-Related (DR): The vulnerability is IN the protocol implementation itself
     Example: Buffer overflow in DNS parsing code
   - Dependent-Related (DP): The vulnerability uses the protocol but isn't in protocol code
     Example: SQL injection in web app (uses HTTP but flaw is in SQL handling)
   - Unrelated (UN): The protocol is mentioned but vulnerability doesn't involve it
     Example: CVE mentions "download via HTTP" but flaw is in file parsing

2. ORIGIN (root cause of the flaw):
   - Implementation (IM): Bug in code implementing the protocol/feature
     Example: Buffer overflow, memory corruption, input validation error
   - Logic (LG): Flaw in protocol specification or design logic
     Example: Protocol allows downgrade attacks by design, timing oracle

Provide chain-of-thought reasoning before your classification.
"""

PHASE2_USER_PROMPT = """CVE-ID: {cve_id}
Protocol: {protocol}
Description: {description}

Classify this CVE-protocol relationship.

Respond with JSON:
{{
  "reasoning": "Step-by-step analysis of how this CVE relates to {protocol}...",
  "relationship": "Directly-Related" | "Dependent-Related" | "Unrelated",
  "origin": "Implementation" | "Logic"
}}
"""

# Negative Example Verification Prompt (for false positive analysis)
NEGATIVE_VERIFICATION_PROMPT = """You are an expert security analyst.

Analyze this CVE and determine if it involves ANY network protocol communication.

CVE-ID: {cve_id}
Description: {description}

A CVE involves network protocols if:
- It affects how data is transmitted over a network
- It's in software that processes network traffic (servers, clients, firewalls)
- The vulnerability requires network access to exploit (not just "downloadable" files)

A CVE does NOT involve network protocols if:
- It's purely local (privilege escalation, local file access)
- Network is only incidental (attacker "downloads" malicious file)
- It affects UI, local storage, or offline functionality

Respond with JSON:
{{
  "reasoning": "Analysis of whether network protocols are involved...",
  "involves_network_protocol": true | false,
  "protocols_if_any": ["PROTOCOL1", ...] or []
}}
"""

# ============================================================================
# CONFIGURATION
# ============================================================================

DATA_DIR = Path(__file__).parent.parent / "data"
OUTPUT_DIR = Path(__file__).parent.parent / "output" / "evaluation_classification"

NEGATIVE_EXAMPLES = (
    DATA_DIR / "negative_examples_filtered.csv"
)  # Only NVD negative CWE samples
RECENT_CVES = DATA_DIR / "recent_cves_test.csv"
ACADEMIC_VALIDATION = DATA_DIR / "academic_validation_cves.csv"

MODEL = "gpt-4o-mini"
MAX_WORKERS = 5


def parse_json_response(content: str) -> dict:
    """Parse JSON from model response, handling markdown code blocks."""
    content = content.strip()
    if content.startswith("```"):
        lines = content.split("\n")
        # Remove first line (```json) and last line (```)
        content = (
            "\n".join(lines[1:-1])
            if lines[-1] == "```"
            else "\n".join(lines[1:]).rstrip("`")
        )
    return json.loads(content)


def run_phase1(client: OpenAI, cve_id: str, description: str) -> dict:
    """Run Phase 1: Protocol Detection."""
    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": PHASE1_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": PHASE1_USER_PROMPT.format(
                        cve_id=cve_id,
                        description=description,
                    ),
                },
            ],
            temperature=0,
            max_tokens=256,
        )
        result = parse_json_response(response.choices[0].message.content)
        return {
            "success": True,
            "protocols": result.get("protocols", []),
            "error": None,
        }
    except Exception as e:
        return {"success": False, "protocols": [], "error": str(e)}


def run_phase2(client: OpenAI, cve_id: str, protocol: str, description: str) -> dict:
    """Run Phase 2: Relation & Origin Classification."""
    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": PHASE2_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": PHASE2_USER_PROMPT.format(
                        cve_id=cve_id,
                        protocol=protocol,
                        description=description,
                    ),
                },
            ],
            temperature=0,
            max_tokens=512,
        )
        result = parse_json_response(response.choices[0].message.content)
        return {
            "success": True,
            "reasoning": result.get("reasoning", ""),
            "relationship": result.get("relationship", ""),
            "origin": result.get("origin", ""),
            "error": None,
        }
    except Exception as e:
        return {
            "success": False,
            "reasoning": "",
            "relationship": "",
            "origin": "",
            "error": str(e),
        }


def verify_negative(client: OpenAI, cve_id: str, description: str) -> dict:
    """Verify whether a CVE truly doesn't involve network protocols."""
    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": "You are an expert security analyst."},
                {
                    "role": "user",
                    "content": NEGATIVE_VERIFICATION_PROMPT.format(
                        cve_id=cve_id,
                        description=description,
                    ),
                },
            ],
            temperature=0,
            max_tokens=512,
        )
        result = parse_json_response(response.choices[0].message.content)
        return {
            "success": True,
            "involves_network": result.get("involves_network_protocol", False),
            "protocols": result.get("protocols_if_any", []),
            "reasoning": result.get("reasoning", ""),
            "error": None,
        }
    except Exception as e:
        return {
            "success": False,
            "involves_network": None,
            "protocols": [],
            "reasoning": "",
            "error": str(e),
        }


def classify_cve(
    client: OpenAI, record: dict, verify_negative_examples: bool = False
) -> dict:
    """Full classification pipeline for a single CVE."""
    cve_id = record.get("cve_id") or record.get("CVE-ID")
    description = record.get("description") or record.get("Description")

    result = {
        "cve_id": cve_id,
        "description": description[:200] + "..."
        if len(description) > 200
        else description,
        "original_record": record,
    }

    # Phase 1: Detect protocols
    phase1 = run_phase1(client, cve_id, description)
    result["phase1"] = phase1

    if not phase1["success"]:
        result["protocol_vector"] = "ERROR"
        result["classifications"] = []
        return result

    protocols = phase1["protocols"]
    result["detected_protocols"] = protocols

    # If no protocols detected
    if not protocols:
        result["protocol_vector"] = "NONE"
        result["classifications"] = []

        # For negative examples, verify this is truly non-network
        if verify_negative_examples:
            verify = verify_negative(client, cve_id, description)
            result["negative_verification"] = verify

        return result

    # Phase 2: Classify each protocol
    classifications = []
    pv_parts = []

    for proto in protocols:
        phase2 = run_phase2(client, cve_id, proto, description)
        classifications.append(
            {
                "protocol": proto,
                **phase2,
            }
        )

        if phase2["success"]:
            rel = phase2["relationship"]
            origin = phase2["origin"]

            # Convert to PV format
            rel_code = {
                "Directly-Related": "DR",
                "Dependent-Related": "DP",
                "Unrelated": "UN",
            }.get(rel, "UN")
            origin_code = {"Implementation": "IM", "Logic": "LG"}.get(origin, "IM")
            proto_code = proto.upper().replace("/", "").replace("-", "")[:8]

            pv_parts.append(f"{proto_code}:{rel_code}.{origin_code}")

    result["classifications"] = classifications
    result["protocol_vector"] = f"PV:1.0/{'/'.join(pv_parts)}" if pv_parts else "ERROR"

    return result


def load_csv(path: Path) -> list[dict]:
    """Load CSV file."""
    records = []
    if not path.exists():
        return records

    with open(path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(row)

    return records


def classify_dataset(
    client: OpenAI, records: list[dict], name: str, verify_negatives: bool = False
) -> list[dict]:
    """Classify all records in a dataset."""
    results = []
    total = len(records)

    print(f"\nClassifying {name} ({total} CVEs)...")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(classify_cve, client, r, verify_negatives): r
            for r in records
        }

        for i, future in enumerate(as_completed(futures), 1):
            result = future.result()
            results.append(result)

            if i % 10 == 0 or i == total:
                print(f"  Processed {i}/{total}...")

    return results


def generate_html_report(
    negative_results: list[dict],
    recent_results: list[dict],
    academic_results: list[dict],
    output_path: Path,
) -> str:
    """Generate detailed HTML report with methodology documentation."""

    # Analyze negative examples
    neg_with_protocols = [r for r in negative_results if r.get("detected_protocols")]
    neg_without_protocols = [
        r for r in negative_results if not r.get("detected_protocols")
    ]

    # Check verification results for "true" negatives
    neg_verified_network = [
        r
        for r in neg_with_protocols
        if r.get("negative_verification", {}).get("involves_network", False)
    ]
    neg_false_positives = [
        r
        for r in neg_with_protocols
        if not r.get("negative_verification", {}).get("involves_network", True)
    ]

    neg_fp_rate = (
        len(neg_with_protocols) / len(negative_results) * 100 if negative_results else 0
    )

    # Analyze recent CVEs
    recent_with_protocols = [r for r in recent_results if r.get("detected_protocols")]
    recent_protocol_counts = Counter()
    recent_relation_counts = Counter()

    for r in recent_with_protocols:
        for proto in r.get("detected_protocols", []):
            recent_protocol_counts[proto] += 1
        for c in r.get("classifications", []):
            if c.get("relationship"):
                recent_relation_counts[c["relationship"]] += 1

    recent_by_year = {}
    for r in recent_results:
        year = r.get("original_record", {}).get("Year", "unknown")
        if year not in recent_by_year:
            recent_by_year[year] = {"total": 0, "with_protocols": 0}
        recent_by_year[year]["total"] += 1
        if r.get("detected_protocols"):
            recent_by_year[year]["with_protocols"] += 1

    # Analyze academic CVEs
    academic_with_protocols = [
        r for r in academic_results if r.get("detected_protocols")
    ]
    academic_relation_counts = Counter()
    for r in academic_with_protocols:
        for c in r.get("classifications", []):
            if c.get("relationship"):
                academic_relation_counts[c["relationship"]] += 1

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ProtoCVE Evaluation Report - LLM Classification</title>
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
        h2 {{ margin: 2rem 0 1rem; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }}
        h3 {{ margin: 1.5rem 0 0.75rem; }}
        h4 {{ margin: 1rem 0 0.5rem; color: var(--text2); }}
        .subtitle {{ color: var(--text2); margin-bottom: 2rem; }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        .stat-card {{
            background: var(--bg2);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.25rem;
            text-align: center;
        }}
        .stat-value {{ font-size: 1.75rem; font-weight: bold; }}
        .stat-value.success {{ color: var(--success); }}
        .stat-value.warning {{ color: var(--warning); }}
        .stat-value.danger {{ color: var(--danger); }}
        .stat-label {{ color: var(--text2); font-size: 0.8rem; }}

        .section {{
            background: var(--bg2);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
        }}

        .methodology {{
            background: var(--bg3);
            border-left: 3px solid var(--accent);
            padding: 1rem 1.25rem;
            margin: 1rem 0;
            font-size: 0.9rem;
        }}

        pre {{
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 4px;
            padding: 1rem;
            overflow-x: auto;
            font-size: 0.8rem;
            line-height: 1.5;
        }}

        table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
        th, td {{ padding: 0.6rem; text-align: left; border-bottom: 1px solid var(--border); }}
        th {{ background: var(--bg3); font-weight: 600; color: var(--text2); font-size: 0.75rem; text-transform: uppercase; }}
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
        .tag-dr {{ background: #1f6feb33; color: #58a6ff; }}
        .tag-dp {{ background: #3fb95033; color: #3fb950; }}
        .tag-un {{ background: #f8514933; color: #f85149; }}

        .fp {{ color: var(--danger); }}
        .tn {{ color: var(--success); }}

        .desc {{
            max-width: 400px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            font-size: 0.85rem;
            color: var(--text2);
        }}

        .pv {{ font-family: monospace; font-size: 0.8rem; color: var(--warning); }}

        .bar {{ height: 18px; background: var(--bg3); border-radius: 4px; overflow: hidden; margin: 0.25rem 0; }}
        .bar-fill {{ height: 100%; background: var(--accent); transition: width 0.3s; }}

        .collapsible {{ cursor: pointer; }}
        .collapsible:hover {{ color: var(--accent); }}
        .collapsed {{ display: none; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>ProtoCVE Evaluation Report</h1>
        <p class="subtitle">LLM-Assisted Classification | Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")} | Model: {MODEL}</p>

        <h2>Methodology</h2>
        <div class="section">
            <p>This evaluation uses ProtoCVE's two-phase LLM pipeline to classify CVEs:</p>

            <div class="methodology">
                <strong>Phase 1: Protocol Detection</strong><br>
                Zero-shot prompt with in-context formatting guidance. Identifies all network protocols relevant to a CVE.
            </div>

            <div class="methodology">
                <strong>Phase 2: Relation & Origin Classification</strong><br>
                Few-shot chain-of-thought prompting. For each detected protocol, classifies:
                <ul style="margin: 0.5rem 0 0 1.5rem;">
                    <li><strong>Relation:</strong> Directly-Related (DR) | Dependent-Related (DP) | Unrelated (UN)</li>
                    <li><strong>Origin:</strong> Implementation (IM) | Logic (LG)</li>
                </ul>
            </div>

            <h4>Prompts Used</h4>
            <details>
                <summary class="collapsible">Phase 1: Protocol Detection Prompt</summary>
                <pre>{PHASE1_SYSTEM_PROMPT}</pre>
            </details>

            <details style="margin-top: 0.5rem;">
                <summary class="collapsible">Phase 2: Classification Prompt</summary>
                <pre>{PHASE2_SYSTEM_PROMPT}</pre>
            </details>
        </div>

        <h2>1. Summary Statistics</h2>
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{len(negative_results)}</div>
                <div class="stat-label">Negative Examples</div>
            </div>
            <div class="stat-card">
                <div class="stat-value {"danger" if neg_fp_rate > 10 else "warning" if neg_fp_rate > 5 else "success"}">{neg_fp_rate:.1f}%</div>
                <div class="stat-label">Detection Rate (Expected: Low)</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{len(recent_results)}</div>
                <div class="stat-label">Recent CVEs (2024-2026)</div>
            </div>
            <div class="stat-card">
                <div class="stat-value success">{len(recent_with_protocols)}</div>
                <div class="stat-label">With Protocols Detected</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{len(academic_results)}</div>
                <div class="stat-label">Academic Paper CVEs</div>
            </div>
            <div class="stat-card">
                <div class="stat-value success">{len(academic_with_protocols)}</div>
                <div class="stat-label">Academic with Protocols</div>
            </div>
        </div>

        <h2>2. Negative Examples (False Positive Analysis)</h2>
        <div class="section">
            <p>CVEs sampled from non-network CWE categories (CWE-22 Path Traversal, CWE-269 Privilege Management, CWE-416 Use-After-Free, etc.). These should NOT have network protocols detected.</p>

            <h3>Results</h3>
            <ul>
                <li>Total tested: {len(negative_results)}</li>
                <li>No protocols detected (True Negatives): <span class="tn">{len(neg_without_protocols)}</span></li>
                <li>Protocols detected: <span class="fp">{len(neg_with_protocols)}</span></li>
            </ul>

            <h3>CVEs Where Protocols Were Detected</h3>
            <p style="color: var(--text2); font-size: 0.9rem;">Review these manually - some may be legitimate network-related CVEs that were miscategorized by CWE.</p>
            <table>
                <thead>
                    <tr>
                        <th>CVE ID</th>
                        <th>CWE</th>
                        <th>Detected Protocols</th>
                        <th>Protocol Vector</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
"""

    for r in neg_with_protocols[:30]:
        protocols = " ".join(
            f'<span class="protocol-tag">{p}</span>'
            for p in r.get("detected_protocols", [])
        )
        pv = r.get("protocol_vector", "")
        cwe = r.get("original_record", {}).get("CWE-ID", "")
        desc = r.get("description", "")[:80] + "..."
        html += f"""
                    <tr>
                        <td class="cve-id">{r["cve_id"]}</td>
                        <td>{cwe}</td>
                        <td>{protocols}</td>
                        <td class="pv">{pv}</td>
                        <td class="desc">{desc}</td>
                    </tr>
"""

    if len(neg_with_protocols) > 30:
        html += f'<tr><td colspan="5" style="text-align:center;color:var(--text2)">... and {len(neg_with_protocols) - 30} more</td></tr>'

    html += """
                </tbody>
            </table>
        </div>

        <h2>3. Recent CVEs (2024-2026 Timeliness Test)</h2>
        <div class="section">
            <p>CVEs published after the model's training cutoff, testing generalization to new vulnerabilities.</p>

            <h3>Detection by Year</h3>
            <table>
                <thead>
                    <tr>
                        <th>Year</th>
                        <th>Total</th>
                        <th>With Protocols</th>
                        <th>Rate</th>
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
                        <td><div class="bar"><div class="bar-fill" style="width:{rate}%"></div></div>{rate:.1f}%</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>

            <h3>Classification Distribution</h3>
            <table>
                <thead>
                    <tr>
                        <th>Relationship</th>
                        <th>Count</th>
                        <th>Percentage</th>
                    </tr>
                </thead>
                <tbody>
"""

    total_classifications = sum(recent_relation_counts.values())
    for rel, count in recent_relation_counts.most_common():
        pct = count / total_classifications * 100 if total_classifications > 0 else 0
        tag_class = {
            "Directly-Related": "tag-dr",
            "Dependent-Related": "tag-dp",
            "Unrelated": "tag-un",
        }.get(rel, "")
        html += f"""
                    <tr>
                        <td><span class="protocol-tag {tag_class}">{rel}</span></td>
                        <td>{count}</td>
                        <td>{pct:.1f}%</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>

            <h3>Sample Classifications</h3>
            <table>
                <thead>
                    <tr>
                        <th>CVE ID</th>
                        <th>Year</th>
                        <th>Protocol Vector</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
"""

    for r in recent_with_protocols[:15]:
        year = r.get("original_record", {}).get("Year", "")
        pv = r.get("protocol_vector", "")
        desc = r.get("description", "")[:70] + "..."
        html += f"""
                    <tr>
                        <td class="cve-id">{r["cve_id"]}</td>
                        <td>{year}</td>
                        <td class="pv">{pv}</td>
                        <td class="desc">{desc}</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>
        </div>

        <h2>4. Academic Paper CVEs (High-Profile Validation)</h2>
        <div class="section">
            <p>Well-known CVEs from academic security research (BEAST, Heartbleed, Spectre, etc.). These are high-confidence test cases.</p>

            <h3>Classification Distribution</h3>
            <table>
                <thead>
                    <tr>
                        <th>Relationship</th>
                        <th>Count</th>
                        <th>Percentage</th>
                    </tr>
                </thead>
                <tbody>
"""

    total_academic = sum(academic_relation_counts.values())
    for rel, count in academic_relation_counts.most_common():
        pct = count / total_academic * 100 if total_academic > 0 else 0
        tag_class = {
            "Directly-Related": "tag-dr",
            "Dependent-Related": "tag-dp",
            "Unrelated": "tag-un",
        }.get(rel, "")
        html += f"""
                    <tr>
                        <td><span class="protocol-tag {tag_class}">{rel}</span></td>
                        <td>{count}</td>
                        <td>{pct:.1f}%</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>

            <h3>Sample Classifications</h3>
            <table>
                <thead>
                    <tr>
                        <th>CVE ID</th>
                        <th>Protocol Vector</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
"""

    for r in academic_with_protocols[:20]:
        pv = r.get("protocol_vector", "")
        desc = r.get("description", "")[:80] + "..."
        html += f"""
                    <tr>
                        <td class="cve-id">{r["cve_id"]}</td>
                        <td class="pv">{pv}</td>
                        <td class="desc">{desc}</td>
                    </tr>
"""

    html += """
                </tbody>
            </table>
        </div>

        <h2>5. Next Steps</h2>
        <div class="section">
            <ol>
                <li><strong>Manual Verification:</strong> Review a random sample of classifications for accuracy</li>
                <li><strong>False Positive Analysis:</strong> Investigate negative examples where protocols were detected</li>
                <li><strong>Ground Truth:</strong> Create gold-standard labels for subset of recent CVEs</li>
                <li><strong>Update Paper:</strong> Add evaluation metrics to paper</li>
            </ol>
        </div>
    </div>

    <script>
        document.querySelectorAll('details').forEach(d => {
            d.addEventListener('toggle', () => {
                if (d.open) d.scrollIntoView({behavior: 'smooth', block: 'nearest'});
            });
        });
    </script>
</body>
</html>
"""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return html


def main():
    print("=" * 70)
    print("ProtoCVE LLM-Assisted Classification")
    print("=" * 70)

    # Initialize client
    client = OpenAI()

    # Load datasets
    print("\nLoading datasets...")
    negative_records = load_csv(NEGATIVE_EXAMPLES)
    recent_records = load_csv(RECENT_CVES)
    academic_records = load_csv(ACADEMIC_VALIDATION)

    print(f"  Negative examples: {len(negative_records)}")
    print(f"  Recent CVEs: {len(recent_records)}")
    print(f"  Academic CVEs: {len(academic_records)}")

    # Sample for quick testing
    SAMPLE_SIZE = 50  # Adjust for full run
    negative_sample = negative_records[:SAMPLE_SIZE]
    recent_sample = recent_records[:SAMPLE_SIZE]
    academic_sample = academic_records[: min(30, len(academic_records))]

    # Run classification
    negative_results = classify_dataset(
        client, negative_sample, "Negative Examples", verify_negatives=True
    )
    recent_results = classify_dataset(client, recent_sample, "Recent CVEs (2024-2026)")
    academic_results = classify_dataset(client, academic_sample, "Academic Paper CVEs")

    # Save raw results
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_DIR / "negative_classifications.json", "w") as f:
        json.dump(negative_results, f, indent=2, default=str)

    with open(OUTPUT_DIR / "recent_classifications.json", "w") as f:
        json.dump(recent_results, f, indent=2, default=str)

    with open(OUTPUT_DIR / "academic_classifications.json", "w") as f:
        json.dump(academic_results, f, indent=2, default=str)

    # Generate HTML report
    report_path = OUTPUT_DIR / "classification_report.html"
    generate_html_report(
        negative_results, recent_results, academic_results, report_path
    )

    # Print summary
    neg_with_protocols = len(
        [r for r in negative_results if r.get("detected_protocols")]
    )
    recent_with_protocols = len(
        [r for r in recent_results if r.get("detected_protocols")]
    )
    academic_with_protocols = len(
        [r for r in academic_results if r.get("detected_protocols")]
    )

    print(f"\n{'=' * 70}")
    print("SUMMARY")
    print(f"{'=' * 70}")
    print(
        f"Negative Examples: {neg_with_protocols}/{len(negative_results)} detected protocols ({neg_with_protocols / len(negative_results) * 100:.1f}%)"
    )
    print(
        f"Recent CVEs: {recent_with_protocols}/{len(recent_results)} detected protocols ({recent_with_protocols / len(recent_results) * 100:.1f}%)"
    )
    if academic_results:
        print(
            f"Academic CVEs: {academic_with_protocols}/{len(academic_results)} detected protocols ({academic_with_protocols / len(academic_results) * 100:.1f}%)"
        )
    else:
        print("Academic CVEs: 0 (no data)")
    print(f"\nResults saved to: {OUTPUT_DIR}")
    print(f"HTML Report: {report_path}")


if __name__ == "__main__":
    main()
