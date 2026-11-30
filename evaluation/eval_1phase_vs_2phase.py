#!/usr/bin/env python3
"""
Compare 1-phase vs 2-phase pipeline for CVE protocol classification.

2-phase (current):
  - Pass 1: Protocol detection (zero-shot)
  - Pass 2: Classification per protocol (few-shot)

1-phase (new):
  - Single pass: Detect protocols AND classify in one LLM call

Usage:
    python eval_1phase_vs_2phase.py [--limit N] [--model MODEL] [--workers N]
"""

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from openai import OpenAI

DATASET_PATH = Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
OUTPUT_DIR = Path(__file__).parent / "results"

# 1-phase prompt: detect AND classify in one shot
SYSTEM_PROMPT_1PHASE = """\
You are a cybersecurity expert analyzing CVE descriptions to identify network protocol involvement and classify vulnerabilities.

Your task:
1. Identify ALL network protocols that must be reachable for exploitation
2. For each protocol, classify the relationship and origin

**Protocols to consider:**
Transport: TCP, UDP
Application: HTTP, HTTPS, DNS, SSH, FTP, SMTP, POP3, IMAP, DHCP, BGP, SSL/TLS, SNMP, RDP, SMB, LDAP, NTP, Telnet, etc.
Network/Link: ICMP, ARP

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, or handles the protocol (protocol parsers, message handlers, state machines, protocol-specific logic).
- Dependent: The CVE affects software that uses the protocol as transport, but the vulnerability is in application logic, not protocol handling.
- Unrelated: The protocol is mentioned incidentally but has no connection to the vulnerability.

**Origin Classes:**
- Implementation: Coding/implementation error (buffer overflow, memory safety, input validation).
- Logic: Design or logical flaw in the protocol specification or algorithm.

Respond with ONLY a JSON object:
{"protocols": [{"name": "<PROTOCOL>", "relationship": "<Directly Related|Dependent|Unrelated>", "origin": "<Implementation|Logic>"}]}

If no network protocol is involved, return: {"protocols": []}"""

USER_PROMPT_1PHASE = """\
CVE-ID: {cve_id}
Description: {description}"""

# 1-phase with CoT
SYSTEM_PROMPT_1PHASE_COT = """\
You are a cybersecurity expert analyzing CVE descriptions to identify network protocol involvement and classify vulnerabilities.

Your task:
1. Identify ALL network protocols that must be reachable for exploitation
2. For each protocol, classify the relationship and origin

**Protocols to consider:**
Transport: TCP, UDP
Application: HTTP, HTTPS, DNS, SSH, FTP, SMTP, POP3, IMAP, DHCP, BGP, SSL/TLS, SNMP, RDP, SMB, LDAP, NTP, Telnet, etc.
Network/Link: ICMP, ARP

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, or handles the protocol (protocol parsers, message handlers, state machines, protocol-specific logic).
- Dependent: The CVE affects software that uses the protocol as transport, but the vulnerability is in application logic, not protocol handling.
- Unrelated: The protocol is mentioned incidentally but has no connection to the vulnerability.

**Origin Classes:**
- Implementation: Coding/implementation error (buffer overflow, memory safety, input validation).
- Logic: Design or logical flaw in the protocol specification or algorithm.

Think step by step. First analyze the CVE, then identify protocols and classify each.

Respond with ONLY a JSON object:
{"reasoning": "<your analysis>", "protocols": [{"name": "<PROTOCOL>", "relationship": "<Directly Related|Dependent|Unrelated>", "origin": "<Implementation|Logic>"}]}

If no network protocol is involved, return: {"reasoning": "<analysis>", "protocols": []}"""


def log(msg: str):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def load_dataset():
    """Load the annotated dataset."""
    rows = []
    with open(DATASET_PATH) as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(
                {
                    "cve_id": row["CVE-ID"],
                    "description": row["Description"],
                    "protocol": row["Protocol"].upper(),
                    "relation": row["Relation"],
                    "origin": row["Origin"],
                }
            )
    return rows


def normalize_protocol(p: str) -> str:
    """Normalize protocol names."""
    p = p.upper().strip()
    if p in ("TLS", "SSL/TLS", "TLS/SSL", "HTTPS"):
        return "SSL"
    if p in ("HTTP2", "HTTP/2"):
        return "HTTP/2"
    if p in ("DHCPV6", "DHCP6"):
        return "DHCP"
    if p in ("MDNS", "DNSSEC"):
        return "DNS"
    return p.replace("/", "")


def normalize_relation(rel: str) -> str:
    """Normalize relation labels."""
    rel = rel.strip()
    if rel in ["Directly Related", "Related"]:
        return "Directly Related"
    return rel


def run_1phase(
    client: OpenAI, cve_id: str, description: str, model: str, use_cot: bool = False
) -> dict:
    """Run 1-phase classification."""
    system_prompt = SYSTEM_PROMPT_1PHASE_COT if use_cot else SYSTEM_PROMPT_1PHASE

    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": USER_PROMPT_1PHASE.format(
                        cve_id=cve_id, description=description
                    ),
                },
            ],
            temperature=0,
            max_tokens=1024,
        )
        content = response.choices[0].message.content.strip()
        if content.startswith("```"):
            content = content.split("```")[1]
            if content.startswith("json"):
                content = content[4:]
            content = content.strip()
        return json.loads(content)
    except Exception as e:
        log(f"Error in 1-phase for {cve_id}: {e}")
        return {"protocols": []}


def load_2phase_results():
    """Load existing 2-phase results."""
    pass2_file = OUTPUT_DIR / "pass2_eval.csv"
    if not pass2_file.exists():
        return None

    results = {}
    with open(pass2_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row["cve_id"]
            if cve_id not in results:
                results[cve_id] = []
            results[cve_id].append(
                {
                    "protocol": row["protocol"],
                    "pred_relation": row["pred_relation"],
                    "pred_origin": row["pred_origin"],
                    "gt_relation": row["gt_relation"],
                    "gt_origin": row["gt_origin"],
                }
            )
    return results


def main():
    parser = argparse.ArgumentParser(description="Compare 1-phase vs 2-phase pipeline")
    parser.add_argument("--limit", type=int, help="Limit CVEs to process")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers")
    parser.add_argument(
        "--cot", action="store_true", help="Use chain-of-thought for 1-phase"
    )
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Load dataset
    dataset = load_dataset()
    if args.limit:
        dataset = dataset[: args.limit]
    log(f"Loaded {len(dataset)} CVEs")

    # Load 2-phase results
    two_phase_results = load_2phase_results()
    if two_phase_results:
        log(f"Loaded 2-phase results for {len(two_phase_results)} CVEs")
    else:
        log("No existing 2-phase results found. Run eval_annotated.py first.")

    # Run 1-phase
    log(f"Running 1-phase classification (CoT={args.cot})...")
    client = OpenAI()
    one_phase_results = []

    def process_cve(row):
        result = run_1phase(
            client, row["cve_id"], row["description"], args.model, args.cot
        )
        return {
            "cve_id": row["cve_id"],
            "gt_protocol": row["protocol"],
            "gt_relation": normalize_relation(row["relation"]),
            "gt_origin": row["origin"],
            "predictions": result.get("protocols", []),
            "reasoning": result.get("reasoning", ""),
        }

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(process_cve, row): row for row in dataset}
        for future in as_completed(futures):
            try:
                result = future.result()
                one_phase_results.append(result)
                if len(one_phase_results) % 50 == 0:
                    log(f"Progress: {len(one_phase_results)}/{len(dataset)}")
            except Exception as e:
                log(f"Error: {e}")

    # Analyze 1-phase results
    log("\n" + "=" * 60)
    log("1-PHASE RESULTS")
    log("=" * 60)

    # Protocol detection accuracy
    protocol_found = 0
    relation_correct = 0
    origin_correct = 0
    both_correct = 0
    total_evaluated = 0

    detailed_results = []

    for r in one_phase_results:
        gt_proto_norm = normalize_protocol(r["gt_protocol"])

        # Find matching prediction
        matched_pred = None
        for pred in r["predictions"]:
            pred_proto_norm = normalize_protocol(pred.get("name", ""))
            if pred_proto_norm == gt_proto_norm or (
                gt_proto_norm == "HTTP/2" and pred_proto_norm == "HTTP"
            ):
                matched_pred = pred
                break

        if matched_pred:
            protocol_found += 1
            pred_rel = normalize_relation(matched_pred.get("relationship", ""))
            pred_ori = matched_pred.get("origin", "")

            rel_match = pred_rel == r["gt_relation"]
            ori_match = pred_ori == r["gt_origin"]

            if rel_match:
                relation_correct += 1
            if ori_match:
                origin_correct += 1
            if rel_match and ori_match:
                both_correct += 1
            total_evaluated += 1

            detailed_results.append(
                {
                    "cve_id": r["cve_id"],
                    "gt_protocol": r["gt_protocol"],
                    "detected": True,
                    "gt_relation": r["gt_relation"],
                    "pred_relation": pred_rel,
                    "relation_correct": rel_match,
                    "gt_origin": r["gt_origin"],
                    "pred_origin": pred_ori,
                    "origin_correct": ori_match,
                    "all_detected": [p.get("name", "") for p in r["predictions"]],
                }
            )
        else:
            detailed_results.append(
                {
                    "cve_id": r["cve_id"],
                    "gt_protocol": r["gt_protocol"],
                    "detected": False,
                    "gt_relation": r["gt_relation"],
                    "pred_relation": "",
                    "relation_correct": False,
                    "gt_origin": r["gt_origin"],
                    "pred_origin": "",
                    "origin_correct": False,
                    "all_detected": [p.get("name", "") for p in r["predictions"]],
                }
            )

    n = len(one_phase_results)
    log(f"\n1-Phase Metrics (n={n}):")
    log(f"  Protocol Detection: {protocol_found}/{n} ({100 * protocol_found / n:.1f}%)")
    if total_evaluated > 0:
        log(
            f"  Relation Accuracy:  {relation_correct}/{total_evaluated} ({100 * relation_correct / total_evaluated:.1f}%)"
        )
        log(
            f"  Origin Accuracy:    {origin_correct}/{total_evaluated} ({100 * origin_correct / total_evaluated:.1f}%)"
        )
        log(
            f"  Joint Accuracy:     {both_correct}/{total_evaluated} ({100 * both_correct / total_evaluated:.1f}%)"
        )

    # Save 1-phase results
    output_file = OUTPUT_DIR / f"1phase_eval{'_cot' if args.cot else ''}.csv"
    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "cve_id",
                "gt_protocol",
                "detected",
                "all_detected",
                "gt_relation",
                "pred_relation",
                "relation_correct",
                "gt_origin",
                "pred_origin",
                "origin_correct",
            ],
        )
        writer.writeheader()
        for r in detailed_results:
            r["all_detected"] = json.dumps(r["all_detected"])
            writer.writerow(r)
    log(f"\nSaved 1-phase results to {output_file}")

    # Compare with 2-phase if available
    if two_phase_results:
        log("\n" + "=" * 60)
        log("2-PHASE RESULTS (from existing eval)")
        log("=" * 60)

        # Calculate 2-phase metrics on same CVEs
        two_phase_rel_correct = 0
        two_phase_ori_correct = 0
        two_phase_both = 0
        two_phase_count = 0

        for r in one_phase_results:
            if r["cve_id"] in two_phase_results:
                for pred in two_phase_results[r["cve_id"]]:
                    if normalize_protocol(pred["protocol"]) == normalize_protocol(
                        r["gt_protocol"]
                    ):
                        rel_match = (
                            normalize_relation(pred["pred_relation"])
                            == r["gt_relation"]
                        )
                        ori_match = pred["pred_origin"] == r["gt_origin"]
                        if rel_match:
                            two_phase_rel_correct += 1
                        if ori_match:
                            two_phase_ori_correct += 1
                        if rel_match and ori_match:
                            two_phase_both += 1
                        two_phase_count += 1
                        break

        if two_phase_count > 0:
            log(f"\n2-Phase Metrics (n={two_phase_count}):")
            log(
                f"  Relation Accuracy:  {two_phase_rel_correct}/{two_phase_count} ({100 * two_phase_rel_correct / two_phase_count:.1f}%)"
            )
            log(
                f"  Origin Accuracy:    {two_phase_ori_correct}/{two_phase_count} ({100 * two_phase_ori_correct / two_phase_count:.1f}%)"
            )
            log(
                f"  Joint Accuracy:     {two_phase_both}/{two_phase_count} ({100 * two_phase_both / two_phase_count:.1f}%)"
            )

        # Summary comparison
        log("\n" + "=" * 60)
        log("COMPARISON SUMMARY")
        log("=" * 60)
        log(f"{'Metric':<25} {'1-Phase':>12} {'2-Phase':>12} {'Delta':>10}")
        log("-" * 60)

        if total_evaluated > 0 and two_phase_count > 0:
            metrics = [
                (
                    "Protocol Detection",
                    protocol_found / n * 100,
                    100,
                    0,
                ),  # 2-phase gets protocol as input
                (
                    "Relation Accuracy",
                    relation_correct / total_evaluated * 100,
                    two_phase_rel_correct / two_phase_count * 100,
                    0,
                ),
                (
                    "Origin Accuracy",
                    origin_correct / total_evaluated * 100,
                    two_phase_ori_correct / two_phase_count * 100,
                    0,
                ),
                (
                    "Joint Accuracy",
                    both_correct / total_evaluated * 100,
                    two_phase_both / two_phase_count * 100,
                    0,
                ),
            ]
            for name, one, two, _ in metrics:
                delta = one - two
                log(f"{name:<25} {one:>11.1f}% {two:>11.1f}% {delta:>+9.1f}%")

    log("\nDone!")


if __name__ == "__main__":
    main()
