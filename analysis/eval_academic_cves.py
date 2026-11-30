#!/usr/bin/env python3
"""
Evaluate ProtoCVE on academic paper CVEs.

These are famous CVEs from security papers (BEAST, CRIME, Heartbleed, POODLE, etc.)
that should be well-classified by the system.
"""

import csv
import json
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from openai import OpenAI
from prompts import get_config
from prompts.templates import (
    SYSTEM_PROMPT_DISCOVERY,
    USER_PROMPT_DISCOVERY,
)
from data_utils import load_few_shot_pool, sample_few_shot_examples
from llm_classifier import LLMClassifier

# Configuration
BEST_CONFIG = "3-shot-cot-cpe-same"
PAPER_SEED = 42
MODEL = "gpt-4o-mini"

# Paths
ACADEMIC_CVES_PATH = (
    Path(__file__).parent.parent / "data" / "academic_validation_cves.csv"
)
OUTPUT_PATH = Path(__file__).parent / "academic_eval_results.csv"

# Expected classifications for famous CVEs (manual verification)
# Format: CVE-ID -> (expected_protocols, expected_relation, expected_origin, notes)
FAMOUS_CVE_EXPECTATIONS = {
    # SSL/TLS Protocol Attacks
    "CVE-2011-3389": (
        ["SSL", "TLS"],
        "Directly Related",
        "Logic",
        "BEAST - CBC cipher attack",
    ),
    "CVE-2012-4929": (["TLS"], "Directly Related", "Logic", "CRIME - compression leak"),
    "CVE-2014-0160": (
        ["TLS"],
        "Directly Related",
        "Implementation",
        "Heartbleed - buffer over-read",
    ),
    "CVE-2014-3566": (["SSL"], "Directly Related", "Logic", "POODLE - padding oracle"),
    "CVE-2015-0204": (
        ["SSL", "TLS"],
        "Directly Related",
        "Logic",
        "FREAK - downgrade attack",
    ),
    "CVE-2016-0800": (
        ["SSL", "TLS"],
        "Directly Related",
        "Logic",
        "DROWN - SSLv2 attack",
    ),
    # Protocol Implementation Bugs
    "CVE-2017-0144": (["SMB"], "Directly Related", "Implementation", "EternalBlue"),
    "CVE-2019-0708": (["RDP"], "Directly Related", "Implementation", "BlueKeep"),
    "CVE-2020-1472": (
        ["NETLOGON", "MS-NRPC"],
        "Directly Related",
        "Implementation",
        "Zerologon",
    ),
    # Wireless Protocol Attacks
    "CVE-2017-13077": (["WPA", "WPA2"], "Directly Related", "Logic", "KRACK"),
    "CVE-2017-13088": (["WPA", "WPA2"], "Directly Related", "Logic", "KRACK - WNM"),
    # CPU Side-Channel (no network protocol)
    "CVE-2017-5715": ([], None, None, "Spectre v2 - CPU side channel"),
    "CVE-2017-5753": ([], None, None, "Spectre v1 - CPU side channel"),
    "CVE-2017-5754": ([], None, None, "Meltdown - CPU side channel"),
    "CVE-2018-3615": ([], None, None, "Foreshadow - SGX"),
    "CVE-2018-3620": ([], None, None, "Foreshadow-NG"),
    "CVE-2018-3646": ([], None, None, "Foreshadow-NG VM"),
    # Kernel Bugs (no network protocol)
    "CVE-2016-5195": ([], None, None, "Dirty COW"),
    "CVE-2022-0847": ([], None, None, "Dirty Pipe"),
    # Web/Application Protocol CVEs
    "CVE-2021-44228": (
        ["LDAP", "JNDI", "HTTP"],
        "Directly Related",
        "Logic",
        "Log4Shell",
    ),
    "CVE-2022-22965": (["HTTP"], "Directly Related", "Implementation", "Spring4Shell"),
    "CVE-2021-26855": (["HTTP"], "Directly Related", "Implementation", "ProxyLogon"),
    # ShellShock (DHCP involvement)
    "CVE-2014-6271": (
        ["HTTP", "SSH", "DHCP"],
        "Dependent",
        "Implementation",
        "ShellShock - depends on attack vector",
    ),
}


def load_academic_cves() -> list[dict]:
    """Load academic CVEs from CSV."""
    records = []
    with open(ACADEMIC_CVES_PATH, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(
                {
                    "cve_id": row["CVE-ID"].strip(),
                    "description": row["Description"].strip(),
                    "vendor": row.get("Vendor", "").strip(),
                    "product": row.get("Product", "").strip(),
                    "cwe_id": row.get("CWE-ID", "").strip(),
                    "severity": row.get("Severity", "").strip(),
                    "year": row.get("Year", "").strip(),
                    "source": row.get("Source", "").strip(),
                }
            )
    return records


def run_phase1(
    client: OpenAI, cve_id: str, description: str, model: str = MODEL
) -> list[str]:
    """Run Phase 1: Protocol Detection."""
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
            {
                "role": "user",
                "content": USER_PROMPT_DISCOVERY.format(
                    cve_id=cve_id, description=description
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
        content = content.strip()

    try:
        protocols = json.loads(content).get("protocols", [])
        return [p.strip().upper() for p in protocols if p]
    except json.JSONDecodeError:
        print(f"  Warning: Failed to parse Phase 1 response for {cve_id}")
        return []


def run_phase2(
    classifier: LLMClassifier,
    cve_id: str,
    description: str,
    protocol: str,
    config,
    few_shot_pool: list,
    vendor: str = "",
    product: str = "",
) -> dict:
    """Run Phase 2: Classification for a single protocol."""
    examples = sample_few_shot_examples(
        few_shot_pool,
        n_per_class=config.shot_count,
        seed=PAPER_SEED,
        protocol=protocol,
        example_source=config.example_source,
    )
    result = classifier.classify(
        cve_id=cve_id,
        description=description,
        protocol=protocol,
        config=config,
        few_shot_examples=examples,
        vendor=vendor,
        software=product,
    )
    return {
        "protocol": protocol,
        "relationship": result.predicted_relation,
        "origin": result.predicted_origin,
        "reasoning": result.reasoning,
        "success": result.success,
    }


def evaluate_cve(
    client: OpenAI, classifier: LLMClassifier, config, few_shot_pool: list, cve: dict
) -> dict:
    """Evaluate a single CVE through Phase 1 and Phase 2."""
    cve_id = cve["cve_id"]
    description = cve["description"]

    # Phase 1: Protocol Detection
    protocols = run_phase1(client, cve_id, description)

    result = {
        "cve_id": cve_id,
        "description": description[:200] + "..."
        if len(description) > 200
        else description,
        "vendor": cve.get("vendor", ""),
        "product": cve.get("product", ""),
        "year": cve.get("year", ""),
        "phase1_protocols": ";".join(protocols),
        "phase1_count": len(protocols),
    }

    # Phase 2: Classification (if protocols detected)
    classifications = []
    if protocols:
        for protocol in protocols[:3]:  # Limit to first 3 protocols
            class_result = run_phase2(
                classifier,
                cve_id,
                description,
                protocol,
                config,
                few_shot_pool,
                cve.get("vendor", ""),
                cve.get("product", ""),
            )
            classifications.append(class_result)

        # Store first classification for simplicity
        if classifications:
            result["primary_protocol"] = classifications[0]["protocol"]
            result["primary_relation"] = classifications[0]["relationship"]
            result["primary_origin"] = classifications[0]["origin"]
            result["all_classifications"] = json.dumps(classifications)
    else:
        result["primary_protocol"] = ""
        result["primary_relation"] = ""
        result["primary_origin"] = ""
        result["all_classifications"] = "[]"

    return result


def main():
    print("=" * 60)
    print("ProtoCVE Academic CVE Evaluation")
    print("=" * 60)

    # Load data
    print("\nLoading academic CVEs...")
    cves = load_academic_cves()
    print(f"  Loaded {len(cves)} CVEs")

    # Initialize
    client = OpenAI()
    config = get_config(BEST_CONFIG)
    few_shot_pool = load_few_shot_pool()
    classifier = LLMClassifier(model=MODEL)

    print(f"\nConfig: {BEST_CONFIG}")
    print(f"Model: {MODEL}")
    print(f"Few-shot pool: {len(few_shot_pool)} examples")

    # Evaluate each CVE
    print(f"\nEvaluating {len(cves)} CVEs...")
    results = []

    for i, cve in enumerate(cves):
        print(f"  [{i + 1}/{len(cves)}] {cve['cve_id']}", end=" ")
        result = evaluate_cve(client, classifier, config, few_shot_pool, cve)
        results.append(result)

        if result["phase1_count"] > 0:
            print(f"-> {result['phase1_protocols'][:40]}")
        else:
            print("-> No protocols detected")

    # Save results
    print(f"\nSaving results to {OUTPUT_PATH}...")
    with open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "cve_id",
            "description",
            "vendor",
            "product",
            "year",
            "phase1_protocols",
            "phase1_count",
            "primary_protocol",
            "primary_relation",
            "primary_origin",
            "all_classifications",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    # Calculate metrics
    print("\n" + "=" * 60)
    print("RESULTS")
    print("=" * 60)

    # Phase 1 metrics
    phase1_detected = sum(1 for r in results if r["phase1_count"] > 0)
    print("\n--- Phase 1: Protocol Detection ---")
    print(
        f"CVEs with protocols detected: {phase1_detected}/{len(results)} ({100 * phase1_detected / len(results):.1f}%)"
    )

    # Count by protocol
    protocol_counts = {}
    for r in results:
        if r["phase1_protocols"]:
            for p in r["phase1_protocols"].split(";"):
                protocol_counts[p] = protocol_counts.get(p, 0) + 1

    print("\nTop protocols detected:")
    for proto, count in sorted(protocol_counts.items(), key=lambda x: -x[1])[:10]:
        print(f"  {proto}: {count}")

    # Phase 2 metrics
    phase2_results = [r for r in results if r["primary_protocol"]]
    print("\n--- Phase 2: Classification ---")
    print(f"CVEs classified: {len(phase2_results)}")

    # Relation distribution
    relation_counts = {}
    for r in phase2_results:
        rel = r["primary_relation"]
        relation_counts[rel] = relation_counts.get(rel, 0) + 1

    print("\nRelation distribution:")
    for rel, count in sorted(relation_counts.items(), key=lambda x: -x[1]):
        print(f"  {rel}: {count} ({100 * count / len(phase2_results):.1f}%)")

    # Origin distribution
    origin_counts = {}
    for r in phase2_results:
        ori = r["primary_origin"]
        origin_counts[ori] = origin_counts.get(ori, 0) + 1

    print("\nOrigin distribution:")
    for ori, count in sorted(origin_counts.items(), key=lambda x: -x[1]):
        print(f"  {ori}: {count} ({100 * count / len(phase2_results):.1f}%)")

    # Manual verification of famous CVEs
    print("\n" + "=" * 60)
    print("MANUAL VERIFICATION OF FAMOUS CVEs")
    print("=" * 60)

    verified_correct = 0
    verified_total = 0
    misclassifications = []

    for r in results:
        cve_id = r["cve_id"]
        if cve_id not in FAMOUS_CVE_EXPECTATIONS:
            continue

        expected = FAMOUS_CVE_EXPECTATIONS[cve_id]
        expected_protocols, expected_relation, expected_origin, notes = expected

        verified_total += 1
        detected_protocols = (
            r["phase1_protocols"].split(";") if r["phase1_protocols"] else []
        )

        # Check if expected protocols are a subset or overlap
        if expected_protocols:
            # CVE should have protocol detection
            # "SSL/TLS" (the prompt's own spelling) counts as both SSL and TLS
            detected_tokens = set()
            for dp in detected_protocols:
                u = dp.upper()
                detected_tokens.add(u)
                if u in ("SSL/TLS", "TLS/SSL"):
                    detected_tokens.update({"SSL", "TLS"})
            protocol_match = any(ep.upper() in detected_tokens for ep in expected_protocols)
        else:
            # CVE should NOT have protocol detection (local-only)
            protocol_match = len(detected_protocols) == 0

        # Check relation/origin if applicable
        relation_match = True
        origin_match = True
        if expected_relation:
            relation_match = r["primary_relation"] == expected_relation
        if expected_origin:
            origin_match = r["primary_origin"] == expected_origin

        all_correct = protocol_match and relation_match and origin_match
        if all_correct:
            verified_correct += 1
        else:
            misclassifications.append(
                {
                    "cve_id": cve_id,
                    "notes": notes,
                    "expected_protocols": expected_protocols,
                    "detected_protocols": detected_protocols,
                    "expected_relation": expected_relation,
                    "predicted_relation": r["primary_relation"],
                    "expected_origin": expected_origin,
                    "predicted_origin": r["primary_origin"],
                    "protocol_match": protocol_match,
                    "relation_match": relation_match,
                    "origin_match": origin_match,
                }
            )

    print(
        f"\nFamous CVE accuracy: {verified_correct}/{verified_total} ({100 * verified_correct / verified_total:.1f}%)"
    )

    if misclassifications:
        print("\n--- Notable Misclassifications ---")
        for m in misclassifications:
            print(f"\n{m['cve_id']} ({m['notes']})")
            if not m["protocol_match"]:
                print(
                    f"  Protocol: expected {m['expected_protocols']}, got {m['detected_protocols']}"
                )
            if not m["relation_match"]:
                print(
                    f"  Relation: expected {m['expected_relation']}, got {m['predicted_relation']}"
                )
            if not m["origin_match"]:
                print(
                    f"  Origin: expected {m['expected_origin']}, got {m['predicted_origin']}"
                )

    print("\n" + "=" * 60)
    print("Evaluation complete!")
    print(f"Results saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
