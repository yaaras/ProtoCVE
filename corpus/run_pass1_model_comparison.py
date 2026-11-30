#!/usr/bin/env python3
"""
Run Pass 1 evaluation across all 3 models and generate comparison figure.
Handles o3-mini API differences (combined prompt, max_completion_tokens).
"""

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from openai import OpenAI
import matplotlib.pyplot as plt
import numpy as np

# Paths
DATASET_PATH = Path(__file__).parent.parent.parent / "cve_protocol_dataset_paper.csv"
PROMPTS_DIR = Path(__file__).parent.parent.parent / "prompts"
OUTPUT_DIR = Path(__file__).parent.parent / "evaluation" / "output"
FIG_OUTPUT = (
    Path(__file__).parent.parent.parent
    / "paper"
    / "figures"
    / "fig_pass1_model_comparison.pdf"
)

MODELS = ["gpt-4o-mini", "gpt-4o", "o3-mini"]

# Protocol normalization
PROTOCOL_ALIASES = {
    "TLS": "SSL",
    "SSL/TLS": "SSL",
    "SSL_TLS": "SSL",
    "HTTP": "HTTP/2",
    "HTTP/1.1": "HTTP/2",
    "HTTP/1": "HTTP/2",
    "HTTPS": "HTTP/2",
    "ICMPV6": "ICMP",
    "ICMPV4": "ICMP",
    "SSLV3": "SSL",
    "TLSV1": "SSL",
    "TLSV1.2": "SSL",
    "TLSV1.3": "SSL",
}

SYSTEM_PROMPT = """You are a security analyst identifying network protocols mentioned in CVE descriptions.

Network protocols to identify:
- Transport layer: TCP, UDP
- Application layer: HTTP, HTTPS, DNS, SSH, FTP, SMTP, POP3, IMAP, DHCP, BGP, etc.
- Network/Link layer: ICMP, ARP, etc.
- Security: SSL, TLS

Instructions:
1. Read the CVE description carefully
2. Identify ALL network protocols that are mentioned or strongly implied
3. Infer protocols from software context (e.g., "web server" implies HTTP)
4. Return a JSON object with a "protocols" array

Output format: {"protocols": ["PROTOCOL1", "PROTOCOL2", ...]}
If no protocols found, return: {"protocols": []}"""

USER_PROMPT_TEMPLATE = """CVE-ID: {cve_id}
Description: {description}

Identify all network protocols in this CVE description. Return JSON only."""


def normalize_protocol(proto: str) -> str:
    """Normalize protocol name."""
    proto = proto.strip().upper()
    return PROTOCOL_ALIASES.get(proto, proto)


def load_dataset():
    """Load dataset and get few-shot CVE IDs for exclusion."""
    import re

    dataset = []
    with open(DATASET_PATH, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = row.get("CVE-ID") or row.get("cve_id")
            if cve_id:
                dataset.append(
                    {
                        "cve_id": cve_id,
                        "description": row.get(
                            "Description", row.get("description", "")
                        ),
                        "protocol": row.get("Protocol", row.get("protocol", "")),
                        "relation": row.get("Relation", row.get("relation", "")),
                    }
                )

    # Load few-shot CVE IDs from prompts JSON files
    few_shot_ids = set()
    cve_pattern = re.compile(r"CVE-\d+-\d+")
    for json_path in PROMPTS_DIR.glob("*_examples.json"):
        content = json_path.read_text()
        few_shot_ids.update(cve_pattern.findall(content))

    return dataset, few_shot_ids


def discover_protocols(
    client: OpenAI, cve_id: str, description: str, model: str
) -> list[str]:
    """Call LLM to discover protocols."""
    try:
        if model == "o3-mini":
            # o3-mini: combined prompt, no system message, different params
            combined_prompt = f"{SYSTEM_PROMPT}\n\n{USER_PROMPT_TEMPLATE.format(cve_id=cve_id, description=description)}"
            response = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": combined_prompt}],
                max_completion_tokens=512,
            )
        else:
            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": USER_PROMPT_TEMPLATE.format(
                            cve_id=cve_id, description=description
                        ),
                    },
                ],
                temperature=0,
                max_tokens=256,
            )

        content = response.choices[0].message.content
        if not content:
            return []
        content = content.strip()

        # Handle markdown code blocks
        if "```" in content:
            parts = content.split("```")
            for part in parts:
                if part.strip().startswith("json"):
                    content = part.strip()[4:].strip()
                    break
                elif part.strip().startswith("{"):
                    content = part.strip()
                    break

        # Find JSON object
        start = content.find("{")
        end = content.rfind("}") + 1
        if start >= 0 and end > start:
            content = content[start:end]

        result = json.loads(content)
        protocols = result.get("protocols", [])
        return [normalize_protocol(p) for p in protocols if p and p.strip()]

    except Exception as e:
        print(f"  Error {cve_id}: {e}")
        return []


def evaluate_model(
    client: OpenAI, model: str, dataset: list, few_shot_ids: set
) -> dict:
    """Evaluate a single model on Pass 1."""
    output_path = OUTPUT_DIR / f"pass1_eval_{model.replace('-', '_')}.csv"

    # Check if already evaluated
    if output_path.exists():
        print(f"Loading existing results for {model}...")
        results = []
        with open(output_path, encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                results.append(row)

        # Check if complete
        expected = sum(1 for r in dataset if r["cve_id"] not in few_shot_ids)
        if len(results) >= expected:
            return compute_metrics(results)

    print(f"\nEvaluating {model}...")
    results = []

    eval_data = [r for r in dataset if r["cve_id"] not in few_shot_ids]
    print(f"  CVEs to evaluate: {len(eval_data)}")

    for i, row in enumerate(eval_data):
        cve_id = row["cve_id"]
        description = row["description"]
        gt_protocol = normalize_protocol(row.get("protocol", ""))
        relation = row.get("relation", "")

        protocols = discover_protocols(client, cve_id, description, model)
        gt_found = gt_protocol in protocols if gt_protocol else False

        results.append(
            {
                "cve_id": cve_id,
                "gt_protocol": gt_protocol,
                "discovered": json.dumps(protocols),
                "gt_found": gt_found,
                "relation": relation,
            }
        )

        if (i + 1) % 50 == 0:
            print(f"  [{i + 1}/{len(eval_data)}] {cve_id} -> {protocols}")

    # Save results
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["cve_id", "gt_protocol", "discovered", "gt_found", "relation"],
        )
        writer.writeheader()
        writer.writerows(results)
    print(f"  Saved to {output_path}")

    return compute_metrics(results)


def compute_metrics(results: list) -> dict:
    """Compute Pass 1 metrics from results."""
    if not results:
        return {
            "recall": 0,
            "precision": 0,
            "f1": 0,
            "tp": 0,
            "fn": 0,
            "fp": 0,
            "tn": 0,
            "n_related": 0,
            "n_unrelated": 0,
            "specificity": 0,
        }

    # Related = Directly Related + Dependent
    related = [r for r in results if r["relation"] in ("Directly Related", "Dependent")]
    unrelated = [r for r in results if r["relation"] == "Unrelated"]

    # For Related: TP = discovered, FN = not discovered
    tp = sum(1 for r in related if r["gt_found"] == "True" or r["gt_found"] is True)
    fn = len(related) - tp

    # For Unrelated: FP = discovered, TN = not discovered
    fp = sum(1 for r in unrelated if r["gt_found"] == "True" or r["gt_found"] is True)
    tn = len(unrelated) - fp

    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    f1 = (
        2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    )
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0

    return {
        "n_related": len(related),
        "n_unrelated": len(unrelated),
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "specificity": specificity,
    }


def create_comparison_figure(metrics: dict):
    """Create comparison bar chart."""
    models = list(metrics.keys())

    fig, ax = plt.subplots(figsize=(8, 5))

    x = np.arange(len(models))
    width = 0.25

    recall = [metrics[m]["recall"] * 100 for m in models]
    precision = [metrics[m]["precision"] * 100 for m in models]
    f1 = [metrics[m]["f1"] * 100 for m in models]

    bars1 = ax.bar(x - width, recall, width, label="Recall", color="#2ecc71")
    bars2 = ax.bar(x, precision, width, label="Precision", color="#3498db")
    bars3 = ax.bar(x + width, f1, width, label="F1", color="#9b59b6")

    ax.set_ylabel("Score (%)", fontsize=12)
    ax.set_xlabel("Model", fontsize=12)
    ax.set_title("Pass 1: Protocol Detection Performance by Model", fontsize=13)
    ax.set_xticks(x)
    ax.set_xticklabels(models, fontsize=11)
    ax.legend(loc="lower right")
    ax.set_ylim(0, 105)
    ax.grid(axis="y", alpha=0.3)

    # Add value labels
    for bars in [bars1, bars2, bars3]:
        for bar in bars:
            height = bar.get_height()
            ax.annotate(
                f"{height:.1f}",
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=9,
            )

    plt.tight_layout()
    FIG_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(FIG_OUTPUT, dpi=150, bbox_inches="tight")
    print(f"\nSaved: {FIG_OUTPUT}")


def main():
    client = OpenAI()
    dataset, few_shot_ids = load_dataset()
    print(f"Dataset: {len(dataset)} CVEs, {len(few_shot_ids)} few-shot excluded")

    all_metrics = {}

    for model in MODELS:
        metrics = evaluate_model(client, model, dataset, few_shot_ids)
        all_metrics[model] = metrics
        print(f"\n{model}:")
        print(
            f"  Recall: {metrics['recall'] * 100:.1f}% ({metrics['tp']}/{metrics['tp'] + metrics['fn']})"
        )
        print(
            f"  Precision: {metrics['precision'] * 100:.1f}% ({metrics['tp']}/{metrics['tp'] + metrics['fp']})"
        )
        print(f"  F1: {metrics['f1'] * 100:.1f}%")

    create_comparison_figure(all_metrics)

    print("\n=== Summary ===")
    print(f"{'Model':<15} {'Recall':>10} {'Precision':>10} {'F1':>10}")
    print("-" * 50)
    for model, m in all_metrics.items():
        print(
            f"{model:<15} {m['recall'] * 100:>9.1f}% {m['precision'] * 100:>9.1f}% {m['f1'] * 100:>9.1f}%"
        )


if __name__ == "__main__":
    main()
