"""
Post-training-cutoff test: full ProtoCVE pipeline on 18 famous 2025/2026 CVEs
(Nginx2Shell, MadeYouReset, Erlang SSH, React2Shell, CitrixBleed 2/3, PHP2Shell, ...).

All are published after gpt-4o-mini's training cutoff (Oct 2023); the two Nginx2Shell
CVEs were published 2026-11-18. Descriptions are verbatim CNA text from cveawg.mitre.org.

Scoring
  protocol: any expected protocol appears in the Phase 1 list (SSL/TLS ~ TLS ~ SSL,
            HTTPS ~ HTTP for HTTP CVEs; HTTP/2 must be named explicitly)
  relation / origin: taken from the Phase 2 classification of the matched expected
            protocol (not of whichever protocol came first)
Expected labels are DRAFT until confirmed by an expert (Label-Status column).

Usage: uv run python analysis/eval_famous_2025_2026.py [--repeats 3]
Output: output/v3/evals/famous_2025_2026.json
"""

import argparse
import csv
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from openai import OpenAI  # noqa: E402
from prompts import get_config  # noqa: E402
from data_utils import load_few_shot_pool  # noqa: E402
from llm_classifier import LLMClassifier  # noqa: E402

sys.path.insert(0, str(ROOT / "analysis"))
from eval_academic_cves import BEST_CONFIG, run_phase1, run_phase2  # noqa: E402

DATA = ROOT / "data" / "famous_2025_2026_cves.csv"
OUT = ROOT / "output" / "v3" / "evals" / "famous_2025_2026.json"


def canon(p):
    p = p.upper().strip()
    return {"TLS": "SSL/TLS", "SSL": "SSL/TLS", "TLS/SSL": "SSL/TLS", "HTTPS": "HTTP",
            "HTTP2": "HTTP/2", "RESP": "REDIS"}.get(p, p)


def evaluate(client, classifier, config, pool, row):
    protos = run_phase1(client, row["CVE-ID"], row["Description"])
    expected = [canon(p) for p in row["Expected-Protocols"].split(";")]
    found = {canon(p): p for p in protos}
    match = next((found[e] for e in expected if e in found), None)
    res = {"cve_id": row["CVE-ID"], "nickname": row["Nickname"], "phase1": protos,
           "expected_protocols": expected, "protocol_match": match is not None,
           "matched_protocol": match}
    if match:
        c = run_phase2(classifier, row["CVE-ID"], row["Description"], match, config, pool,
                       row.get("Vendor", ""), row.get("Product", ""))
        res.update({"relation": c["relationship"], "origin": c["origin"], "reasoning": c["reasoning"],
                    "relation_match": c["relationship"] == row["Expected-Relation"],
                    "origin_match": c["origin"] == row["Expected-Origin"]})
    else:
        res.update({"relation": None, "origin": None, "relation_match": False, "origin_match": False})
    res["expected_relation"] = row["Expected-Relation"]
    res["expected_origin"] = row["Expected-Origin"]
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=3, help="runs per CVE (temp-0 output still varies)")
    a = ap.parse_args()
    rows = list(csv.DictReader(open(DATA, encoding="utf-8")))
    client = OpenAI()
    config = get_config(BEST_CONFIG)
    pool = load_few_shot_pool()
    classifier = LLMClassifier(model="gpt-4o-mini")

    runs = []
    for i in range(a.repeats):
        with ThreadPoolExecutor(8) as ex:
            runs.append(list(ex.map(lambda r: evaluate(client, classifier, config, pool, r), rows)))
    summary = []
    for i, run in enumerate(runs):
        n = len(run)
        p = sum(r["protocol_match"] for r in run)
        rel = sum(r["relation_match"] for r in run)
        org = sum(r["origin_match"] for r in run)
        full = sum(r["protocol_match"] and r["relation_match"] and r["origin_match"] for r in run)
        summary.append({"run": i, "n": n, "protocol": p, "relation": rel, "origin": org, "all_three": full})
        print(f"run {i}: protocol {p}/{n}  relation {rel}/{n}  origin {org}/{n}  all three {full}/{n}")
    print("\nper CVE (run 0 | protocol hits across runs):")
    for j, r in enumerate(runs[0]):
        hits = sum(run[j]["protocol_match"] for run in runs)
        print(f"  {r['cve_id']:16s} {r['nickname'][:30]:30s} phase1={r['phase1']} -> {r['matched_protocol']} "
              f"{r['relation']}/{r['origin']} (exp {r['expected_relation']}/{r['expected_origin']}) "
              f"proto {hits}/{len(runs)}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    json.dump({"config": BEST_CONFIG, "model": "gpt-4o-mini", "summary": summary, "runs": runs},
              open(OUT, "w"), indent=1)
    print(f"saved {OUT}")


if __name__ == "__main__":
    main()
