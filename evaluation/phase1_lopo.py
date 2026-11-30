"""
Phase 1 leave-one-protocol-out (reviewer request): for each study protocol p, remove p
from the prompt's candidate lists and from its dedicated example line, then measure
Phase 1 recall for p on the eval-set CVEs labeled p (Directly/Dependent-Related).
Baseline = full prompt predictions from output/v3/evals/phase1_models.json (gpt-4o-mini).

Output: output/v3/evals/phase1_lopo.json
"""

import csv
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "evaluation"))
from openai import OpenAI  # noqa: E402
from prompts.templates import SYSTEM_PROMPT_DISCOVERY as P, USER_PROMPT_DISCOVERY as U  # noqa: E402
from data_utils import get_few_shot_cve_ids  # noqa: E402
from phase1_eval_rederive import norm  # noqa: E402

# protocol label in dataset -> substrings to delete from the prompt
REMOVE = {
    "DNS": ["DNS, ", '- DNS server crash → ["DNS"]\n'],
    "SSH": ["SSH, ", '- SSH buffer overflow → ["SSH"]\n'],
    "FTP": ["FTP, "],
    "SMTP": ["SMTP, "],
    "POP3": ["POP3, "],
    "DHCP": ["DHCP, "],
    "BGP": ["BGP, "],
    "SSL": ["SSL/TLS, ", '- TLS certificate validation bug → ["TLS"]\n'],
    "ICMP": ["ICMP, "],
    "ARP": ["ARP, "],
}


def variant(p):
    s = P
    for frag in REMOVE[p]:
        assert frag in s, (p, frag)
        s = s.replace(frag, "")
    return s


client = OpenAI()


def call(system, cid, desc):
    for _ in range(3):
        try:
            c = client.chat.completions.create(
                model="gpt-4o-mini", temperature=0, max_tokens=256,
                messages=[{"role": "system", "content": system},
                          {"role": "user", "content": U.format(cve_id=cid, description=desc)}]
            ).choices[0].message.content.strip()
            if c.startswith("```"):
                c = c.split("```")[1]
                c = c[4:] if c.startswith("json") else c
            return [x.strip().upper() for x in json.loads(c.strip()).get("protocols", []) if x]
        except Exception:  # noqa: BLE001
            continue
    return None


def main():
    few = get_few_shot_cve_ids()
    rows = [r for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8"))
            if r["CVE-ID"] not in few and r["Relation"] in ("Directly Related", "Dependent")]
    base = json.load(open(ROOT / "output/v3/evals/phase1_models.json"))["models"]["gpt-4o-mini"]["preds"]
    out = {}
    for p in REMOVE:
        sub = [r for r in rows if r["Protocol"] == p]
        sp = variant(p)
        preds = list(ThreadPoolExecutor(12).map(lambda r: call(sp, r["CVE-ID"], r["Description"]), sub))
        hit = sum(norm(p) in {norm(x) for x in (pr or [])} for pr in preds)
        bhit = sum(norm(p) in {norm(x) for x in base[r["CVE-ID"]]} for r in sub)
        out[p] = {"n": len(sub), "recall_full_prompt": bhit / len(sub), "recall_held_out": hit / len(sub),
                  "errors": sum(pr is None for pr in preds),
                  "preds": {r["CVE-ID"]: pr for r, pr in zip(sub, preds)}}
        print(f"{p:5s} n={len(sub):3d} full {bhit}/{len(sub)} ({bhit/len(sub):.0%})  held-out {hit}/{len(sub)} ({hit/len(sub):.0%})")
    tn = sum(v["n"] for v in out.values())
    tf = sum(v["recall_full_prompt"] * v["n"] for v in out.values())
    th = sum(v["recall_held_out"] * v["n"] for v in out.values())
    print(f"ALL   n={tn} full {tf/tn:.1%} held-out {th/tn:.1%}")
    out["_overall"] = {"n": tn, "recall_full_prompt": tf / tn, "recall_held_out": th / tn}
    json.dump(out, open(ROOT / "output/v3/evals/phase1_lopo.json", "w"), indent=1)


if __name__ == "__main__":
    main()
