"""
A/B: Phase-1 discovery prompt V1 (current) vs V2 (transport-layer rule).

Samples (fixed seed):
  labeled  - all 373 CVEs in data/cve_protocol_dataset_paper.csv
  random   - N random corpus CVEs whose V1 corpus output is non-empty
  tonly    - M random corpus CVEs whose V1 corpus output is TCP/UDP only

Both prompts are run live (gpt-4o-mini, temperature 0, same call shape as
corpus/run_full_corpus.py). Raw outputs -> output/tcp_prompt_ab/raw.jsonl,
summary -> output/tcp_prompt_ab/summary.json.

Usage:
    uv run python analysis/eval_tcp_prompt.py [--n-random 500] [--n-tonly 150] [--workers 16]
"""

import argparse
import csv
import json
import random
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from openai import OpenAI  # noqa: E402
from prompts.templates import (  # noqa: E402
    SYSTEM_PROMPT_DISCOVERY_V1, SYSTEM_PROMPT_DISCOVERY_V2, SYSTEM_PROMPT_DISCOVERY_V3, SYSTEM_PROMPT_DISCOVERY_V4, SYSTEM_PROMPT_DISCOVERY_V5,
    USER_PROMPT_DISCOVERY)

MODEL = "gpt-4o-mini"
SEED = 20261121
TRANSPORT = {"TCP", "UDP"}
OUT = ROOT / "output" / "tcp_prompt_ab"
PROMPTS = {"v1": SYSTEM_PROMPT_DISCOVERY_V1, "v2": SYSTEM_PROMPT_DISCOVERY_V2, "v3": SYSTEM_PROMPT_DISCOVERY_V3, "v4": SYSTEM_PROMPT_DISCOVERY_V4, "v5": SYSTEM_PROMPT_DISCOVERY_V5}
csv.field_size_limit(10**9)


def canon(p):
    p = p.strip().upper()
    return {"SSL": "SSL/TLS", "TLS": "SSL/TLS", "HTTPS": "HTTP"}.get(p, p)


def call(client, system, cve_id, desc):
    r = client.chat.completions.create(
        model=MODEL, temperature=0, max_tokens=256,
        messages=[{"role": "system", "content": system},
                  {"role": "user", "content": USER_PROMPT_DISCOVERY.format(cve_id=cve_id, description=desc)}])
    c = r.choices[0].message.content.strip()
    if c.startswith("```"):
        c = c.split("```")[1]
        c = c[4:] if c.startswith("json") else c
    return [p.strip().upper() for p in json.loads(c.strip()).get("protocols", []) if p]


def build_samples(n_random, n_tonly):
    rng = random.Random(SEED)
    labeled = [{"cve_id": r["CVE-ID"], "description": r["Description"], "label": r["Protocol"], "set": "labeled"}
               for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8"))]
    p1 = {}
    for r in csv.DictReader(open(ROOT / "output/pass1/pass1_results.csv")):
        try:
            p1[r["cve_id"]] = [x.upper() for x in json.loads(r["protocols"] or "[]")]
        except json.JSONDecodeError:
            pass
    desc = {r["cve_id"]: r["description"] for r in csv.DictReader(open(ROOT / "output/input/all_cves.csv"))}
    lab_ids = {x["cve_id"] for x in labeled}
    nonempty = sorted(c for c, v in p1.items() if v and c in desc and c not in lab_ids)
    tonly = sorted(c for c in nonempty if set(p1[c]) <= TRANSPORT)
    rand = rng.sample(nonempty, n_random)
    tsel = rng.sample(sorted(set(tonly) - set(rand)), n_tonly)
    rows = labeled + [{"cve_id": c, "description": desc[c], "label": "", "set": "random"} for c in rand] \
        + [{"cve_id": c, "description": desc[c], "label": "", "set": "tonly"} for c in tsel]
    for r in rows:
        r["v1_corpus"] = p1.get(r["cve_id"])
    return rows


def summarize(rows):
    s = {}
    for name in ("labeled", "random", "tonly"):
        sub = [r for r in rows if r["set"] == name and all(r.get(v) is not None for v in PROMPTS)]
        d = {"n": len(sub)}
        for v in PROMPTS:
            d[f"{v}_lists_with_tcp"] = sum("TCP" in r[v] for r in sub)
            d[f"{v}_transport_only"] = sum(bool(r[v]) and set(r[v]) <= TRANSPORT for r in sub)
            d[f"{v}_empty"] = sum(not r[v] for r in sub)
            # TCP rate per co-listed protocol (consistency)
            tot, wt = Counter(), Counter()
            for r in sub:
                ps = {canon(p) for p in r[v]}
                for p in ps - TRANSPORT:
                    tot[p] += 1
                    wt[p] += "TCP" in ps
            d[f"{v}_tcp_rate_by_protocol"] = {p: f"{wt[p]}/{tot[p]}" for p, _ in tot.most_common(12)}
            if name == "labeled":
                d[f"{v}_label_recall"] = sum(canon(r["label"]) in {canon(p) for p in r[v]} for r in sub)
        nt = lambda L: {canon(p) for p in L} - TRANSPORT  # noqa: E731
        for v in list(PROMPTS)[1:]:
            d[f"non_transport_set_identical_v1_{v}"] = sum(nt(r["v1"]) == nt(r[v]) for r in sub)
            d[f"v1_nonempty_to_{v}_empty"] = sum(bool(r["v1"]) and not r[v] for r in sub)
        if name != "labeled":
            d["v1_live_equals_v1_corpus"] = sum(r["v1"] == r["v1_corpus"] for r in sub)
        if name == "tonly":
            for v in list(PROMPTS)[1:]:
                d[f"{v}_outputs"] = dict(Counter(json.dumps(sorted(set(r[v]))) for r in sub).most_common(15))
        s[name] = d
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-random", type=int, default=500)
    ap.add_argument("--n-tonly", type=int, default=150)
    ap.add_argument("--workers", type=int, default=16)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    raw_path = OUT / "raw.jsonl"
    done = {}
    if raw_path.exists():
        for line in open(raw_path):
            x = json.loads(line)
            done[(x["cve_id"], x["set"])] = x
    rows = build_samples(a.n_random, a.n_tonly)
    client = OpenAI()

    def work(r):
        key = (r["cve_id"], r["set"])
        out = dict(done.get(key, r))
        for v, sp in PROMPTS.items():
            if out.get(v) is not None:
                continue
            try:
                out[v] = call(client, sp, r["cve_id"], r["description"])
            except Exception as e:  # logged, not fatal
                out[v] = None
                out[f"{v}_error"] = str(e)[:200]
        return out

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        res = list(ex.map(work, rows))
    with open(raw_path, "w") as f:
        for r in res:
            f.write(json.dumps(r) + "\n")
    errs = sum(r.get("v1") is None or r.get("v2") is None for r in res)
    s = summarize(res)
    s["errors"] = errs
    s["model"] = MODEL
    s["seed"] = SEED
    json.dump(s, open(OUT / "summary.json", "w"), indent=2)
    print(json.dumps(s, indent=2))


if __name__ == "__main__":
    main()
