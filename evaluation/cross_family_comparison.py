"""
Cross-family model comparison on the 255-CVE eval set (373 labeled minus few-shot pool):
Claude and Gemini via Vertex AI (GCP project $ANTHROPIC_VERTEX_PROJECT_ID), same prompts as the paper.

  Phase 1: SYSTEM_PROMPT_DISCOVERY (V5), scored with phase1_eval_rederive.norm/prf.
  Phase 2: reference config 3-shot-cot-cpe-same (committed prompts, few-shot seed 42, gold protocol given),
           scored like phase2_all_configs.py (invalid outputs count as wrong).

Resumable: raw outputs cached in output/v3/evals/cross_family_raw.jsonl.
Summary -> output/v3/evals/cross_family.json

Usage: .venv/bin/python evaluation/cross_family_comparison.py [--models a,b] [--workers 8]
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluation")]
from prompts import get_config  # noqa: E402
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY, build_messages  # noqa: E402
from data_utils import load_few_shot_pool, sample_few_shot_examples, get_few_shot_cve_ids  # noqa: E402
from phase1_eval_rederive import norm, prf as prf1  # noqa: E402
from phase2_all_configs import prf as prf2, norm_rel, REL, ORI  # noqa: E402

SEED = 42
CFG = "3-shot-cot-cpe-same"
OUT = ROOT / "output" / "v3" / "evals"
RAW = OUT / "cross_family_raw.jsonl"
PROJECT = os.environ["ANTHROPIC_VERTEX_PROJECT_ID"]
REGION = os.environ.get("CLOUD_ML_REGION", "global")
DEFAULT_MODELS = ["claude-haiku-5-5", "gemini-3.8-flash", "claude-sonnet-5-5", "gemini-3.1-pro-preview"]
MAX_TOKENS = {1: 1024, 2: 2048}  # OpenAI runs used 256/512; Claude CoT exceeds 512 and gets truncated

_tok = {"t": None, "ts": 0.0}
_tok_lock = threading.Lock()


def gcp_token():
    with _tok_lock:
        if time.time() - _tok["ts"] > 1500:
            _tok["t"] = subprocess.check_output(
                ["gcloud", "auth", "application-default", "print-access-token"], text=True).strip()
            _tok["ts"] = time.time()
        return _tok["t"]


_claude = None


def call_claude(model, messages, max_tokens):
    global _claude
    if _claude is None:
        from anthropic import AnthropicVertex
        _claude = AnthropicVertex(project_id=PROJECT, region=REGION)
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    msgs = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
    r = _claude.messages.create(model=model, system=system, messages=msgs, max_tokens=max_tokens)  # Claude 5.5: no temperature parameter
    return "".join(b.text for b in r.content if b.type == "text")


def call_gemini(model, messages, max_tokens):
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    contents = [{"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                for m in messages if m["role"] != "system"]
    # thinking models spend output tokens on reasoning: give headroom beyond the visible-answer budget
    body = {"systemInstruction": {"parts": [{"text": system}]}, "contents": contents,
            "generationConfig": {"temperature": 0, "maxOutputTokens": max_tokens + 8192}}
    url = (f"https://aiplatform.googleapis.com/v1/projects/{PROJECT}/locations/{REGION}"
           f"/publishers/google/models/{model}:generateContent")
    r = requests.post(url, json=body, timeout=300, headers={
        "Authorization": f"Bearer {gcp_token()}", "x-goog-user-project": PROJECT})
    if r.status_code != 200:
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:300]}")
    cand = r.json().get("candidates", [{}])[0]
    return "".join(p.get("text", "") for p in cand.get("content", {}).get("parts", []) if not p.get("thought"))


def call(model, messages, max_tokens):
    fn = call_claude if model.startswith("claude") else call_gemini
    err = None
    for attempt in range(6):
        try:
            txt = fn(model, messages, max_tokens)
            if txt.strip():
                return txt
            err = "empty response"
        except Exception as e:  # noqa: BLE001
            err = str(e)[:300]
        time.sleep(2 * 2 ** attempt)
    raise RuntimeError(err)


def parse_json(txt):
    cleaned = re.sub(r"```(?:json)?\s*", "", txt).strip().rstrip("`").strip()
    for cand in (txt, cleaned):
        try:
            return json.loads(cand)
        except json.JSONDecodeError:
            pass
    m = re.search(r"\{.*\}", cleaned, re.DOTALL)
    return json.loads(m.group()) if m else None


def run_phase1(model, r):
    msgs = [{"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
            {"role": "user", "content": USER_PROMPT_DISCOVERY.format(cve_id=r["CVE-ID"], description=r["Description"])}]
    try:
        txt = call(model, msgs, MAX_TOKENS[1])
        d = parse_json(txt)
        return {"protocols": [p.strip().upper() for p in d.get("protocols", []) if p], "success": True}
    except Exception as e:  # noqa: BLE001
        return {"protocols": [], "success": False, "error": str(e)[:300]}


def run_phase2(model, r, pool, cfg):
    proto = r["Protocol"].upper()
    ex = sample_few_shot_examples(pool, n_per_class=cfg.shot_count, seed=SEED, protocol=proto,
                                  example_source=cfg.example_source)
    msgs = build_messages(cve_id=r["CVE-ID"], description=r["Description"], protocol=proto, use_cot=cfg.use_cot,
                          few_shot_examples=ex, include_cpe=cfg.include_cpe, vendor=r.get("Vendor", ""),
                          software=r.get("Software", ""))
    try:
        d = parse_json(call(model, msgs, MAX_TOKENS[2])) or {}
    except Exception as e:  # noqa: BLE001
        return {"pred_relation": "INVALID", "pred_origin": "INVALID", "success": False, "error": str(e)[:300]}
    rel = str(d.get("relationship", "")).strip()
    ori = str(d.get("origin", "")).strip()
    rel = "Directly Related" if rel.lower() == "related" else rel
    rel = next((c for c in REL if c.lower() == rel.lower()), rel)
    ori = next((c for c in ORI if c.lower() == ori.lower()), ori)
    ok = rel in REL and ori in ORI
    return {"pred_relation": rel if ok else "INVALID", "pred_origin": ori if ok else "INVALID", "success": ok}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=",".join(DEFAULT_MODELS))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0, help="smoke test: first N CVEs only (no summary write)")
    a = ap.parse_args()
    models = a.models.split(",")

    few = get_few_shot_cve_ids()
    rows = [r for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8"))
            if r["CVE-ID"] not in few]
    if a.limit:
        rows = rows[:a.limit]
    pool = load_few_shot_pool()
    cfg = get_config(CFG)

    done = {}
    if RAW.exists():
        for line in open(RAW):
            x = json.loads(line)
            if x.get("success"):
                done[(x["model"], x["phase"], x["cve_id"])] = x
    lock = threading.Lock()
    fh = open(RAW, "a")

    def work(item):
        model, phase, r = item
        x = run_phase1(model, r) if phase == 1 else run_phase2(model, r, pool, cfg)
        x.update(model=model, phase=phase, cve_id=r["CVE-ID"])
        with lock:
            fh.write(json.dumps(x) + "\n")
            fh.flush()
            if x["success"]:
                done[(model, phase, r["CVE-ID"])] = x

    todo = [(m, ph, r) for m in models for ph in (1, 2) for r in rows if (m, ph, r["CVE-ID"]) not in done]
    print(f"{len(models)} models x 2 phases x {len(rows)} CVEs; {len(todo)} to run", flush=True)
    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(work, todo))
    fh.close()

    summary = json.load(open(OUT / "cross_family.json")) if (OUT / "cross_family.json").exists() else {}
    summary.update({"n": len(rows), "config": CFG, "project": PROJECT})
    summary.setdefault("models", {})
    for m in models:
        tp = fp = fn = 0
        p1_fail = 0
        for r in rows:
            x = done.get((m, 1, r["CVE-ID"]))
            p1_fail += x is None
            pred = x["protocols"] if x else []
            pos = r["Relation"] in ("Directly Related", "Dependent")
            hit = norm(r["Protocol"]) in {norm(p) for p in pred}
            tp += hit and pos
            fp += hit and not pos
            fn += (not hit) and pos
        got = [done.get((m, 2, r["CVE-ID"]), {"pred_relation": "INVALID", "pred_origin": "INVALID"}) for r in rows]
        g_rel = [norm_rel(r["Relation"]) for r in rows]
        p_rel = [norm_rel(x["pred_relation"]) for x in got]
        g_ori = [r["Origin"] for r in rows]
        p_ori = [x["pred_origin"] for x in got]
        n = len(rows)
        summary["models"][m] = {
            "phase1": {**prf1(tp, fp, fn), "failed": p1_fail},
            "phase2": {"relation_acc": sum(g == p for g, p in zip(g_rel, p_rel)) / n,
                       "origin_acc": sum(g == p for g, p in zip(g_ori, p_ori)) / n,
                       "joint_acc": sum(a_ == b and c == d for a_, b, c, d in zip(g_rel, p_rel, g_ori, p_ori)) / n,
                       "failed": sum((m, 2, r["CVE-ID"]) not in done for r in rows),
                       "relation_prf": prf2(g_rel, p_rel, REL), "origin_prf": prf2(g_ori, p_ori, ORI),
                       "pred_relation_dist": dict(Counter(p_rel)), "pred_origin_dist": dict(Counter(p_ori))},
        }
        d1, d2 = summary["models"][m]["phase1"], summary["models"][m]["phase2"]
        print(f"{m:24s} P1 P={d1['precision']:.1f} R={d1['recall']:.1f} F1={d1['f1']:.1f} fail={d1['failed']} | "
              f"P2 rel {d2['relation_acc']:.1%} ori {d2['origin_acc']:.1%} joint {d2['joint_acc']:.1%} "
              f"fail={d2['failed']}", flush=True)
    if not a.limit:
        json.dump(summary, open(OUT / "cross_family.json", "w"), indent=1)


if __name__ == "__main__":
    main()
