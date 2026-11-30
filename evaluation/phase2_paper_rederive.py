"""
Extra Phase-2 runs needed to re-derive the paper's Phase-2 tables on the CURRENT labels with the
committed Phase-2 prompt (gpt-4o-mini unless stated). Resumable cache: output/v3/evals/phase2_paper_extra_raw.jsonl

  fullset   reference config 3-shot-cot-cpe-same on all 373 CVEs (per-class tables use the full set,
            as in the original paper; the 255 eval CVEs are reused from phase2_raw.jsonl)
  gpt4o     GPT-4o on 0-shot-cot-cpe and k-shot-cot-cpe-same (k=1..5), eval set n=255
  onephase  one-phase prompts (plain and CoT) from evaluation/eval_1phase_vs_2phase.py, eval set n=255

Output summary: output/v3/evals/phase2_paper_extra.json
Usage: uv run python evaluation/phase2_paper_rederive.py [--parts fullset,gpt4o,onephase] [--workers 12]
"""

import argparse
import csv
import json
import sys
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluation")]
from openai import OpenAI  # noqa: E402
from prompts import get_config  # noqa: E402
from data_utils import load_few_shot_pool, sample_few_shot_examples, get_few_shot_cve_ids  # noqa: E402
from llm_classifier import LLMClassifier  # noqa: E402
import eval_1phase_vs_2phase as OP  # noqa: E402

EV = ROOT / "output/v3/evals"
RAW = EV / "phase2_paper_extra_raw.jsonl"
REL = ["Directly Related", "Dependent", "Unrelated"]
ORI = ["Implementation", "Logic"]


def norm_rel(r):
    return "Directly Related" if r in ("Directly Related", "Related") else r


def prf(gold, pred, classes):
    out = {}
    for c in classes:
        tp = sum(g == c and p == c for g, p in zip(gold, pred))
        fp = sum(g != c and p == c for g, p in zip(gold, pred))
        fn = sum(g == c and p != c for g, p in zip(gold, pred))
        P = tp / (tp + fp) if tp + fp else 0.0
        R = tp / (tp + fn) if tp + fn else 0.0
        out[c] = {"precision": P, "recall": R, "f1": 2 * P * R / (P + R) if P + R else 0.0,
                  "support": sum(g == c for g in gold)}
    n = len(gold)
    for avg in ("macro", "weighted"):
        w = (lambda c: 1 / len(classes)) if avg == "macro" else (lambda c: out[c]["support"] / n)
        out[avg] = {m: sum(w(c) * out[c][m] for c in classes) for m in ("precision", "recall", "f1")}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts", default="fullset,gpt4o,onephase")
    ap.add_argument("--workers", type=int, default=12)
    a = ap.parse_args()
    parts = a.parts.split(",")

    rows = list(csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8")))
    few = get_few_shot_cve_ids()
    ev = [r for r in rows if r["CVE-ID"] not in few]
    gold = {r["CVE-ID"]: r for r in rows}
    pool = load_few_shot_pool()

    done = {}
    if RAW.exists():
        for line in open(RAW):
            x = json.loads(line)
            if x.get("ok"):
                done[(x["part"], x["key"], x["cve_id"])] = x
    lock = threading.Lock()
    fh = open(RAW, "a")

    def save(x):
        with lock:
            fh.write(json.dumps(x) + "\n")
            fh.flush()
            if x["ok"]:
                done[(x["part"], x["key"], x["cve_id"])] = x

    clfs = {m: LLMClassifier(model=m, request_delay=0) for m in ("gpt-4o-mini", "gpt-4o")}

    def phase2(part, model, cfgname, r):
        if (part, f"{model}|{cfgname}", r["CVE-ID"]) in done:
            return
        cfg = get_config(cfgname)
        ex = sample_few_shot_examples(pool, n_per_class=cfg.shot_count, seed=42, protocol=r["Protocol"].upper(),
                                      example_source=cfg.example_source)
        res = clfs[model].classify(cve_id=r["CVE-ID"], description=r["Description"], protocol=r["Protocol"].upper(),
                                   config=cfg, few_shot_examples=ex, vendor=r.get("Vendor", ""),
                                   software=r.get("Software", ""))
        save({"part": part, "key": f"{model}|{cfgname}", "cve_id": r["CVE-ID"], "rel": res.predicted_relation,
              "ori": res.predicted_origin, "ok": bool(res.success)})

    client = OpenAI()

    def onephase(cot, r):
        key = "cot" if cot else "plain"
        if ("onephase", key, r["CVE-ID"]) in done:
            return
        out = OP.run_1phase(client, r["CVE-ID"], r["Description"], "gpt-4o-mini", cot)
        save({"part": "onephase", "key": key, "cve_id": r["CVE-ID"], "pred": out.get("protocols", []), "ok": True})

    jobs = []
    if "fullset" in parts:
        jobs += [lambda r=r: phase2("fullset", "gpt-4o-mini", "3-shot-cot-cpe-same", r) for r in rows if r["CVE-ID"] in few]
    if "gpt4o" in parts:
        for c in ["0-shot-cot-cpe"] + [f"{k}-shot-cot-cpe-same" for k in range(1, 6)]:
            jobs += [lambda r=r, c=c: phase2("gpt4o", "gpt-4o", c, r) for r in ev]
    if "onephase" in parts:
        jobs += [lambda r=r, cot=cot: onephase(cot, r) for r in ev for cot in (False, True)]
    print(f"{len(jobs)} jobs (cached ones skip)", flush=True)
    with ThreadPoolExecutor(a.workers) as ex_:
        list(ex_.map(lambda f: f(), jobs))
    fh.close()

    out = {}
    # ---- full-set per-class tables (373): 255 from phase2_raw.jsonl + 118 from this run
    p2raw = {}
    for line in open(EV / "phase2_raw.jsonl"):
        x = json.loads(line)
        if x["config"] == "3-shot-cot-cpe-same" and x.get("success"):
            p2raw[x["cve_id"]] = (x["pred_relation"], x["pred_origin"])
    for (part, key, cid), x in done.items():
        if part == "fullset":
            p2raw[cid] = (x["rel"], x["ori"])
    got = [c for c in gold if c in p2raw]
    g_r = [norm_rel(gold[c]["Relation"]) for c in got]
    p_r = [norm_rel(p2raw[c][0]) for c in got]
    g_o = [gold[c]["Origin"] for c in got]
    p_o = [p2raw[c][1] for c in got]
    out["fullset_reference"] = {"n": len(got), "missing": len(gold) - len(got),
                                "relation_acc": sum(x == y for x, y in zip(g_r, p_r)) / len(got),
                                "origin_acc": sum(x == y for x, y in zip(g_o, p_o)) / len(got),
                                "relation_prf": prf(g_r, p_r, REL), "origin_prf": prf(g_o, p_o, ORI)}
    # ---- GPT-4o configs (255)
    g4 = {}
    for c in ["0-shot-cot-cpe"] + [f"{k}-shot-cot-cpe-same" for k in range(1, 6)]:
        res = {cid: done.get(("gpt4o", f"gpt-4o|{c}", cid)) for cid in (r["CVE-ID"] for r in ev)}
        n = len(res)
        rc = sum(1 for cid, x in res.items() if x and norm_rel(x["rel"]) == norm_rel(gold[cid]["Relation"]))
        oc = sum(1 for cid, x in res.items() if x and x["ori"] == gold[cid]["Origin"])
        jc = sum(1 for cid, x in res.items() if x and norm_rel(x["rel"]) == norm_rel(gold[cid]["Relation"])
                 and x["ori"] == gold[cid]["Origin"])
        g4[c] = {"n": n, "missing": sum(x is None for x in res.values()), "relation_acc": rc / n,
                 "origin_acc": oc / n, "joint_acc": jc / n}
    out["gpt4o"] = g4
    # ---- one-phase (255): detection over n; relation/origin/joint over detected (as in eval_1phase_vs_2phase.py)
    op = {}
    for key in ("plain", "cot"):
        det = rc = oc = jc = 0
        n = 0
        for r in ev:
            x = done.get(("onephase", key, r["CVE-ID"]))
            if x is None:
                continue
            n += 1
            gp = OP.normalize_protocol(r["Protocol"].upper())
            m = None
            for pred in x["pred"]:
                pp = OP.normalize_protocol(pred.get("name", ""))
                if pp == gp or (gp == "HTTP/2" and pp == "HTTP"):
                    m = pred
                    break
            if m:
                det += 1
                rok = norm_rel(m.get("relationship", "")) == norm_rel(r["Relation"])
                ook = m.get("origin", "") == r["Origin"]
                rc += rok
                oc += ook
                jc += rok and ook
        op[key] = {"n": n, "detection": det / n if n else None, "relation_acc": rc / det if det else None,
                   "origin_acc": oc / det if det else None, "joint_acc": jc / det if det else None}
    out["onephase"] = op
    json.dump(out, open(EV / "phase2_paper_extra.json", "w"), indent=1)
    print(json.dumps({k: (v if k != "fullset_reference" else {kk: vv for kk, vv in v.items() if kk not in ("relation_prf", "origin_prf")})
                      for k, v in out.items()}, indent=1))


if __name__ == "__main__":
    main()
