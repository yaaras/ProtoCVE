"""
Re-derive Phase 2 results on the CURRENT labels (data/cve_protocol_dataset_paper.csv):
all 34 prompt configurations x 255 eval CVEs (373 minus few-shot pool), gpt-4o-mini,
gold protocol given (Phase 2 is evaluated independently of Phase 1, as in the paper).

Resumable: raw predictions cached in output/v3/evals/phase2_raw.jsonl.
Summary -> output/v3/evals/phase2_configs.json
  per config: relation / origin / joint accuracy, per-class P/R/F1 (relation, origin),
  macro-F1, confusion matrix (relation).

Usage: uv run python evaluation/phase2_all_configs.py [--configs a,b] [--workers 16]
"""

import argparse
import csv
import json
import sys
import threading
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from prompts import get_config, list_configs  # noqa: E402
from data_utils import load_few_shot_pool, sample_few_shot_examples, get_few_shot_cve_ids  # noqa: E402
from llm_classifier import LLMClassifier  # noqa: E402

SEED = 42
MODEL = "gpt-4o-mini"
OUT = ROOT / "output" / "v3" / "evals"
RAW = OUT / "phase2_raw.jsonl"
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
    out["macro_f1"] = sum(out[c]["f1"] for c in classes) / len(classes)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default="")
    ap.add_argument("--workers", type=int, default=16)
    a = ap.parse_args()
    configs = a.configs.split(",") if a.configs else list_configs()

    few = get_few_shot_cve_ids()
    rows = [r for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8"))
            if r["CVE-ID"] not in few]
    pool = load_few_shot_pool()
    clf = LLMClassifier(model=MODEL, request_delay=0.0)
    OUT.mkdir(parents=True, exist_ok=True)

    done = {}
    if RAW.exists():
        for line in open(RAW):
            x = json.loads(line)
            if x.get("success"):
                done[(x["config"], x["cve_id"])] = x
    lock = threading.Lock()
    fh = open(RAW, "a")

    def work(item):
        cname, r = item
        if (cname, r["CVE-ID"]) in done:
            return
        cfg = get_config(cname)
        ex = sample_few_shot_examples(pool, n_per_class=cfg.shot_count, seed=SEED,
                                      protocol=r["Protocol"].upper(), example_source=cfg.example_source)
        res = clf.classify(cve_id=r["CVE-ID"], description=r["Description"], protocol=r["Protocol"].upper(),
                           config=cfg, few_shot_examples=ex, vendor=r.get("Vendor", ""),
                           software=r.get("Software", ""))
        x = {"config": cname, "cve_id": r["CVE-ID"], "pred_relation": res.predicted_relation,
             "pred_origin": res.predicted_origin, "success": bool(res.success)}
        with lock:
            fh.write(json.dumps(x) + "\n")
            fh.flush()
            if x["success"]:
                done[(cname, r["CVE-ID"])] = x

    todo = [(c, r) for c in configs for r in rows if (c, r["CVE-ID"]) not in done]
    print(f"{len(configs)} configs x {len(rows)} CVEs; {len(todo)} to run", flush=True)
    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(work, todo))
    fh.close()

    gold = {r["CVE-ID"]: r for r in rows}
    summary = {"n": len(rows), "model": MODEL, "labels": dict(Counter(norm_rel(r["Relation"]) for r in rows)),
               "configs": {}}
    for c in configs:
        # invalid/failed outputs count as wrong (prediction "INVALID"), so every config is scored on all CVEs
        got = [done.get((c, cid), {"cve_id": cid, "pred_relation": "INVALID", "pred_origin": "INVALID"})
               for cid in gold]
        g_rel = [norm_rel(gold[x["cve_id"]]["Relation"]) for x in got]
        p_rel = [norm_rel(x["pred_relation"]) for x in got]
        g_ori = [gold[x["cve_id"]]["Origin"] for x in got]
        p_ori = [x["pred_origin"] for x in got]
        n = len(got)
        conf = defaultdict(Counter)
        for g, p in zip(g_rel, p_rel):
            conf[g][p] += 1
        summary["configs"][c] = {
            "n": n, "missing": sum((c, cid) not in done for cid in gold),
            "relation_acc": sum(g == p for g, p in zip(g_rel, p_rel)) / n if n else None,
            "origin_acc": sum(g == p for g, p in zip(g_ori, p_ori)) / n if n else None,
            "joint_acc": sum(a == b and c_ == d for a, b, c_, d in zip(g_rel, p_rel, g_ori, p_ori)) / n if n else None,
            "relation_prf": prf(g_rel, p_rel, REL), "origin_prf": prf(g_ori, p_ori, ORI),
            "relation_confusion": {k: dict(v) for k, v in conf.items()},
        }
    json.dump(summary, open(OUT / "phase2_configs.json", "w"), indent=1)
    best = sorted(summary["configs"].items(), key=lambda kv: -(kv[1]["joint_acc"] or 0))[:8]
    for c, d in best:
        print(f"{c:24s} rel {d['relation_acc']:.1%} ori {d['origin_acc']:.1%} joint {d['joint_acc']:.1%} "
              f"relMacroF1 {d['relation_prf']['macro_f1']:.3f} missing {d['missing']}")


if __name__ == "__main__":
    main()
