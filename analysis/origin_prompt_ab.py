"""
A/B the Phase-2 ORIGIN definition: committed prompt (git HEAD, used for the April 2026 corpus run)
vs current working-tree prompt (adds the "NEVER ATTEMPTS -> Logic" KEY TEST, edited ~Sep 2026).
Same model, configs, few-shot examples, eval set (255). Output: output/v3/evals/origin_prompt_ab.json
"""

import csv
import json
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import prompts.templates as T  # noqa: E402
from prompts import get_config  # noqa: E402
from data_utils import load_few_shot_pool, sample_few_shot_examples, get_few_shot_cve_ids  # noqa: E402
from llm_classifier import LLMClassifier  # noqa: E402

NAMES = ["SYSTEM_PROMPT_REGULAR", "SYSTEM_PROMPT_COT", "SYSTEM_PROMPT_VENDOR", "SYSTEM_PROMPT_COT_VENDOR"]
old_src = subprocess.run(["git", "-C", str(ROOT), "show", "HEAD:src/prompts/templates.py"],
                         capture_output=True, text=True, check=True).stdout
ns = {"__name__": "old_templates"}
exec(compile(old_src.replace("from data_utils import CVERecord", "pass"), "old_templates", "exec"), ns)  # noqa: S102
VARIANTS = {"committed_april": {k: ns[k] for k in NAMES}, "current": {k: getattr(T, k) for k in NAMES}}
assert VARIANTS["committed_april"]["SYSTEM_PROMPT_COT_VENDOR"] != VARIANTS["current"]["SYSTEM_PROMPT_COT_VENDOR"]

few = get_few_shot_cve_ids()
rows = [r for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8"))
        if r["CVE-ID"] not in few]
pool = load_few_shot_pool()
clf = LLMClassifier(model="gpt-4o-mini", request_delay=0)


def run(cfgname, r):
    cfg = get_config(cfgname)
    ex = sample_few_shot_examples(pool, n_per_class=cfg.shot_count, seed=42, protocol=r["Protocol"].upper(),
                                  example_source=cfg.example_source)
    res = clf.classify(cve_id=r["CVE-ID"], description=r["Description"], protocol=r["Protocol"].upper(), config=cfg,
                       few_shot_examples=ex, vendor=r.get("Vendor", ""), software=r.get("Software", ""))
    return res.predicted_relation, res.predicted_origin


out = {}
for vname, consts in VARIANTS.items():
    for k, v in consts.items():
        setattr(T, k, v)  # build_messages reads these module globals
    for cfgname in ("3-shot-cot-cpe-same", "3-shot-cot-cpe-diff"):
        preds = list(ThreadPoolExecutor(16).map(lambda r: run(cfgname, r), rows))
        g_o = [r["Origin"] for r in rows]
        p_o = [p[1] for p in preds]
        g_r = [r["Relation"] for r in rows]
        p_r = [p[0] for p in preds]
        tp = sum(g == "Logic" and p == "Logic" for g, p in zip(g_o, p_o))
        fp = sum(g != "Logic" and p == "Logic" for g, p in zip(g_o, p_o))
        fn = sum(g == "Logic" and p != "Logic" for g, p in zip(g_o, p_o))
        d = {"origin_acc": sum(a == b for a, b in zip(g_o, p_o)) / len(rows),
             "relation_acc": sum(a == b for a, b in zip(g_r, p_r)) / len(rows),
             "pred_logic": sum(p == "Logic" for p in p_o), "gold_logic": sum(g == "Logic" for g in g_o),
             "logic_precision": tp / (tp + fp) if tp + fp else None, "logic_recall": tp / (tp + fn) if tp + fn else None,
             "dp_pred_logic": sum(p == "Logic" for g, p in zip(g_r, p_o) if g == "Dependent"),
             "dp_n": sum(g == "Dependent" for g in g_r)}
        out[f"{vname}|{cfgname}"] = d
        print(f"{vname:16s} {cfgname:22s} ori {d['origin_acc']:.1%} rel {d['relation_acc']:.1%} "
              f"predLogic {d['pred_logic']}/{len(rows)} (gold {d['gold_logic']}) LG P {d['logic_precision']:.2f} "
              f"R {d['logic_recall']:.2f}  DP->Logic {d['dp_pred_logic']}/{d['dp_n']}", flush=True)
json.dump(out, open(ROOT / "output/v3/evals/origin_prompt_ab.json", "w"), indent=1)
