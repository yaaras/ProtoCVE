"""Phase 1 (default prompt, V5) on the 255-CVE eval set for gpt-4o-mini / gpt-4o / o3-mini.
Same scoring as evaluation/phase1_eval_rederive.py (protocol match, Related/Dependent positive).
Output: output/v3/evals/phase1_models.json"""
import csv, json, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "evaluation"))
from openai import OpenAI  # noqa: E402
from prompts.templates import SYSTEM_PROMPT_DISCOVERY, USER_PROMPT_DISCOVERY  # noqa: E402
from data_utils import get_few_shot_cve_ids  # noqa: E402
from phase1_eval_rederive import norm, prf  # noqa: E402

client = OpenAI()

def call(model, cve_id, desc):
    kw = dict(model=model, messages=[{"role": "system", "content": SYSTEM_PROMPT_DISCOVERY},
              {"role": "user", "content": USER_PROMPT_DISCOVERY.format(cve_id=cve_id, description=desc)}])
    kw.update({"max_completion_tokens": 4000} if model.startswith("o") else {"temperature": 0, "max_tokens": 256})
    for _ in range(3):
        try:
            c = client.chat.completions.create(**kw).choices[0].message.content.strip()
            if c.startswith("```"):
                c = c.split("```")[1]; c = c[4:] if c.startswith("json") else c
            return [p.strip().upper() for p in json.loads(c.strip()).get("protocols", []) if p]
        except Exception as e:  # noqa: BLE001
            err = str(e)
    return {"error": err}

few = get_few_shot_cve_ids()
rows = [r for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8")) if r["CVE-ID"] not in few]
out = {"n": len(rows), "models": {}}
for model in ("gpt-4o-mini", "gpt-4o", "o3-mini"):
    preds = list(ThreadPoolExecutor(12).map(lambda r: call(model, r["CVE-ID"], r["Description"]), rows))
    tp = fp = fn = errs = 0
    for r, p in zip(rows, preds):
        if isinstance(p, dict):
            errs += 1; p = []
        pos = r["Relation"] in ("Directly Related", "Dependent")
        hit = norm(r["Protocol"]) in {norm(x) for x in p}
        tp += hit and pos; fp += hit and not pos; fn += (not hit) and pos
    out["models"][model] = {**prf(tp, fp, fn), "errors": errs,
                            "preds": {r["CVE-ID"]: p for r, p in zip(rows, preds)}}
    d = out["models"][model]
    print(f"{model:12s} n={len(rows)} P={d['precision']:.1f} R={d['recall']:.1f} F1={d['f1']:.1f} errors={errs}")
json.dump(out, open(ROOT / "output/v3/evals/phase1_models.json", "w"), indent=1)
