"""Model-drift check: re-run Phase 2 today (same config 3-shot-cot-cpe-diff, same inputs) on a random sample of
April-classified corpus units and compare labels. Output: output/nvd20261121/drift_check.json"""
import csv, json, random, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from prompts import get_config  # noqa: E402
from data_utils import load_few_shot_pool, sample_few_shot_examples  # noqa: E402
from llm_classifier import LLMClassifier  # noqa: E402
csv.field_size_limit(10**9)
N = int(sys.argv[1]) if len(sys.argv) > 1 else 300
MODEL = sys.argv[2] if len(sys.argv) > 2 else "gpt-4o-mini"
TAG = sys.argv[3] if len(sys.argv) > 3 else "prompt"
inp = {r["cve_id"]: r for r in csv.DictReader(open(ROOT / "output/input/all_cves.csv", encoding="utf-8"))}
units = [r for r in csv.DictReader(open(ROOT / "output/pass2/pass2_results.csv", encoding="utf-8"))
         if r["success"] == "True" and r["protocol"].upper() in ("HTTP", "HTTPS")
         and r["predicted_relation"] in ("Directly Related", "Dependent") and r["cve_id"] in inp]
random.seed(20261121)
S = random.sample(units, N)
cfg = get_config("3-shot-cot-cpe-diff"); pool = load_few_shot_pool(); clf = LLMClassifier(model=MODEL, request_delay=0)
def run(u):
    c = inp[u["cve_id"]]
    ex = sample_few_shot_examples(pool, n_per_class=cfg.shot_count, seed=42, protocol=u["protocol"], example_source=cfg.example_source)
    r = clf.classify(cve_id=u["cve_id"], description=c["description"], protocol=u["protocol"], config=cfg,
                     few_shot_examples=ex, vendor=c.get("vendor", ""), software=c.get("product", ""))
    return {"cve_id": u["cve_id"], "protocol": u["protocol"], "april_rel": u["predicted_relation"], "april_ori": u["predicted_origin"],
            "today_rel": r.predicted_relation, "today_ori": r.predicted_origin, "ok": bool(r.success)}
res = list(ThreadPoolExecutor(16).map(run, S))
ok = [x for x in res if x["ok"]]
s = {"n": len(ok), "april_logic": sum(x["april_ori"] == "Logic" for x in ok), "today_logic": sum(x["today_ori"] == "Logic" for x in ok),
     "origin_agree": sum(x["april_ori"] == x["today_ori"] for x in ok), "relation_agree": sum(x["april_rel"] == x["today_rel"] for x in ok),
     "transitions": Counter(f"{x['april_ori']}->{x['today_ori']}" for x in ok).most_common()}
print(json.dumps(s, indent=1))
json.dump({"summary": s, "rows": res}, open(ROOT / f"output/nvd20261121/drift_check_{MODEL}_{TAG}.json", "w"), indent=1)
