"""
Re-derive the Phase 1 detection comparison (evaluation.tex, Table method-detection)
on ONE consistent basis:

  - labels:   data/cve_protocol_dataset_paper.csv (current canonical 373)
  - eval set: 373 minus few-shot pool (data_utils.get_few_shot_cve_ids) -> 255,
              restricted to the 11 study protocols (as the original script did)
  - ProtoCVE: actual Phase 1 output (gpt-4o-mini, temp 0) for V1 and V5 prompts,
              read from output/tcp_prompt_ab/raw.jsonl
  - baselines: keyword methods from cvep/backup/compare_keyword_methods.py
              (same keyword lists, same evaluate_method scoring)

Why: the submitted table's ProtoCVE row came from gpt-4o Phase-2 predictions
(pred_protocols of cv_predictions_gpt-4o_5-shot-cot-vendor-same.csv) on an older
label version, not from the Phase 1 prompt (section8/findings.md S23).

Output: output/v3/evals/phase1_rederived.json + printed table.
"""

import csv
import importlib.util
import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKUP = ROOT.parent / "backup"
sys.path.insert(0, str(ROOT / "src"))
from data_utils import get_few_shot_cve_ids  # noqa: E402

spec = importlib.util.spec_from_file_location("kw", BACKUP / "compare_keyword_methods.py")
kw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kw)


def norm(p):
    p = p.upper().strip()
    if p in ("TLS", "SSL/TLS", "TLS/SSL", "HTTPS"):
        return "SSL"
    if p in ("HTTP2", "HTTP/2"):
        return "HTTP/2"
    if p in ("DHCPV6", "DHCP6"):
        return "DHCP"
    if p in ("ICMPV6", "ICMP6"):
        return "ICMP"
    if p in ("MDNS", "DNSSEC"):
        return "DNS"
    return p.replace("/", "")


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0
    r = tp / (tp + fn) if tp + fn else 0
    return {"precision": 100 * p, "recall": 100 * r, "f1": 100 * (2 * p * r / (p + r) if p + r else 0),
            "tp": tp, "fp": fp, "fn": fn}


def main():
    few = get_few_shot_cve_ids()
    rows = list(csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8")))
    labeled = [r for r in rows if r["CVE-ID"] not in few and r["Protocol"] in kw.PROTOCOLS]
    rel = Counter(kw.normalize_relation(r["Relation"]) for r in labeled)
    print(f"eval rows: {len(labeled)} {dict(rel)}")

    out = {"n": len(labeled), "relations": dict(rel), "methods": {}}
    raw = {(x["cve_id"]): x for x in map(json.loads, open(ROOT / "output/tcp_prompt_ab/raw.jsonl"))
           if x["set"] == "labeled"}
    for v in ("v1", "v5"):
        tp = fp = fn = 0
        m = Counter()
        for r in labeled:
            pos = kw.normalize_relation(r["Relation"]) in ("Related", "Dependent")
            hit = norm(r["Protocol"]) in {norm(p) for p in raw[r["CVE-ID"]][v]}
            m[kw.normalize_relation(r["Relation"])] += hit
            tp += hit and pos
            fp += hit and not pos
            fn += (not hit) and pos
        out["methods"][f"protocve_phase1_{v}"] = {**prf(tp, fp, fn), "matched_by_relation": dict(m)}

    cwd = os.getcwd()
    os.chdir(BACKUP)  # load_method_keywords reads results.json / expert_keywords.json relatively
    try:
        methods = kw.load_method_keywords()
    finally:
        os.chdir(cwd)
    for name, kws in methods.items():
        res = kw.evaluate_method(kws, labeled)
        bt = res.get("by_relation_matched", {})
        tot = res.get("by_relation_total", {})
        tp = bt.get("Related", 0) + bt.get("Dependent", 0)
        fp = bt.get("Unrelated", 0)
        fn = tot.get("Related", 0) + tot.get("Dependent", 0) - tp
        out["methods"][name] = {**prf(tp, fp, fn), "matched_by_relation": dict(bt)}

    print(f"{'method':<20} {'P':>6} {'R':>6} {'F1':>6}  matched(Rel/Dep/Unr)")
    for name, d in sorted(out["methods"].items(), key=lambda x: -x[1]["f1"]):
        mb = d["matched_by_relation"]
        print(f"{name:<20} {d['precision']:6.1f} {d['recall']:6.1f} {d['f1']:6.1f}  "
              f"{mb.get('Related', 0)}/{mb.get('Dependent', 0)}/{mb.get('Unrelated', 0)}")
    dst = ROOT / "output/v3/evals/phase1_rederived.json"
    dst.parent.mkdir(parents=True, exist_ok=True)
    json.dump(out, open(dst, "w"), indent=2)
    print(f"saved {dst}")


if __name__ == "__main__":
    main()
