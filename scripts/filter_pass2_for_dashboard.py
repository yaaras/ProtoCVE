"""Keep only the Phase-2 rows that count toward the corpus numbers in the paper/thesis: successful outputs,
relation Directly Related or Dependent, protocol normalised to one of the 97 validated protocols that occurs >= 2 times
in the Phase-1 output (same rule as paper_noms/figures/gen/corpus_tables.py). Output feeds generate_dashboard_json.py.

Usage: python scripts/filter_pass2_for_dashboard.py --run output/nvd20261121 --out /tmp/pass2_dashboard.csv
"""
import argparse, csv, json, sys
from collections import Counter
from pathlib import Path
csv.field_size_limit(10**9)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "paper_noms/figures/gen"))
from corpus_tables import norm  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("--run", required=True); ap.add_argument("--out", required=True)
a = ap.parse_args(); run = Path(a.run)
cnt = Counter()
for r in csv.DictReader(open(run / "pass1/pass1_results.csv", encoding="utf-8")):
    try: lst = json.loads(r["protocols"] or "[]")
    except json.JSONDecodeError: continue
    for s in {x.strip().upper() for x in lst if x and x.strip()}:
        n = norm(s)
        if n: cnt[n] += 1
valid = {p for p, c in cnt.items() if c >= 2}
rd = csv.DictReader(open(run / "pass2/pass2_results.csv", encoding="utf-8"))
kept = 0; cves = set()
with open(a.out, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rd.fieldnames); w.writeheader()
    for r in rd:
        if r.get("success") != "True" or r["predicted_relation"] not in ("Directly Related", "Dependent"): continue
        if norm(r["protocol"]) not in valid: continue
        w.writerow(r); kept += 1; cves.add(r["cve_id"])
print(f"kept {kept:,} rows, {len(cves):,} CVEs -> {a.out}")
