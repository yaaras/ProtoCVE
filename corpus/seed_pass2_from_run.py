"""
Rebuild a Phase-2 checkpoint for a new corpus run from an existing run, reusing only rows of CVEs whose
description is identical in both inputs (everything else is re-classified).

Usage:
  uv run python corpus/seed_pass2_from_run.py \
      --src-run output/v3 --src-input output/input/all_cves.csv \
      --dst-run output/nvd20261121 --dst-input output/input_nvd20261121/all_cves.csv
The destination pass2 file is backed up to pass2_results.csv.bak-<n> before being replaced.
"""

import argparse
import csv
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
csv.field_size_limit(10**9)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-run", required=True)
    ap.add_argument("--src-input", required=True)
    ap.add_argument("--dst-run", required=True)
    ap.add_argument("--dst-input", required=True)
    a = ap.parse_args()
    norm = lambda s: " ".join(s.split())  # noqa: E731
    src = {r["cve_id"]: norm(r["description"]) for r in csv.DictReader(open(ROOT / a.src_input, encoding="utf-8"))}
    dst = {r["cve_id"]: norm(r["description"]) for r in csv.DictReader(open(ROOT / a.dst_input, encoding="utf-8"))}
    reuse = {c for c in dst if src.get(c) == dst[c]}
    out = ROOT / a.dst_run / "pass2" / "pass2_results.csv"
    if out.exists():
        i = 1
        while out.with_name(f"pass2_results.csv.bak-{i}").exists():
            i += 1
        shutil.copy2(out, out.with_name(f"pass2_results.csv.bak-{i}"))
    r = csv.DictReader(open(ROOT / a.src_run / "pass2" / "pass2_results.csv", encoding="utf-8"))
    n = k = 0
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=r.fieldnames)
        w.writeheader()
        for row in r:
            n += 1
            if row["cve_id"] in reuse and row.get("success") == "True":
                w.writerow(row)
                k += 1
    print(f"reuse CVEs {len(reuse):,}; seeded {k:,} of {n:,} source rows -> {out}")


if __name__ == "__main__":
    main()
