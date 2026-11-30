"""
Build the ProtoCVE corpus input from an NVD JSON feed release (fkie-cad/nvd-json-data-feeds,
CVE-all.json.xz), streaming the .xz without decompressing to disk.

Outputs (in --out):
  all_cves.csv    cve_id, description, vendor, product, severity, cvss_score, cwe_id
                  (same columns as output/input/all_cves.csv; Rejected / no-English-description dropped)
  nvd_index.csv   cve_id, published, year, vuln_status, description, cwes, primary_cwe, attack_vector,
                  vendor, product (same columns as dataset_v2/build_nvd_index.py)
  build_report.json

Usage:
  uv run python corpus/build_nvd_corpus.py --feed ../nvd_20261121/CVE-all.json.xz \
      --out output/input_nvd20261121
"""

import argparse
import csv
import json
import lzma
import sys
from collections import Counter
from pathlib import Path

import ijson

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dataset_v2"))
from build_nvd_index import attack_vector, pick_cwes, vendor_product  # noqa: E402


def severity_score(item):
    m = item.get("metrics", {}) or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        for e in m.get(key, []) or []:
            d = e.get("cvssData", {})
            if d.get("baseScore") is not None:
                return d.get("baseSeverity", "") or e.get("baseSeverity", ""), d.get("baseScore")
    for e in m.get("cvssMetricV2", []) or []:
        d = e.get("cvssData", {})
        if d.get("baseScore") is not None:
            return e.get("baseSeverity", ""), d.get("baseScore")
    return "", ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = (ROOT / a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    status = Counter()
    kept = dropped_rej = dropped_desc = 0
    with lzma.open(a.feed, "rb") as f, \
            open(out / "all_cves.csv", "w", newline="", encoding="utf-8") as g1, \
            open(out / "nvd_index.csv", "w", newline="", encoding="utf-8") as g2:
        w1 = csv.writer(g1)
        w2 = csv.writer(g2)
        w1.writerow(["cve_id", "description", "vendor", "product", "severity", "cvss_score", "cwe_id"])
        w2.writerow(["cve_id", "published", "year", "vuln_status", "description", "cwes", "primary_cwe",
                     "attack_vector", "vendor", "product"])
        for item in ijson.items(f, "cve_items.item", use_float=True):
            st = item.get("vulnStatus", "")
            status[st] += 1
            desc = next((d["value"] for d in item.get("descriptions", []) if d.get("lang") == "en"), "")
            desc = " ".join(desc.split())
            cwes = pick_cwes(item)
            v, p = vendor_product(item)
            pub = item.get("published", "")
            w2.writerow([item["id"], pub, pub[:4], st, desc, ";".join(cwes), cwes[0] if cwes else "",
                         attack_vector(item), v, p])
            if st == "Rejected" or desc.startswith("** REJECT"):
                dropped_rej += 1
                continue
            if not desc:
                dropped_desc += 1
                continue
            sev, score = severity_score(item)
            w1.writerow([item["id"], desc, v or "n/a", p or "n/a", sev, score, cwes[0] if cwes else ""])
            kept += 1
            if kept % 50000 == 0:
                print(f"  {kept:,}", file=sys.stderr)
    rep = {"feed": str(a.feed), "records": sum(status.values()), "kept": kept, "dropped_rejected": dropped_rej,
           "dropped_no_description": dropped_desc, "vuln_status": dict(status)}
    json.dump(rep, open(out / "build_report.json", "w"), indent=1)
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main()
