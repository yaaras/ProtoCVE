"""
Build docs/shodan.json for the dashboard from the Shodan reachability experiment (shodan/).

Inputs (all in the repo):
  shodan/nvd_rerun/section8_results.json      full-corpus summary (aggregate, per protocol, by relation/origin/age, TRR vs CVSS)
  shodan/nvd_rerun/nvd_shodan_coverage.csv    per (CVE, protocol): vulnerable / exposed host observations, filter, method
  shodan/nvd_rerun/nvd_shodan_coverage_by_cve.csv  per CVE (exposed = max over protocols, as in the paper)
  shodan/section8_results.json                labeled 373-CVE set summary (for comparison)
  shodan/nginx2shell_estimate_alpn.json       HTTP/2 (ALPN) precondition measurement

Usage: python scripts/build_dashboard_shodan.py [--out docs/shodan.json]
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / "shodan"


def r4(x):
    return None if x is None else round(float(x), 6)   # 6 decimals: avoid double rounding in the UI


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs" / "shodan.json"))
    a = ap.parse_args()

    full = json.load(open(S / "nvd_rerun/section8_results.json"))
    full = full.get("nvd", full)
    lab = json.load(open(S / "section8_results.json"))["validated"]
    alpn = json.load(open(S / "nginx2shell_estimate_alpn.json"))

    pairs = defaultdict(list)
    for r in csv.DictReader(open(S / "nvd_rerun/nvd_shodan_coverage.csv", encoding="utf-8")):
        if not r["vuln_total"]:
            continue
        pairs[r["CVE-ID"].upper()].append([r["Protocol"], int(float(r["vuln_total"])), int(float(r["exposed"] or 0)),
                                           r4(r["TER"]) if r["TER"] else None, r["detection_method"], r["filter"]])
    cves = {}
    for r in csv.DictReader(open(S / "nvd_rerun/nvd_shodan_coverage_by_cve.csv", encoding="utf-8")):
        if not r["vuln_total"]:
            continue
        c = r["CVE-ID"].upper()
        cves[c] = {"v": int(float(r["vuln_total"])), "e": int(float(r["exposed"] or 0)),
                   "t": r4(r["TER"]) if r["TER"] else None, "p": pairs.get(c, [])}

    def proto_table(per):
        return sorted(({"protocol": p, "cves": d.get("cves_with_vuln", d.get("total_cves")), "vuln": d["vuln_hosts"],
                        "exposed": d["exposed_hosts"], "trr": r4(d["ter"]), "method": d.get("detection")}
                       for p, d in per.items() if d.get("vuln_hosts")), key=lambda x: -x["vuln"])

    agg = full["aggregate_ter"]
    out = {
        "measured": "November 2026",
        "corpus": "NVD feed of 2026-11-21 (410,823 CVEs); ProtoCVE final prompts",
        "summary": {
            "cves_measured": len(cves),
            "vuln_hosts": agg["total_vuln_hosts"], "exposed_hosts": agg["total_exposed_hosts"],
            "aggregate_trr": r4(agg["aggregate"]), "median_trr": r4(agg["median"]),
            "unreachable_frac": r4(agg["deprioritizable_frac"]),
        },
        "labeled": {
            "cves_measured": lab["cves_with_vuln"], "vuln_hosts": lab["aggregate_ter"]["total_vuln_hosts"],
            "exposed_hosts": lab["aggregate_ter"]["total_exposed_hosts"], "aggregate_trr": r4(lab["aggregate_ter"]["aggregate"]),
            "per_protocol": proto_table(lab["per_protocol"]),
        },
        "per_protocol": proto_table(full["per_protocol"]),
        "by_relation": {k: {"n": v["n"], "aggregate_trr": r4(v["aggregate_ter"]), "median_trr": r4(v["median_ter"])}
                        for k, v in full["ter_by_relation"].items()},
        "by_origin": {k: {"n": v["n"], "aggregate_trr": r4(v["aggregate_ter"]), "median_trr": r4(v["median_ter"])}
                      for k, v in full["ter_by_origin"].items()},
        "by_year": {k: {"n": v["n"], "aggregate_trr": r4(v["aggregate_ter"])} for k, v in sorted(full["ter_by_age"].items())},
        "trr_vs_cvss": {"n": full["ter_vs_cvss"]["n"], "rho": r4(full["ter_vs_cvss"]["spearman_rho"]),
                        "p": full["ter_vs_cvss"]["p_value"],
                        "points": [[d["cvss"], r4(d["ter"])] for d in full["ter_vs_cvss"]["data"]]},
        "trr_vs_epss": {"n": full["ter_vs_epss"]["n"], "rho": r4(full["ter_vs_epss"]["spearman_rho"]),
                        "p": full["ter_vs_epss"]["p_value"]},
        "http2": {
            "rapid_reset": {"alpn_observed": alpn["rapid_reset"]["alpn_observed"], "h2": alpn["rapid_reset"]["h2"]},
            "nginx2shell": {"alpn_observed": alpn["alpn_observed"]["vuln_versions"], "h2": alpn["h2"]["vuln_versions"]},
        },
        "cves": cves,
    }
    Path(a.out).write_text(json.dumps(out, separators=(",", ":")))
    print(f"{len(cves):,} CVEs, {len(out['per_protocol'])} protocols -> {a.out} ({Path(a.out).stat().st_size/1e3:.0f} kB)")


if __name__ == "__main__":
    main()
