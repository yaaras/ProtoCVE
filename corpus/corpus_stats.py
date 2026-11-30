"""
Corpus-wide statistics for the paper (Section: corpus analysis) from one ProtoCVE run.

Protocol names are canonicalised with dataset_v2/protocol_vocab.canon (HTTPS->HTTP,
TLS/SSL/DTLS->SSL/TLS, SFTP->SSH, WPA*->802.11, ...). A (CVE, protocol) unit is
"related" if Phase 2 predicted Directly Related or Dependent. Transport-layer labels
(TCP/UDP/IP) are reported separately as "network-reachable, protocol unidentified".

Usage:
  uv run python corpus/corpus_stats.py --run output/v3     # V5 run
  uv run python corpus/corpus_stats.py --run output        # April (V1) run
Output: <run>/corpus_stats.json
"""

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dataset_v2"))
import protocol_vocab as V  # noqa: E402

csv.field_size_limit(10**9)
TRANSPORT = {"TCP", "UDP", "IP", "SCTP"}
UNINFORMATIVE_CWE = {"", "NVD-CWE-OTHER", "NVD-CWE-NOINFO"}


def canon1(raw):
    out = []
    for c, _kind in V.canon(raw):
        out.append(c[len("OTHER:"):] if c.startswith("OTHER:") else c)
    return out


def pct(a, b):
    return round(100.0 * a / b, 2) if b else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="output/v3")
    ap.add_argument("--min-protocol-cves", type=int, default=300)
    ap.add_argument("--input", default="output/input/all_cves.csv", help="corpus input CSV used for this run")
    ap.add_argument("--nvd-index", default="output/input/nvd_index.csv", help="NVD index (CWE) for this corpus")
    a = ap.parse_args()
    run = (ROOT / a.run).resolve()

    all_ids = [r["cve_id"] for r in csv.DictReader(open(ROOT / a.input, encoding="utf-8"))]
    n_total = len(all_ids)

    # ---- Phase 1 strings (reviewer: singleton filtering / hallucinations) ----
    p1 = {}
    for r in csv.DictReader(open(run / "pass1/pass1_results.csv", encoding="utf-8")):
        try:
            p1[r["cve_id"]] = [x.strip().upper() for x in json.loads(r["protocols"] or "[]") if x.strip()]
        except json.JSONDecodeError:
            p1[r["cve_id"]] = []
    raw_counts = Counter(s for v in p1.values() for s in set(v))
    singletons = {s for s, c in raw_counts.items() if c == 1}
    only_singleton = sum(1 for v in p1.values() if v and all(s in singletons for s in v))
    nonempty = sum(1 for v in p1.values() if v)
    transport_only_p1 = sum(1 for v in p1.values() if v and set(v) <= TRANSPORT)

    # ---- Phase 2 related units ----
    units = {}  # (cve, canon_proto) -> (relation, origin)
    for r in csv.DictReader(open(run / "pass2/pass2_results.csv", encoding="utf-8")):
        rel = r.get("predicted_relation", "")
        if rel not in ("Directly Related", "Dependent"):
            continue
        for c in canon1(r["protocol"]):
            k = (r["cve_id"], c)
            if k in units and units[k][0] == "Directly Related":
                continue  # HTTP+HTTPS etc. merge: keep the stronger relation
            units[k] = (rel, r.get("predicted_origin", ""))
    by_cve = defaultdict(dict)
    for (cve, p), v in units.items():
        by_cve[cve][p] = v
    related_any = set(by_cve)
    related_app = {c for c, d in by_cve.items() if set(d) - TRANSPORT}
    transport_only = related_any - related_app

    app_units = {k: v for k, v in units.items() if k[1] not in TRANSPORT}
    rel_c = Counter(v[0] for v in app_units.values())
    ori_c = Counter(v[1] for v in app_units.values())
    per_proto = defaultdict(lambda: Counter())
    for (cve, p), (rel, ori) in app_units.items():
        d = per_proto[p]
        d["cves"] += 1
        d["DR"] += rel == "Directly Related"
        d["DP"] += rel == "Dependent"
        d["Logic"] += ori == "Logic"
    top = sorted(per_proto.items(), key=lambda kv: -kv[1]["cves"])
    top_list = [{"protocol": p, "cves": d["cves"], "share_of_related_pct": pct(d["cves"], len(related_app)),
                 "DR": d["DR"], "DP": d["DP"], "logic": d["Logic"], "logic_pct": pct(d["Logic"], d["cves"])}
                for p, d in top[:25]]
    logic_rank = sorted([x for x in top_list if x["cves"] >= a.min_protocol_cves], key=lambda x: -x["logic_pct"])

    # ---- KEV ----
    kev = {v["cveID"] for v in json.load(open(ROOT / "data/kev.json"))["vulnerabilities"]}
    kev_in = kev & set(all_ids)
    kev_rel = kev_in & related_app
    kev_units = {k: v for k, v in app_units.items() if k[0] in kev_rel}
    kev_rel_c = Counter(v[0] for v in kev_units.values())
    kev_ori_c = Counter(v[1] for v in kev_units.values())
    kev_http = sum(1 for c in kev_rel if "HTTP" in by_cve[c])
    gen_http = sum(1 for c in related_app if "HTTP" in by_cve[c])

    # ---- CWE coverage of the labeled set vs the protocol population (study protocols) ----
    cwe = {r["cve_id"]: (r.get("primary_cwe") or "").upper()
           for r in csv.DictReader(open(ROOT / a.nvd_index, encoding="utf-8"))}
    study = set(V.STUDY)
    p_proto = {c for c, d in by_cve.items() if set(d) & study}
    labeled = [r["CVE-ID"] for r in csv.DictReader(open(ROOT / "data/cve_protocol_dataset_paper.csv", encoding="utf-8"))]
    pop_cwe = Counter(cwe.get(c, "") for c in p_proto)
    lab_cwe = Counter(cwe.get(c, "") for c in labeled)
    pop_inf = {k: v for k, v in pop_cwe.items() if k not in UNINFORMATIVE_CWE}
    lab_inf = {k for k in lab_cwe if k not in UNINFORMATIVE_CWE}
    covered = {k for k in pop_inf if k in lab_inf}
    cwe_cov = {
        "population": "CVEs with a Related unit for one of the 11 study protocols",
        "population_cves": len(p_proto),
        "population_classes": len(pop_inf),
        "labeled_classes": len(lab_inf),
        "covered_classes": len(covered),
        "class_coverage_pct": pct(len(covered), len(pop_inf)),
        "weighted_coverage_pct": pct(sum(pop_inf[k] for k in covered), sum(pop_inf.values())),
        "population_uninformative_pct": pct(sum(v for k, v in pop_cwe.items() if k in UNINFORMATIVE_CWE), len(p_proto)),
        "labeled_uninformative_pct": pct(sum(v for k, v in lab_cwe.items() if k in UNINFORMATIVE_CWE), len(labeled)),
    }

    stats = {
        "run": str(run.relative_to(ROOT)),
        "input": a.input,
        "total_cves": n_total,
        "phase1": {"cves_with_any_protocol": nonempty, "cves_with_any_protocol_pct": pct(nonempty, n_total),
                   "distinct_strings": len(raw_counts), "singleton_strings": len(singletons),
                   "cves_only_singleton_strings": only_singleton, "transport_only_lists": transport_only_p1},
        "related": {"cves_any": len(related_any), "cves_application": len(related_app),
                    "cves_application_pct": pct(len(related_app), n_total),
                    "cves_transport_only": len(transport_only),
                    "units_application": len(app_units),
                    "distinct_protocols": len(per_proto),
                    "relation_units": dict(rel_c), "dr_pct": pct(rel_c["Directly Related"], len(app_units)),
                    "dp_pct": pct(rel_c["Dependent"], len(app_units)),
                    "origin_units": dict(ori_c), "logic_pct": pct(ori_c["Logic"], len(app_units)),
                    "http_share_pct": pct(gen_http, len(related_app))},
        "top_protocols": top_list,
        "logic_rank_min_cves": logic_rank[:10],
        "kev": {"kev_total": len(kev), "kev_in_corpus": len(kev_in), "kev_related": len(kev_rel),
                "kev_related_pct": pct(len(kev_rel), len(kev_in)),
                "kev_dp_pct": pct(kev_rel_c["Dependent"], len(kev_units)),
                "kev_logic_pct": pct(kev_ori_c["Logic"], len(kev_units)),
                "kev_http_share_pct": pct(kev_http, len(kev_rel))},
        "cwe_coverage": cwe_cov,
    }
    json.dump(stats, open(run / "corpus_stats.json", "w"), indent=1)
    s = stats
    print(json.dumps({k: s[k] for k in ("total_cves", "phase1", "related", "kev", "cwe_coverage")}, indent=1))
    print("top:", [(x["protocol"], x["cves"]) for x in top_list[:12]])
    print("logic rank:", [(x["protocol"], x["logic_pct"]) for x in logic_rank[:6]])


if __name__ == "__main__":
    main()
