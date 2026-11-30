"""
Build nvd_protocve_filtered.csv for the Section 8 full-corpus TER run from the
current ProtoCVE corpus output (the same Phase-1/Phase-2 run used by the corpus
analysis section), replacing the earlier 274,694-CVE snapshot.

Filter (as described in shodan_experiment.tex):
  1. predicted_relation in {Directly Related, Dependent}
  2. protocol maps to a queryable Internet service (native Shodan filter or port map)

Protocol names are canonicalised (case, HTTPS->HTTP, SSL/TLS->TLS). Transport-layer
labels (TCP/UDP) and L2/L3 protocols (ICMP/ARP/IPv6) have no service mapping and
are dropped explicitly.

Output keeps ONE ROW PER (CVE, protocol) so multi-protocol CVEs are not silently
reduced to whichever protocol happened to come first.

Usage:
    python build_nvd_input.py [--pass2 ../output/nvd20261121/pass2/pass2_results.csv]
"""

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from shodan_nvd_check import PORT_FILTER_MAP, PROTO_NATIVE_MAP  # noqa: E402

RELATED = {"Directly Related", "Dependent"}
QUERYABLE = {k.upper(): k for k in list(PORT_FILTER_MAP) + list(PROTO_NATIVE_MAP)}
ALIASES = {"HTTPS": "HTTP", "SSL/TLS": "TLS", "SSL": "TLS", "SFTP": "SSH", "SMTPS": "SMTP",
           "POP3S": "POP3", "FTPS": "FTP", "IMAPS": "IMAP", "LDAPS": "LDAP",
           "POSTGRESQL": None}  # no port map for PostgreSQL in the original pipeline


def canon(p: str) -> str | None:
    u = p.strip().upper()
    if u in ALIASES:
        if ALIASES[u] is None:
            return None
        u = ALIASES[u].upper()
    return QUERYABLE.get(u)


def main(pass2: str, out: str):
    csv.field_size_limit(10**9)
    all_cves, rows, dropped = set(), {}, Counter()
    rel_cves = set()
    with open(pass2, newline="") as f:
        for r in csv.DictReader(f):
            cve = r["cve_id"]
            all_cves.add(cve)
            rel = r["predicted_relation"]
            if rel not in RELATED:
                continue
            rel_cves.add(cve)
            proto = canon(r["protocol"])
            if proto is None:
                dropped[r["protocol"].strip().upper()] += 1
                continue
            key = (cve, proto)
            # if HTTP and HTTPS both map to HTTP keep the stronger relation
            if key in rows and rows[key]["Relation"] == "Directly Related":
                continue
            rows[key] = {"CVE-ID": cve, "Protocol": proto, "Relation": rel,
                         "Origin": r["predicted_origin"], "CVSS": r.get("cvss_score", ""),
                         "Severity": r.get("severity", ""), "CWE-ID": r.get("cwe_id", "")}

    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(next(iter(rows.values())).keys()))
        w.writeheader()
        w.writerows(sorted(rows.values(), key=lambda x: (x["CVE-ID"], x["Protocol"])))

    per_cve = defaultdict(set)
    for cve, p in rows:
        per_cve[cve].add(p)
    stats = {
        "pass2_cves": len(all_cves),
        "cves_with_related_row": len(rel_cves),
        "rows_out": len(rows),
        "cves_out": len(per_cve),
        "protocols_out": len({p for _, p in rows}),
        "cves_multi_protocol": sum(len(v) > 1 for v in per_cve.values()),
        "protocol_counts": dict(Counter(p for _, p in rows).most_common()),
        "dropped_related_rows_top": dict(dropped.most_common(15)),
    }
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pass2", default="../output/nvd20261121/pass2/pass2_results.csv")
    ap.add_argument("--out", default="nvd_protocve_filtered.csv")
    a = ap.parse_args()
    main(a.pass2, a.out)
