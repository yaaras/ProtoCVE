"""
Section 8 Analysis: Protocol Exposure and Exploit Reachability
--------------------------------------------------------------
Reads both the validated (376-CVE) and full NVD (~24K-CVE) datasets
along with their Shodan caches, computes all metrics for Section 8,
and saves results to section8_results.json.

Usage:
    python analyze_section8.py                     # both datasets
    python analyze_section8.py --validated-only     # 373-CVE set only
    python analyze_section8.py --nvd-only           # full NVD set only

Requirements:
    pip install pandas requests scipy tqdm
"""

import argparse
import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

import pandas as pd
import requests
from tqdm import tqdm

try:
    from scipy import stats as scipy_stats
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False


# ─── Config ───────────────────────────────────────────────────────────────────

VAL_CSV   = "../data/cve_protocol_dataset_paper.csv"  # main-paper 373-CVE set (was paper1, 376)
VAL_VULN  = "shodan_vuln_count_cache.json"
VAL_PORT  = "shodan_vuln_port_count_cache.json"
VAL_PROTO = "shodan_vuln_proto_count_cache.json"
VAL_CVEDB = "shodan_cvedb_cache.json"

NVD_CSV   = "nvd_protocve_filtered.csv"
NVD_CVEDB = "nvd_cvedb_cache.json"
NVD_VULN  = "nvd_vuln_count_cache.json"
NVD_TER   = "nvd_ter_cache.json"
NVD_PAIRS = "nvd_shodan_coverage.csv"          # per (CVE, protocol), from shodan_nvd_check.py
NVD_BYCVE = "nvd_shodan_coverage_by_cve.csv"   # per CVE (exposed = max over protocols)

OUTPUT_JSON = "section8_results.json"
EPSS_CACHE  = "epss_cache.json"

PROTO_NATIVE_MAP = {
    "SSH": "shodan.module:ssh", "SMTP": "shodan.module:smtp",
    "FTP": "shodan.module:ftp", "POP3": "shodan.module:pop3",
    "DNS": "shodan.module:dns-udp,dns-tcp",
    "HTTP": "http.status:200", "HTTP/2": "ssl.alpn:h2",
    "SSL": "has_ssl:true", "TLS": "has_ssl:true",
}

PORT_FILTER_MAP = {
    "SSH": "port:22", "SMTP": "port:25,465,587", "FTP": "port:20,21",
    "POP3": "port:110,995", "DNS": "port:53",
    "HTTP": "port:80,8080,8000,8888", "HTTP/2": "port:443,8443",
    "SSL": "port:443,465,993,995,8443", "TLS": "port:443,465,993,995,8443",
    "BGP": "port:179", "DHCP": "port:67,68", "IKE": "port:500,4500",
    "SNMP": "port:161,162", "LDAP": "port:389,636", "SMB": "port:445,139",
    "RDP": "port:3389", "MySQL": "port:3306", "IMAP": "port:143,993",
    "Telnet": "port:23", "Kerberos": "port:88", "SIP": "port:5060,5061",
    "NTP": "port:123", "MQTT": "port:1883,8883", "TFTP": "port:69",
    "Modbus": "port:502", "XMPP": "port:5222,5269", "RADIUS": "port:1812,1813",
    "NFS": "port:2049", "RPC": "port:111,135", "IRC": "port:6667,6697",
    "VNC": "port:5900,5901",
}


# ─── Helpers ──────────────────────────────────────────────────────────────────

def load_json(path):
    if Path(path).exists():
        with open(path) as f:
            return json.load(f)
    return {}

def safe_float(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return None if f != f else f   # NaN (pandas empty cell) -> None

def split_multi_label(label):
    if pd.isna(label) or not label:
        return []
    return [l.strip() for l in str(label).replace(";", ",").split(",") if l.strip()]

def compute_ter_validated(cve_id, protocol, proto_cache, port_cache, vuln_cache):
    vuln = vuln_cache.get(cve_id, {})
    vuln_total = vuln.get("vuln_count", 0) if vuln.get("error") is None else 0
    if vuln_total == 0:
        return None, None, vuln_total, "none"

    proto_data = proto_cache.get(cve_id, {})
    if (PROTO_NATIVE_MAP.get(protocol) and
        proto_data.get("error") is None and "vuln_proto_count" in proto_data):
        exposed = proto_data["vuln_proto_count"]
        return exposed / vuln_total, exposed, vuln_total, "native"

    port_data = port_cache.get(cve_id, {})
    if (PORT_FILTER_MAP.get(protocol) and
        port_data.get("error") is None and "vuln_port_count" in port_data):
        exposed = port_data["vuln_port_count"]
        return exposed / vuln_total, exposed, vuln_total, "port"

    return None, None, vuln_total, "none"

# ─── EPSS Fetcher ─────────────────────────────────────────────────────────────

def fetch_epss(cve_ids, cache_path=EPSS_CACHE):
    cache = load_json(cache_path)
    missing = [c for c in cve_ids if c not in cache]

    if missing:
        print(f"  Fetching EPSS for {len(missing)} CVEs...")
        for i in tqdm(range(0, len(missing), 100), desc="  EPSS API"):
            batch = missing[i:i+100]
            try:
                resp = requests.get(
                    "https://api.first.org/data/v1/epss",
                    params={"cve": ",".join(batch)}, timeout=30
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", [])
                    for entry in data:
                        cache[entry["cve"]] = {
                            "epss": float(entry.get("epss", 0)),
                            "percentile": float(entry.get("percentile", 0)),
                        }
                    found = {e["cve"] for e in data}
                    for cve in batch:
                        if cve not in found and cve not in cache:
                            cache[cve] = {"epss": None, "percentile": None}
            except Exception as e:
                tqdm.write(f"    EPSS error: {e}")
            time.sleep(0.5)

        with open(cache_path, "w") as f:
            json.dump(cache, f, indent=2)
    return cache


# ─── Core Analysis ────────────────────────────────────────────────────────────

def _median(xs):
    return statistics.median(xs) if xs else None


def analyze_dataset(name, records, proto_records=None):
    """proto_records: per-(CVE, protocol) records for the per-protocol table
    (multi-protocol CVEs count under each protocol); defaults to records."""
    results = {"name": name, "total_cves": len(records)}

    with_ter  = [r for r in records if r["ter"] is not None]
    with_vuln = [r for r in records if r["vuln_total"] > 0]

    results["cves_with_vuln"] = len(with_vuln)
    results["cves_with_ter"]  = len(with_ter)
    results["total_vuln_hosts"] = sum(r["vuln_total"] for r in with_vuln)

    # Aggregate TER
    if with_ter:
        total_vuln = sum(r["vuln_total"] for r in with_ter)
        total_exp  = sum(r["exposed"] for r in with_ter)
        agg_ter    = total_exp / total_vuln if total_vuln > 0 else 0
        ters       = [r["ter"] for r in with_ter]
        results["aggregate_ter"] = {
            "aggregate": agg_ter,
            "mean": sum(ters) / len(ters),
            "median": _median(ters),
            "total_vuln_hosts": total_vuln,
            "total_exposed_hosts": total_exp,
            "deprioritizable_frac": 1 - agg_ter,
        }
    else:
        results["aggregate_ter"] = None

    # Per-Protocol
    proto_groups = defaultdict(list)
    for r in (proto_records if proto_records is not None else records):
        proto_groups[r["protocol"]].append(r)

    proto_breakdown = {}
    for proto, recs in sorted(proto_groups.items()):
        recs_ter = [r for r in recs if r["ter"] is not None]
        v = sum(r["vuln_total"] for r in recs_ter)
        e = sum(r["exposed"] for r in recs_ter)
        proto_breakdown[proto] = {
            "total_cves": len(recs),
            "cves_with_vuln": sum(1 for r in recs if r["vuln_total"] > 0),
            "cves_with_ter": len(recs_ter),
            "vuln_hosts": v, "exposed_hosts": e,
            "ter": e / v if v > 0 else None,
            "detection": "native" if PROTO_NATIVE_MAP.get(proto) else "port",
        }
    results["per_protocol"] = proto_breakdown

    # TER by Relation
    rel_groups = defaultdict(list)
    for r in with_ter:
        for label in dict.fromkeys(split_multi_label(r.get("relation", ""))):
            c = label.strip().title()
            if c == "Directly Related":
                c = "Related"
            if c in ("Related", "Dependent", "Unrelated"):
                rel_groups[c].append(r)

    rel_breakdown = {}
    for rel, recs in sorted(rel_groups.items()):
        ters = [r["ter"] for r in recs]
        v = sum(r["vuln_total"] for r in recs)
        e = sum(r["exposed"] for r in recs)
        rel_breakdown[rel] = {
            "n": len(recs), "mean_ter": sum(ters)/len(ters) if ters else None,
            "median_ter": _median(ters),
            "aggregate_ter": e/v if v > 0 else None,
        }
    results["ter_by_relation"] = rel_breakdown

    # TER by Origin
    orig_groups = defaultdict(list)
    for r in with_ter:
        for label in dict.fromkeys(split_multi_label(r.get("origin", ""))):
            c = label.strip().title()
            if c in ("Implementation", "Logic"):
                orig_groups[c].append(r)

    orig_breakdown = {}
    for orig, recs in sorted(orig_groups.items()):
        ters = [r["ter"] for r in recs]
        v = sum(r["vuln_total"] for r in recs)
        e = sum(r["exposed"] for r in recs)
        orig_breakdown[orig] = {
            "n": len(recs), "mean_ter": sum(ters)/len(ters) if ters else None,
            "median_ter": _median(ters),
            "aggregate_ter": e/v if v > 0 else None,
        }
    results["ter_by_origin"] = orig_breakdown

    # TER by CVE Age
    age_groups = defaultdict(list)
    for r in with_ter:
        if r.get("year"):
            age_groups[r["year"]].append(r)

    age_breakdown = {}
    for year in sorted(age_groups.keys()):
        recs = age_groups[year]
        if len(recs) < 2:
            continue
        ters = [r["ter"] for r in recs]
        v = sum(r["vuln_total"] for r in recs)
        e = sum(r["exposed"] for r in recs)
        age_breakdown[str(year)] = {
            "n": len(recs), "mean_ter": sum(ters)/len(ters),
            "aggregate_ter": e/v if v > 0 else None,
        }
    results["ter_by_age"] = age_breakdown

    # Coverage gap
    coverage_proto = {}
    for proto, recs in proto_groups.items():
        t = len(recs)
        tr = sum(1 for r in recs if r["vuln_total"] > 0)
        coverage_proto[proto] = {"total": t, "tracked": tr, "rate": tr/t if t else 0}
    results["coverage_by_protocol"] = coverage_proto

    cvss_buckets = {"Low (0-3.9)": [], "Medium (4-6.9)": [],
                    "High (7-8.9)": [], "Critical (9-10)": [], "Unknown": []}
    for r in records:
        c = r.get("cvss")
        if c is None:        cvss_buckets["Unknown"].append(r)
        elif c < 4:          cvss_buckets["Low (0-3.9)"].append(r)
        elif c < 7:          cvss_buckets["Medium (4-6.9)"].append(r)
        elif c < 9:          cvss_buckets["High (7-8.9)"].append(r)
        else:                cvss_buckets["Critical (9-10)"].append(r)

    coverage_cvss = {}
    for b, recs in cvss_buckets.items():
        t = len(recs)
        tr = sum(1 for r in recs if r["vuln_total"] > 0)
        coverage_cvss[b] = {"total": t, "tracked": tr, "rate": tr/t if t else 0}
    results["coverage_by_cvss"] = coverage_cvss

    # TER vs CVSS
    ter_cvss = [(r["ter"], r["cvss"]) for r in with_ter if r.get("cvss") is not None]
    if len(ter_cvss) >= 5 and HAS_SCIPY:
        ters, cvss_vals = zip(*ter_cvss)
        rho, pval = scipy_stats.spearmanr(ters, cvss_vals)
        results["ter_vs_cvss"] = {
            "n": len(ter_cvss), "spearman_rho": rho, "p_value": pval,
            "data": [{"ter": t, "cvss": c} for t, c in ter_cvss[:5000]],
        }
    else:
        results["ter_vs_cvss"] = {"n": len(ter_cvss), "data": [{"ter": t, "cvss": c} for t, c in ter_cvss[:5000]]}

    # TER vs EPSS
    ter_epss = [(r["ter"], r["epss"]) for r in with_ter if r.get("epss") is not None]
    if len(ter_epss) >= 5 and HAS_SCIPY:
        ters, epss_vals = zip(*ter_epss)
        rho, pval = scipy_stats.spearmanr(ters, epss_vals)
        results["ter_vs_epss"] = {
            "n": len(ter_epss), "spearman_rho": rho, "p_value": pval,
            "data": [{"ter": t, "epss": e} for t, e in ter_epss[:5000]],
        }
    else:
        results["ter_vs_epss"] = {"n": len(ter_epss), "data": [{"ter": t, "epss": e} for t, e in ter_epss[:5000]]}

    return results


# ─── Build Records ────────────────────────────────────────────────────────────

def build_validated_records():
    df = pd.read_csv(VAL_CSV)
    cvss_col = "CVSS-V3-Score" if "CVSS-V3-Score" in df.columns else "CVSS-V3"
    vuln_cache  = load_json(VAL_VULN)
    proto_cache = load_json(VAL_PROTO)
    port_cache  = load_json(VAL_PORT)
    val_cvedb   = load_json(VAL_CVEDB)
    cve_ids = df.drop_duplicates(subset="CVE-ID")["CVE-ID"].tolist()
    epss_cache = fetch_epss(cve_ids)

    records = []
    for _, row in df.drop_duplicates(subset="CVE-ID").iterrows():
        cve_id = row["CVE-ID"]
        protocol = row.get("Protocol", "")
        if pd.isna(protocol): protocol = ""

        ter, exposed, vuln_total, method = compute_ter_validated(
            cve_id, protocol, proto_cache, port_cache, vuln_cache)

        # dataset CVSS is sparse in the main 373 set; fall back to CVEDB's CVSS
        cvedb = val_cvedb.get(cve_id, {})
        cvss = safe_float(row.get(cvss_col))
        if cvss is None:
            cvss = safe_float(cvedb.get("cvedb_cvss_v3") or cvedb.get("cvedb_cvss"))
        epss_val = (epss_cache.get(cve_id, {}) or {}).get("epss")

        year = None
        pub = row.get("Published-Date", "")
        if pd.notna(pub) and str(pub).strip():
            try: year = int(str(pub)[:4])
            except ValueError: pass

        records.append({
            "cve_id": cve_id, "protocol": protocol,
            "relation": row.get("Relation", ""), "origin": row.get("Origin", ""),
            "cvss": cvss, "epss": epss_val, "year": year,
            "vuln_total": vuln_total, "exposed": exposed,
            "ter": ter, "detection_method": method,
        })
    return records


def _num(v):
    return None if pd.isna(v) else v


def build_nvd_records():
    """Reads the outputs of shodan_nvd_check.py (errors already excluded there).
    Returns (per-CVE records, per-(CVE, protocol) records)."""
    by_cve = pd.read_csv(NVD_BYCVE)
    pairs = pd.read_csv(NVD_PAIRS)
    cvedb_cache = load_json(NVD_CVEDB)
    epss_cache = fetch_epss(by_cve["CVE-ID"].tolist())

    def rec(row, protocol):
        cve_id = row["CVE-ID"]
        cvedb = cvedb_cache.get(cve_id, {})
        vt, ex = _num(row["vuln_total"]), _num(row["exposed"])
        ter = ex / vt if (vt and ex is not None) else None
        try: year = int(cve_id.split("-")[1])
        except (IndexError, ValueError): year = None
        return {
            "cve_id": cve_id, "protocol": protocol,
            "relation": row.get("Relation", ""), "origin": row.get("Origin", ""),
            "cvss": safe_float(cvedb.get("cvedb_cvss_v3") or cvedb.get("cvedb_cvss")),
            "epss": (epss_cache.get(cve_id, {}) or {}).get("epss"), "year": year,
            "vuln_total": int(vt) if vt is not None else 0,
            "exposed": int(ex) if ex is not None else None,
            "ter": ter, "detection_method": row.get("detection_method", "none"),
        }

    cve_records = [rec(r, r["Protocol"]) for r in by_cve.to_dict("records")]
    pair_records = [rec(r, r["Protocol"]) for r in pairs.to_dict("records")]
    return cve_records, pair_records


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--validated-only", action="store_true")
    parser.add_argument("--nvd-only",       action="store_true")
    args = parser.parse_args()

    all_results = {}

    if not args.nvd_only:
        print("=" * 60)
        print("  VALIDATED SET (main-paper 373 CVEs)")
        print("=" * 60)
        val_records = build_validated_records()
        val_results = analyze_dataset("validated", val_records)
        all_results["validated"] = val_results

        agg = val_results.get("aggregate_ter")
        if agg:
            print(f"\n  Aggregate TER: {agg['aggregate']:.1%}")
            print(f"  Mean per-CVE:  {agg['mean']:.1%}")
            print(f"  Median:        {agg['median']:.1%}")
            print(f"  Deprioritizable: {agg['deprioritizable_frac']:.1%}")
        if val_results.get("ter_vs_cvss", {}).get("spearman_rho") is not None:
            tc = val_results["ter_vs_cvss"]
            print(f"\n  TER vs CVSS: rho={tc['spearman_rho']:.3f}, p={tc['p_value']:.4f}, n={tc['n']}")
        if val_results.get("ter_vs_epss", {}).get("spearman_rho") is not None:
            te = val_results["ter_vs_epss"]
            print(f"  TER vs EPSS: rho={te['spearman_rho']:.3f}, p={te['p_value']:.4f}, n={te['n']}")

        print(f"\n  TER by Relation:")
        for rel, data in val_results.get("ter_by_relation", {}).items():
            print(f"    {rel}: n={data['n']}, mean={data['mean_ter']:.1%}, agg={data['aggregate_ter']:.1%}" if data['mean_ter'] is not None else f"    {rel}: n={data['n']}")

        print(f"\n  TER by Origin:")
        for orig, data in val_results.get("ter_by_origin", {}).items():
            print(f"    {orig}: n={data['n']}, mean={data['mean_ter']:.1%}, agg={data['aggregate_ter']:.1%}" if data['mean_ter'] is not None else f"    {orig}: n={data['n']}")

    if not args.validated_only:
        print(f"\n{'=' * 60}")
        print("  FULL NVD SET")
        print("=" * 60)

        if not Path(NVD_VULN).exists():
            print("  NVD Shodan caches not found. Run shodan_nvd_check.py first.")
            print("  Skipping NVD analysis (EPSS + coverage gap still computed).")
        else:
            nvd_records, nvd_pairs = build_nvd_records()
            nvd_results = analyze_dataset("nvd", nvd_records, proto_records=nvd_pairs)
            all_results["nvd"] = nvd_results

            agg = nvd_results.get("aggregate_ter")
            if agg:
                print(f"\n  Aggregate TER: {agg['aggregate']:.1%}")
                print(f"  Mean per-CVE:  {agg['mean']:.1%}")
                print(f"  Median:        {agg['median']:.1%}")

    # Merge with existing results to avoid overwriting the other dataset
    existing = {}
    if Path(OUTPUT_JSON).exists():
        with open(OUTPUT_JSON) as f:
            existing = json.load(f)
    existing.update(all_results)
    with open(OUTPUT_JSON, "w") as f:
        json.dump(existing, f, indent=2)
    print(f"\n  All results saved to {OUTPUT_JSON}")


if __name__ == "__main__":
    main()
