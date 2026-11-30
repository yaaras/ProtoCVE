"""
Shodan TER Pipeline for the Full NVD ProtoCVE Dataset
------------------------------------------------------
Queries Shodan for vulnerability and protocol-exposure counts across
~24K CVEs classified by ProtoCVE (unvalidated).

Uses SEPARATE cache files from the validated 376-CVE pipeline to avoid
mixing validated and unvalidated data.

Pipeline:
  1. CVEDB API (free) — does Shodan know about this CVE?
  2. Shodan Count API — how many vulnerable hosts?
  3. Unified TER query — protocol-native filter preferred, port fallback.

Usage:
    # Step 1 only (free, no key needed)
    python shodan_nvd_check.py --cvedb-only

    # Steps 1+2: vuln counts
    python shodan_nvd_check.py --api-key YOUR_KEY

    # Steps 1+2+3: vuln counts + unified TER
    python shodan_nvd_check.py --api-key YOUR_KEY --with-ter

    # Limit for testing
    python shodan_nvd_check.py --api-key YOUR_KEY --with-ter --limit 100

Requirements:
    pip install shodan pandas requests tqdm
"""

import argparse
import json
import os
import time
from pathlib import Path

import pandas as pd
import requests
from tqdm import tqdm


# ─── Config ───────────────────────────────────────────────────────────────────

INPUT_CSV              = "nvd_protocve_filtered.csv"
OUTPUT_CSV             = "nvd_shodan_coverage.csv"          # one row per (CVE, protocol)
OUTPUT_BY_CVE_CSV      = "nvd_shodan_coverage_by_cve.csv"   # one row per CVE
CVEDB_CACHE            = "nvd_cvedb_cache.json"
VULN_COUNT_CACHE       = "nvd_vuln_count_cache.json"
TER_CACHE              = "nvd_ter_cache.json"        # key "CVE|filter" (unified TER, proto or port)
CVEDB_BASE_URL         = "https://cvedb.shodan.io/cve"
RATE_LIMIT_S           = 1.0    # Shodan API allows ~1 request/second
CACHE_SAVE_EVERY       = 50     # larger batches for bigger dataset
MAX_RETRIES            = 3
RETRY_BACKOFF_S        = 2.0


# ─── Protocol → Shodan Native Filter ─────────────────────────────────────────
# These use Shodan's protocol-detection modules or structured properties.
# Preferred over port-based filters when available.

PROTO_NATIVE_MAP = {
    "SSH":    "shodan.module:ssh",
    "SMTP":   "shodan.module:smtp",
    "FTP":    "shodan.module:ftp",
    "POP3":   "shodan.module:pop3",
    "DNS":    "shodan.module:dns-udp,dns-tcp",
    "HTTP":   "http.status:200",
    "HTTP/2": "ssl.alpn:h2",
    "SSL":    "has_ssl:true",
    "TLS":    "has_ssl:true",
}


# ─── Protocol → Port Filter (fallback) ───────────────────────────────────────
# Used when no native Shodan filter exists for the protocol.

PORT_FILTER_MAP = {
    # Original protocols
    "SSH":      "port:22",
    "SMTP":     "port:25,465,587",
    "FTP":      "port:20,21",
    "POP3":     "port:110,995",
    "DNS":      "port:53",
    "HTTP":     "port:80,8080,8000,8888",
    "HTTP/2":   "port:443,8443",
    "SSL":      "port:443,465,993,995,8443",
    "TLS":      "port:443,465,993,995,8443",
    "BGP":      "port:179",
    "DHCP":     "port:67,68",
    "IKE":      "port:500,4500",
    # Expanded protocols (port-based only)
    "SNMP":     "port:161,162",
    "LDAP":     "port:389,636",
    "SMB":      "port:445,139",
    "RDP":      "port:3389",
    "MySQL":    "port:3306",
    "IMAP":     "port:143,993",
    "Telnet":   "port:23",
    "Kerberos": "port:88",
    "SIP":      "port:5060,5061",
    "NTP":      "port:123",
    "MQTT":     "port:1883,8883",
    "TFTP":     "port:69",
    "Modbus":   "port:502",
    "XMPP":     "port:5222,5269",
    "RADIUS":   "port:1812,1813",
    "NFS":      "port:2049",
    "RPC":      "port:111,135",
    "IRC":      "port:6667,6697",
    "VNC":      "port:5900,5901",
}


def get_unified_filter(protocol: str) -> tuple[str | None, str]:
    """
    Return (filter_string, detection_method) for a protocol.
    Prefers native Shodan filter, falls back to port-based.
    detection_method is 'native' or 'port'.
    """
    if not protocol or pd.isna(protocol):
        return None, "none"
    protocol = protocol.strip()
    native = PROTO_NATIVE_MAP.get(protocol)
    if native:
        return native, "native"
    port = PORT_FILTER_MAP.get(protocol)
    if port:
        return port, "port"
    return None, "none"


# ─── CVEDB API (Free, No Key) ────────────────────────────────────────────────

def check_cvedb(cve_id: str) -> dict:
    try:
        resp = requests.get(f"{CVEDB_BASE_URL}/{cve_id}", timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            return {
                "cvedb_found":   True,
                "cvedb_cvss":    data.get("cvss", None),
                "cvedb_cvss_v3": data.get("cvss_v3", None),
                "cvedb_cpes":    len(data.get("cpes", [])),
                "error":         None,
            }
        elif resp.status_code == 404:
            return {"cvedb_found": False, "error": None}
        else:
            return {"cvedb_found": False, "error": f"HTTP {resp.status_code}"}
    except requests.RequestException as e:
        return {"cvedb_found": False, "error": str(e)}


# ─── Shodan Count API ────────────────────────────────────────────────────────
# Fixes vs the original zip version (see findings.md S13):
#   B1 one TER query per (CVE, protocol) instead of first-protocol-only
#   B2 TER cache keyed by "CVE|filter" so a changed protocol never reuses a stale count
#   B3 failed queries are stored with error and never treated as 0
#   B4 retries actually happen (exception handled inside the retry loop)
# Count queries (with facets) do not consume Shodan query credits.

VULN_FACETS = [("port", 30), ("product", 15), ("org", 15)]   # stored with each vuln count; the shodan lib needs (name, size) tuples


def _is_transient(e: Exception) -> bool:
    msg = str(e).lower()
    return any(s in msg for s in ("too many", "rate", "429", "timed out", "timeout",
                                  "unable to connect", "connection", "502", "503", "504"))


def shodan_count(api, query: str, facets: str | None = None) -> dict:
    """api.count with retry on rate-limit/transient errors. Returns {total, facets, error}."""
    last = None
    for attempt in range(MAX_RETRIES + 1):
        try:
            r = api.count(query, facets=facets) if facets else api.count(query)
            out = {"total": r.get("total", 0), "error": None}
            if facets:
                out["facets"] = {k: [[x["value"], x["count"]] for x in v]
                                 for k, v in (r.get("facets") or {}).items()}
            return out
        except Exception as e:  # shodan.APIError or network error
            last = e
            if _is_transient(e) and attempt < MAX_RETRIES:
                time.sleep(RETRY_BACKOFF_S * (2 ** attempt))
                continue
            break
    tqdm.write(f"  query failed: {query!r}: {last}")
    return {"total": None, "error": str(last)}


def query_vuln_count(api, cve_id: str) -> dict:
    r = shodan_count(api, f"vuln:{cve_id}", VULN_FACETS)
    return {"vuln_count": r["total"], "facets": r.get("facets"), "error": r["error"]}


def query_ter_count(api, cve_id: str, filter_str: str, method: str) -> dict:
    r = shodan_count(api, f"vuln:{cve_id} {filter_str}")
    return {"exposed_count": r["total"], "filter": filter_str,
            "detection_method": method, "error": r["error"]}


# ─── Cache helpers ────────────────────────────────────────────────────────────

def load_cache(path: str) -> dict:
    if Path(path).exists():
        with open(path) as f:
            return json.load(f)
    return {}


def save_cache(data: dict, path: str):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    Path(tmp).replace(path)   # atomic, a crash mid-write cannot corrupt the cache


def is_valid(cache: dict, key: str) -> bool:
    entry = cache.get(key)
    return entry is not None and entry.get("error") is None


def get_remaining(keys, cache, force_refresh, label):
    if force_refresh:
        print(f"{label}: --force-refresh, re-querying all {len(keys)}")
        return list(keys)
    remaining = [k for k in keys if not is_valid(cache, k)]
    print(f"{label}: {len(keys) - len(remaining)} cached | {len(remaining)} to query")
    return remaining


def ter_key(cve_id: str, filt: str) -> str:
    return f"{cve_id}|{filt}"


# ─── Main ─────────────────────────────────────────────────────────────────────

def run_loop(items, fn, cache, path, desc):
    for i, key in enumerate(tqdm(items, desc=desc), 1):
        cache[key] = fn(key)
        if i % CACHE_SAVE_EVERY == 0 or i == len(items):
            save_cache(cache, path)
        time.sleep(RATE_LIMIT_S)


def main(api_key, input_csv, cvedb_only, with_ter, limit, force_refresh, skip_cvedb=False):
    df = pd.read_csv(input_csv)
    if "CVE-ID" not in df.columns:
        raise ValueError("Expected 'CVE-ID' column.")
    df = df.dropna(subset=["CVE-ID"])
    df["Protocol"] = df["Protocol"].fillna("").astype(str).str.strip()
    pairs_df = df.drop_duplicates(subset=["CVE-ID", "Protocol"]).copy()

    cve_ids = list(dict.fromkeys(pairs_df["CVE-ID"]))
    if limit > 0:
        cve_ids = cve_ids[:limit]
        pairs_df = pairs_df[pairs_df["CVE-ID"].isin(set(cve_ids))]

    pairs_df["filter"], pairs_df["detection_method"] = zip(
        *pairs_df["Protocol"].map(get_unified_filter)) if len(pairs_df) else ([], [])
    print(f"\nCVEs: {len(cve_ids):,} | (CVE, protocol) pairs: {len(pairs_df):,}")
    print(pairs_df["detection_method"].value_counts().to_string())

    # ── Step 1: CVEDB (free) ──────────────────────────────────────────────────
    cvedb_cache = load_cache(CVEDB_CACHE)
    if not skip_cvedb:
        remaining = get_remaining(cve_ids, cvedb_cache, force_refresh, "CVEDB")
        for i, cve_id in enumerate(tqdm(remaining, desc="Step 1: CVEDB"), 1):
            cvedb_cache[cve_id] = check_cvedb(cve_id)
            if i % CACHE_SAVE_EVERY == 0 or i == len(remaining):
                save_cache(cvedb_cache, CVEDB_CACHE)
            time.sleep(0.3)

    vuln_cache = load_cache(VULN_COUNT_CACHE)
    ter_cache = load_cache(TER_CACHE)
    if api_key and not cvedb_only:
        import shodan
        api = shodan.Shodan(api_key)

        # ── Step 2: vuln count (+ port/product facets) per CVE ────────────────
        remaining = get_remaining(cve_ids, vuln_cache, force_refresh, "Vuln count")
        run_loop(remaining, lambda c: query_vuln_count(api, c), vuln_cache,
                 VULN_COUNT_CACHE, "Step 2: vuln count")

        # ── Step 3: TER per (CVE, protocol) ───────────────────────────────────
        if with_ter:
            todo = {}
            for cve_id, filt, method in pairs_df[["CVE-ID", "filter", "detection_method"]].itertuples(index=False):
                if not filt or not is_valid(vuln_cache, cve_id):
                    continue
                k = ter_key(cve_id, filt)
                if vuln_cache[cve_id]["vuln_count"] == 0:
                    ter_cache[k] = {"exposed_count": 0, "filter": filt,
                                    "detection_method": method, "error": None}
                    continue
                todo[k] = (cve_id, filt, method)
            remaining = get_remaining(list(todo), ter_cache, force_refresh, "TER")
            run_loop(remaining, lambda k: query_ter_count(api, *todo[k]), ter_cache,
                     TER_CACHE, "Step 3: TER")
            save_cache(ter_cache, TER_CACHE)

    # ── Output: per pair ──────────────────────────────────────────────────────
    rows = []
    for r in pairs_df.to_dict("records"):
        cve_id, filt = r["CVE-ID"], r["filter"]
        vuln = vuln_cache.get(cve_id, {})
        vuln_total = vuln.get("vuln_count") if vuln.get("error") is None else None
        ter_data = ter_cache.get(ter_key(cve_id, filt), {}) if filt else {}
        exposed = ter_data.get("exposed_count") if ter_data.get("error") is None else None
        ter = exposed / vuln_total if (vuln_total and exposed is not None) else None
        rows.append({
            "CVE-ID": cve_id, "Protocol": r["Protocol"],
            "Relation": r.get("Relation", ""), "Origin": r.get("Origin", ""),
            "cvedb_found": cvedb_cache.get(cve_id, {}).get("cvedb_found", False),
            "vuln_total": vuln_total, "exposed": exposed, "filter": filt or "",
            "detection_method": r["detection_method"],
            "TER": round(ter, 6) if ter is not None else None,
        })
    out_df = pd.DataFrame(rows)
    out_df.to_csv(OUTPUT_CSV, index=False)

    # ── Output: per CVE (exposed = max over the CVE's protocols) ──────────────
    # Shodan cannot OR filters on different fields, so the union over protocols is
    # approximated from below by the max; the per-pair file keeps every count.
    by_cve = []
    for cve_id, g in out_df.groupby("CVE-ID", sort=False):
        vt = g["vuln_total"].dropna()
        ex = g.dropna(subset=["exposed"])
        best = ex.loc[ex["exposed"].idxmax()] if len(ex) else None
        vuln_total = int(vt.iloc[0]) if len(vt) else None
        exposed = int(best["exposed"]) if best is not None else None
        by_cve.append({
            "CVE-ID": cve_id,
            "Protocols": ";".join(g["Protocol"]),
            "Protocol": best["Protocol"] if best is not None else g["Protocol"].iloc[0],
            "Relation": ";".join(dict.fromkeys(g["Relation"].astype(str))),
            "Origin": ";".join(dict.fromkeys(g["Origin"].astype(str))),
            "cvedb_found": bool(g["cvedb_found"].iloc[0]),
            "vuln_total": vuln_total, "exposed": exposed,
            "detection_method": best["detection_method"] if best is not None else "none",
            "TER": round(exposed / vuln_total, 6) if (vuln_total and exposed is not None) else None,
        })
    cve_df = pd.DataFrame(by_cve)
    cve_df.to_csv(OUTPUT_BY_CVE_CSV, index=False)

    # ── Summary ───────────────────────────────────────────────────────────────
    total = len(cve_df)
    print(f"\n{'='*70}\n  NVD PROTOCVE - SHODAN COVERAGE & TER SUMMARY\n{'='*70}")
    print(f"  CVEs: {total:,}   pairs: {len(out_df):,}")
    print(f"  CVEDB known:              {int(cve_df['cvedb_found'].sum()):,}")
    print(f"  Vuln count errors:        {int(cve_df['vuln_total'].isna().sum()):,}")
    print(f"  Vuln-tracked (hosts > 0): {int((cve_df['vuln_total'] > 0).sum()):,}")
    t = cve_df.dropna(subset=["TER"])
    if len(t):
        agg = t["exposed"].sum() / t["vuln_total"].sum()
        print(f"  CVEs with TER:            {len(t):,}")
        print(f"  Aggregate TER:            {agg:.1%}")
        print(f"  Mean / median per-CVE:    {t['TER'].mean():.1%} / {t['TER'].median():.1%}")
    print(f"  Saved: {OUTPUT_CSV}, {OUTPUT_BY_CVE_CSV}\n{'='*70}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Shodan TER pipeline for the full NVD ProtoCVE dataset."
    )
    parser.add_argument("--api-key", default=os.environ.get("SHODAN_API_KEY"),
                        help="default: $SHODAN_API_KEY")
    parser.add_argument("--input",         default=INPUT_CSV)
    parser.add_argument("--cvedb-only",    action="store_true",
                        help="Only run CVEDB check (free)")
    parser.add_argument("--skip-cvedb",    action="store_true",
                        help="Skip the CVEDB step (it only supplies CVSS for the analysis)")
    parser.add_argument("--with-ter",      action="store_true",
                        help="Run unified TER queries (protocol-native + port fallback)")
    parser.add_argument("--limit",         type=int, default=0)
    parser.add_argument("--force-refresh", action="store_true")
    args = parser.parse_args()

    if not args.api_key and not args.cvedb_only:
        print("No API key (--api-key or $SHODAN_API_KEY). Running CVEDB-only mode.")
        args.cvedb_only = True

    main(api_key=args.api_key, input_csv=args.input, cvedb_only=args.cvedb_only,
         with_ter=args.with_ter, limit=args.limit, force_refresh=args.force_refresh,
         skip_cvedb=args.skip_cvedb)
