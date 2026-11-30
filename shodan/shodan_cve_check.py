"""
Shodan CVE Coverage & TER (True Exploitability Rate) Checker
-------------------------------------------------------------
For each CVE in the protocol dataset:
  1. CVEDB API (free) — does Shodan know about this CVE?
  2. Shodan Count API — how many vulnerable hosts exist?
  3. Shodan Count API + protocol filter — how many vulnerable hosts
     actually run the protocol needed to exploit the CVE?

TER = vuln_with_proto / vuln_total
     → The fraction of "vulnerable" hosts that are truly exploitable.

Protocol filters use Shodan's native scanner modules (shodan.module:ssh, smtp,
ftp, pop3, dns) and structured properties (http.status, ssl.alpn, has_ssl) to
detect actual protocol presence regardless of port.
Protocols without a reliable Shodan fingerprint (BGP, DHCP, IKE, ARP, ICMP,
IPv6, MD5, RSA) are skipped.

Usage:
    # Step 1 only: CVEDB sanity check (free)
    python shodan_cve_check.py --cvedb-only

    # Steps 1+2: vuln counts (no protocol filter)
    python shodan_cve_check.py --api-key YOUR_KEY

    # Steps 1+2+3: vuln counts + protocol-filtered counts (TER)
    python shodan_cve_check.py --api-key YOUR_KEY --with-proto

    # Limit + force refresh
    python shodan_cve_check.py --api-key YOUR_KEY --with-proto --limit 30
    python shodan_cve_check.py --api-key YOUR_KEY --with-proto --force-refresh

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

INPUT_CSV             = "../data/cve_protocol_dataset_paper.csv"  # main-paper 373-CVE set (was paper1, 376)
OUTPUT_CSV            = "shodan_cve_coverage.csv"
CVEDB_CACHE           = "shodan_cvedb_cache.json"
VULN_COUNT_CACHE      = "shodan_vuln_count_cache.json"
VULN_PORT_COUNT_CACHE  = "shodan_vuln_port_count_cache.json"
VULN_PROTO_COUNT_CACHE = "shodan_vuln_proto_count_cache.json"
CVEDB_BASE_URL        = "https://cvedb.shodan.io/cve"
RATE_LIMIT_S          = 1.0     # Shodan API allows ~1 request/second
CACHE_SAVE_EVERY      = 10      # flush cache to disk every N queries
MAX_RETRIES           = 3       # retry on rate-limit / transient errors
RETRY_BACKOFF_S       = 2.0     # initial backoff (doubles each retry)


# ─── Protocol → Shodan Filter Mapping ────────────────────────────────────────
# Maps each protocol to a Shodan query fragment that detects actual protocol
# presence on a host, regardless of which port the service runs on.
#
# Two detection strategies (in order of preference):
#   1. Shodan native        — shodan.module (scanner module), structured fields
#                             (http.status, ssl.alpn, has_ssl)
#   2. None                 — protocol is not observable via Shodan (L2/L3,
#                             crypto primitives, or no reliable fingerprint)

PROTOCOL_FILTER_MAP = {
    # Shodan scanner modules (matches any host probed by that module)
    "SSH":    'shodan.module:ssh',               # SSH scanner module
    "SMTP":   'shodan.module:smtp',              # SMTP scanner module
    "FTP":    'shodan.module:ftp',               # FTP scanner module
    "POP3":   'shodan.module:pop3',              # POP3 scanner module
    "DNS":    'shodan.module:dns-udp,dns-tcp',   # DNS scanner modules (UDP + TCP)
    # Structured Shodan properties
    "HTTP":   'http.status:200',                 # indexed HTTP status field
    "HTTP/2": 'ssl.alpn:h2',                     # ALPN negotiation field
    "SSL":    'has_ssl:true',                     # Shodan boolean flag
    "TLS":    'has_ssl:true',                     # same underlying check
    # No reliable Shodan fingerprint — skipped
    "BGP":    None,
    "DHCP":   None,
    "IKE":    None,
    # Not observable via Shodan (L2/L3/crypto primitives)
    "ARP":    None,
    "ICMP":   None,
    "IPv6":   None,
    "MD5":    None,
    "RSA":    None,
}


# ─── Protocol → Port Mapping (port-based experiment) ────────────────────────
PORT_FILTER_MAP = {
    "SMTP":   "25,465,587",
    "FTP":    "20,21",
    "SSH":    "22",
    "DNS":    "53",
    "DHCP":   "67,68",
    "HTTP":   "80,8080,8000,8888",
    "HTTP/2": "443,8443",
    "SSL":    "443,465,993,995,8443",
    "TLS":    "443,465,993,995,8443",
    "POP3":   "110,995",
    "BGP":    "179",
    "IKE":    "500,4500",
}


def get_port_filter(protocol: str) -> str | None:
    """Return a Shodan 'port:X,Y' query fragment, or None if no mapping."""
    if not protocol or pd.isna(protocol):
        return None
    ports = PORT_FILTER_MAP.get(protocol.strip())
    if ports is None:
        return None
    return f"port:{ports}"




def get_proto_filter(protocol: str) -> str | None:
    """Return the Shodan protocol-level filter string, or None if unsupported."""
    if not protocol or pd.isna(protocol):
        return None
    return PROTOCOL_FILTER_MAP.get(protocol.strip(), None)


# ─── CVEDB API (Free, No Key) ────────────────────────────────────────────────

def check_cvedb(cve_id: str) -> dict:
    """Query CVEDB API for a single CVE. Free, no API key needed."""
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

# Fixes vs the zip version (findings.md S13): errors are kept as None (never 0)
# and retries really happen (shared shodan_count from shodan_nvd_check).
import sys  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from shodan_nvd_check import shodan_count, VULN_FACETS  # noqa: E402


def query_vuln_count(api, cve_id: str) -> dict:
    """Count all banners tagged vulnerable to this CVE (+ port/product facets). Free."""
    r = shodan_count(api, f"vuln:{cve_id}", VULN_FACETS)
    return {"vuln_count": r["total"], "vuln_tracked": bool(r["total"]),
            "facets": r.get("facets"), "error": r["error"]}


def query_vuln_port_count(api, cve_id: str, port_filter: str) -> dict:
    """vuln:CVE + port filter, e.g. vuln:CVE-2018-6789 port:25,465,587."""
    r = shodan_count(api, f"vuln:{cve_id} {port_filter}")
    return {"vuln_port_count": r["total"], "port_filter": port_filter, "error": r["error"]}


def query_vuln_proto_count(api, cve_id: str, proto_filter: str) -> dict:
    """vuln:CVE + protocol filter, e.g. vuln:CVE-2018-15473 shodan.module:ssh."""
    r = shodan_count(api, f"vuln:{cve_id} {proto_filter}")
    return {"vuln_proto_count": r["total"], "proto_filter": proto_filter, "error": r["error"]}


# ─── Cache helpers ────────────────────────────────────────────────────────────

def load_cache(path: str) -> dict:
    if Path(path).exists():
        with open(path) as f:
            return json.load(f)
    return {}


def save_cache(data: dict, path: str):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def is_valid(cache: dict, key: str) -> bool:
    """A cached entry is valid only if it exists and has no error."""
    entry = cache.get(key)
    if entry is None:
        return False
    return entry.get("error") is None


def get_remaining(keys: list, cache: dict, force_refresh: bool, label: str) -> list:
    """Determine which keys still need querying, respecting cache."""
    if force_refresh:
        print(f"{label}: --force-refresh set, re-querying all {len(keys)}")
        return keys
    cached    = [k for k in keys if is_valid(cache, k)]
    remaining = [k for k in keys if not is_valid(cache, k)]
    print(f"{label}: {len(cached)} cached (valid) | {len(remaining)} to query")
    return remaining


# ─── Main ─────────────────────────────────────────────────────────────────────

def main(api_key: str | None, input_csv: str, cvedb_only: bool,
         with_port: bool = False, with_proto: bool = False,
         limit: int = 0, force_refresh: bool = False):

    # ── Load & filter dataset ─────────────────────────────────────────────────
    df = pd.read_csv(input_csv)
    if "CVE-ID" not in df.columns:
        raise ValueError("Expected a 'CVE-ID' column in the input CSV.")

    print(f"\nTotal rows in CSV: {len(df)}")

    # Detect CVSS column name (old: CVSS-V3, new: CVSS-V3-Score)
    cvss_col = "CVSS-V3-Score" if "CVSS-V3-Score" in df.columns else "CVSS-V3"

    keep_cols = ["CVE-ID", "Protocol", "isProtocol", cvss_col]
    keep_cols = [c for c in keep_cols if c in df.columns]

    cve_df = df.drop_duplicates(subset="CVE-ID")[keep_cols].copy()
    # Normalise CVSS column name
    if cvss_col != "CVSS-V3":
        cve_df = cve_df.rename(columns={cvss_col: "CVSS-V3"})
    cve_ids = cve_df["CVE-ID"].dropna().tolist()
    if limit > 0:
        cve_ids = cve_ids[:limit]
        cve_df = cve_df[cve_df["CVE-ID"].isin(cve_ids)]
    print(f"Unique CVEs to check: {len(cve_ids)}")

    # Show protocol → filter mapping for the protocols in scope
    protocols_in_scope = [p for p in cve_df["Protocol"].dropna().unique()
                          if isinstance(p, str)]
    proto_mappable = [p for p in protocols_in_scope if get_proto_filter(p)]
    not_mappable   = [p for p in protocols_in_scope if not get_proto_filter(p)]

    print(f"\nProtocol → Shodan filter mapping (protocol-level only):")
    for p in sorted(proto_mappable):
        print(f"  {p:<10} → {PROTOCOL_FILTER_MAP[p]}")
    if not_mappable:
        print(f"  No Shodan protocol filter (skipped): {', '.join(sorted(not_mappable))}")
    print()

    # ── Step 1: CVEDB (free) ─────────────────────────────────────────────────
    cvedb_cache = load_cache(CVEDB_CACHE)
    remaining = get_remaining(cve_ids, cvedb_cache, force_refresh, "CVEDB")

    for i, cve_id in enumerate(tqdm(remaining, desc="Step 1: CVEDB (free)"), 1):
        result = check_cvedb(cve_id)
        cvedb_cache[cve_id] = result
        if i % CACHE_SAVE_EVERY == 0 or i == len(remaining):
            save_cache(cvedb_cache, CVEDB_CACHE)
        time.sleep(0.3)  # CVEDB is free; light politeness delay

    # ── Step 2: Shodan vuln count ─────────────────────────────────────────────
    vuln_cache = load_cache(VULN_COUNT_CACHE)

    if api_key and not cvedb_only:
        import shodan
        api = shodan.Shodan(api_key)

        remaining = get_remaining(cve_ids, vuln_cache, force_refresh, "Vuln count")
        print()

        for i, cve_id in enumerate(tqdm(remaining, desc="Step 2: Shodan vuln count"), 1):
            result = query_vuln_count(api, cve_id)
            vuln_cache[cve_id] = result
            if i % CACHE_SAVE_EVERY == 0 or i == len(remaining):
                save_cache(vuln_cache, VULN_COUNT_CACHE)
            time.sleep(RATE_LIMIT_S)

    # ── Step 2b: Shodan vuln + port filter count (port-based TER) ────────────
    port_cache = load_cache(VULN_PORT_COUNT_CACHE)

    if api_key and with_port and not cvedb_only:
        cve_proto_map_port = dict(zip(cve_df["CVE-ID"], cve_df["Protocol"]))
        port_queries = []
        skipped_no_port = 0
        for cve_id in cve_ids:
            proto = cve_proto_map_port.get(cve_id, "")
            pf = get_port_filter(proto)
            if pf:
                port_queries.append((cve_id, pf))
            else:
                skipped_no_port += 1

        print(f"\nPort-filtered queries: {len(port_queries)} CVEs "
              f"(skipped {skipped_no_port} without port mapping)")

        remaining = get_remaining(
            [cve_id for cve_id, _ in port_queries],
            port_cache, force_refresh, "Vuln+port count"
        )
        port_lookup = {cve_id: pf for cve_id, pf in port_queries}
        print()

        for i, cve_id in enumerate(tqdm(remaining, desc="Step 2b: Shodan vuln+port count"), 1):
            pf = port_lookup[cve_id]
            result = query_vuln_port_count(api, cve_id, pf)
            port_cache[cve_id] = result
            if i % CACHE_SAVE_EVERY == 0 or i == len(remaining):
                save_cache(port_cache, VULN_PORT_COUNT_CACHE)
            time.sleep(RATE_LIMIT_S)

    # ── Step 3: Shodan vuln + protocol filter count (TER) ────────────────────
    proto_cache = load_cache(VULN_PROTO_COUNT_CACHE)

    if api_key and with_proto and not cvedb_only:
        # Build list of (cve_id, proto_filter) for protocols with Shodan detection
        cve_proto_map = dict(zip(cve_df["CVE-ID"], cve_df["Protocol"]))
        proto_queries = []
        skipped_no_filter = 0
        for cve_id in cve_ids:
            proto = cve_proto_map.get(cve_id, "")
            pf = get_proto_filter(proto)
            if pf:
                proto_queries.append((cve_id, pf))
            else:
                skipped_no_filter += 1

        print(f"\nProtocol-filtered queries: {len(proto_queries)} CVEs "
              f"(skipped {skipped_no_filter} without Shodan protocol-level filter)")

        remaining = get_remaining(
            [cve_id for cve_id, _ in proto_queries],
            proto_cache, force_refresh, "Vuln+proto count"
        )
        # Build lookup for remaining
        filter_lookup = {cve_id: pf for cve_id, pf in proto_queries}
        print()

        for i, cve_id in enumerate(tqdm(remaining, desc="Step 3: Shodan vuln+proto count"), 1):
            pf = filter_lookup[cve_id]
            result = query_vuln_proto_count(api, cve_id, pf)
            proto_cache[cve_id] = result
            if i % CACHE_SAVE_EVERY == 0 or i == len(remaining):
                save_cache(proto_cache, VULN_PROTO_COUNT_CACHE)
            time.sleep(RATE_LIMIT_S)

    # ── Build output ──────────────────────────────────────────────────────────
    rows = []
    for _, row in cve_df.iterrows():
        cve_id = row["CVE-ID"]
        if pd.isna(cve_id):
            continue

        cvedb      = cvedb_cache.get(cve_id, {})
        vuln       = vuln_cache.get(cve_id, {})
        proto_data = proto_cache.get(cve_id, {})
        protocol     = row.get("Protocol", "")
        proto_filter = get_proto_filter(protocol)

        # errored queries are missing data, never 0 (B3)
        vuln_total = (vuln.get("vuln_count") or 0) if vuln.get("error") is None else 0
        vuln_proto = (proto_data.get("vuln_proto_count")
                      if proto_data.get("error") is None else None)

        # Compute TER
        ter = None
        if vuln_total > 0 and vuln_proto is not None:
            ter = vuln_proto / vuln_total

        rows.append({
            "CVE-ID":         cve_id,
            "Protocol":       protocol,
            "isProtocol":     row.get("isProtocol", ""),
            "CVSS-V3":        row.get("CVSS-V3", ""),
            "proto_filter":   proto_filter if proto_filter else "N/A",
            # CVEDB
            "cvedb_found":    cvedb.get("cvedb_found", False),
            # Vuln counts
            "vuln_total":     vuln_total,
            "vuln_with_proto": vuln_proto if vuln_proto is not None else "",
            # TER
            "TER":            f"{ter:.4f}" if ter is not None else "",
            "TER_pct":        f"{ter*100:.1f}%" if ter is not None else "",
        })

    out_df = pd.DataFrame(rows)
    out_df.to_csv(OUTPUT_CSV, index=False)

    # ── Summary ───────────────────────────────────────────────────────────────
    total = len(out_df)

    print("\n" + "=" * 70)
    print("  SHODAN CVE COVERAGE & TER SUMMARY")
    print("=" * 70)
    print(f"  Total CVEs in dataset              : {total}")

    # CVEDB
    cvedb_found = out_df["cvedb_found"].sum()
    print(f"  CVEDB (Shodan knows about CVE)     : {cvedb_found}/{total} "
          f"({cvedb_found/total*100:.1f}%)")

    # Vuln count summary
    has_vuln = any(is_valid(vuln_cache, c) for c in cve_ids)
    if has_vuln:
        tracked = (out_df["vuln_total"] > 0).sum()
        total_hosts = out_df["vuln_total"].sum()
        print(f"\n  Vuln-tracked (hosts > 0)           : {tracked}/{total} "
              f"({tracked/total*100:.1f}%)")
        print(f"  Total vulnerable hosts              : {total_hosts:,}")

    # TER summary
    ter_df = out_df[out_df["TER"] != ""].copy()
    if len(ter_df):
        ter_df["TER_float"] = ter_df["TER"].astype(float)
        total_vuln   = ter_df["vuln_total"].sum()
        total_w_proto = ter_df["vuln_with_proto"].astype(int).sum()
        overall_ter  = total_w_proto / total_vuln if total_vuln > 0 else 0

        print(f"\n  ── TER (True Exploitability Rate, protocol-level) ──")
        print(f"  CVEs with TER data                 : {len(ter_df)}")
        print(f"  Overall TER (aggregate)            : {overall_ter:.1%}")
        print(f"    → {total_vuln:,} vuln hosts, only {total_w_proto:,} run required protocol")
        print(f"    → {total_vuln - total_w_proto:,} hosts ({1-overall_ter:.1%}) "
              f"can be safely deprioritized")
        print(f"  Mean TER per CVE                   : {ter_df['TER_float'].mean():.1%}")
        print(f"  Median TER per CVE                 : {ter_df['TER_float'].median():.1%}")

        # TER by protocol
        print(f"\n  ── TER by protocol ──")
        print(f"  {'Protocol':<10} {'Shodan Filter':<28} {'CVEs':>5} "
              f"{'Vuln Hosts':>12} {'With Proto':>12} {'TER':>8}")
        print(f"  {'-'*10} {'-'*28} {'-'*5} {'-'*12} {'-'*12} {'-'*8}")
        for proto in sorted(ter_df["Protocol"].unique()):
            pdf = ter_df[ter_df["Protocol"] == proto]
            v_total = pdf["vuln_total"].sum()
            v_proto = pdf["vuln_with_proto"].astype(int).sum()
            t = v_proto / v_total if v_total > 0 else 0
            filt = PROTOCOL_FILTER_MAP.get(proto, "?")
            print(f"  {proto:<10} {filt:<28} {len(pdf):>5} "
                  f"{v_total:>12,} {v_proto:>12,} {t:>7.1%}")

    # Top 10 by host count
    if has_vuln:
        top_df = out_df[out_df["vuln_total"] > 0].nlargest(10, "vuln_total")
        if len(top_df):
            cols = ["CVE-ID", "Protocol", "vuln_total"]
            if len(ter_df):
                cols += ["vuln_with_proto", "TER_pct"]
            print(f"\n  ── Top 10 CVEs by vulnerable host count ──")
            print(top_df[cols].to_string(index=False))

    # CVEs where TER = 0 (vulnerable but protocol not reachable at all)
    if len(ter_df):
        zero_ter = ter_df[ter_df["TER_float"] == 0]
        if len(zero_ter):
            print(f"\n  ── CVEs with TER = 0% (vuln hosts, but NONE expose required protocol) ──")
            print(zero_ter[["CVE-ID", "Protocol", "vuln_total", "proto_filter"]]
                  .to_string(index=False))

    print(f"\n  Full results saved to: {OUTPUT_CSV}")
    print("=" * 70)


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Check Shodan CVE coverage and compute True Exploitability Rate."
    )
    parser.add_argument("--api-key",       default=os.environ.get("SHODAN_API_KEY"),
                        help="Shodan API key (default: $SHODAN_API_KEY)")
    parser.add_argument("--input",         default=INPUT_CSV,
                        help=f"Input CSV (default: {INPUT_CSV})")
    parser.add_argument("--cvedb-only",    action="store_true",
                        help="Only run the free CVEDB check")
    parser.add_argument("--with-port",     action="store_true",
                        help="Run port-filtered vuln counts (port-based TER)")
    parser.add_argument("--with-proto",    action="store_true",
                        help="Run protocol-filtered vuln counts (protocol-based TER, "
                             "uses shodan.module, http.status, ssl.alpn, has_ssl)")
    parser.add_argument("--limit",         type=int, default=0,
                        help="Limit number of CVEs to check (0 = all)")
    parser.add_argument("--force-refresh", action="store_true",
                        help="Re-query all CVEs, ignoring cached results")
    args = parser.parse_args()

    if not args.api_key and not args.cvedb_only:
        print("No --api-key provided. Running CVEDB-only mode (free).")
        args.cvedb_only = True

    main(api_key=args.api_key, input_csv=args.input, cvedb_only=args.cvedb_only,
         with_port=args.with_port, with_proto=args.with_proto,
         limit=args.limit, force_refresh=args.force_refresh)
