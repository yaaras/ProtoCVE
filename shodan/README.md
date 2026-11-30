# Shodan reachability experiment (paper section "Shodan experiment")

Cross-references Shodan's per-host CVE tags with ProtoCVE's protocol attribution to measure how many vulnerable
hosts actually expose the affected protocol (Theoretical Reachability Ratio, TRR). Run all scripts from this directory.
Only Shodan count/facet queries are used (no query credits).

## Scripts
- `shodan_cve_check.py` - labeled 373-CVE set (`../data/cve_protocol_dataset_paper.csv`): CVEDB check, vulnerable-host
  counts, port-based and protocol-native exposure counts. Results cached to JSON.
- `build_nvd_input.py` - builds the NVD ProtoCVE input from a corpus Phase-2 run (default `../output/nvd20261121`).
- `shodan_nvd_check.py` - same pipeline for the corpus CVEs (protocol-native filter preferred, port fallback).
- `nvd_rerun/enumerate_tracked_cves.py` - enumerates the CVEs Shodan tags beyond the 1,000-value facet cap by faceting
  `vuln` within port and country partitions -> `tracked_cves.json`.
- `nvd_rerun/make_tracked_input.py` - restricts the corpus input to Shodan-tracked CVEs -> `nvd_protocve_tracked.csv`.
- `analyze_section8.py` - computes TRR (aggregate, per protocol, by relation, by CVE age, vs CVSS/EPSS) -> `section8_results.json`.
- `pitfall_probe.py` - count queries behind the measurement-pitfall numbers -> `pitfall_counts.json`.
- `generate_section8_figures.py`, `generate_figures.py` - figures from `section8_results.json`.

## Setup
    pip install shodan pandas requests scipy tqdm matplotlib seaborn
    export SHODAN_API_KEY=...        # or --api-key
    export NVD_API_KEY=...           # optional

## Reproduce
Labeled set:

    python shodan_cve_check.py --with-proto
    python analyze_section8.py --validated-only

Full corpus (paper numbers: 3,367 Shodan-tracked CVEs, 1,683.3M host observations):

    python build_nvd_input.py --out nvd_rerun/nvd_protocve_filtered.csv
    cd nvd_rerun
    python enumerate_tracked_cves.py
    python make_tracked_input.py
    python ../shodan_nvd_check.py --input nvd_protocve_tracked.csv --with-ter
    python ../analyze_section8.py --nvd-only

Bundled results: `section8_results.json` and `nvd_rerun/section8_results.json` (paper numbers), the Shodan count
caches for the labeled set, `tracked_cves.json`, and per-CVE coverage (`nvd_rerun/nvd_shodan_coverage_by_cve.csv`).
Shodan data changes daily, so a re-run will give slightly different counts.
