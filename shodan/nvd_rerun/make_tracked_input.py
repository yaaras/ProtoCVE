"""Restrict the NVD ProtoCVE input (nvd_protocve_filtered.csv, from ../build_nvd_input.py) to CVEs that
Shodan tags (tracked_cves.json, from enumerate_tracked_cves.py). Output: nvd_protocve_tracked.csv"""
import csv, json, os
here = os.path.dirname(os.path.abspath(__file__))
t = {k.upper() for k in json.load(open(os.path.join(here, "tracked_cves.json")))}  # Shodan returns lowercase IDs
rows = list(csv.DictReader(open(os.path.join(here, "nvd_protocve_filtered.csv"), encoding="utf-8")))
sub = [r for r in rows if r["CVE-ID"] in t]
with open(os.path.join(here, "nvd_protocve_tracked.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(sub)
print(f"tracked {len(t):,}; corpus rows {len(rows):,}; kept {len(sub):,} rows / {len({r['CVE-ID'] for r in sub}):,} CVEs")
