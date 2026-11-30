"""Enumerate CVEs that Shodan tags, despite the 1,000-value facet cap, by faceting `vuln` within
port and country partitions. Output: tracked_cves.json {cve: max facet count seen}. Count queries are free."""
import json, os, time, shodan
api = shodan.Shodan(os.environ["SHODAN_API_KEY"])
def facet(q, f, n=1000):
    for a in range(4):
        try:
            r = api.count(q, facets=[(f, n)]); time.sleep(1); return r.get("facets", {}).get(f, [])
        except shodan.APIError as e:
            time.sleep(2 ** a)
    return []
seen = {}
def add(items):
    for x in items:
        seen[x["value"]] = max(seen.get(x["value"], 0), x["count"])
add(facet("has_vuln:true", "vuln"))
ports = [x["value"] for x in facet("has_vuln:true", "port", 1000)][:250]
countries = [x["value"] for x in facet("has_vuln:true", "country", 1000)][:150]
print("partitions", len(ports), "ports,", len(countries), "countries", flush=True)
for i, p in enumerate(ports):
    add(facet(f"has_vuln:true port:{p}", "vuln"))
    if i % 25 == 0: print("port", i, len(seen), flush=True)
for i, c in enumerate(countries):
    add(facet(f"has_vuln:true country:{c}", "vuln"))
    if i % 25 == 0: print("country", i, len(seen), flush=True)
json.dump(seen, open(os.path.join(os.path.dirname(__file__), "tracked_cves.json"), "w"))
print("tracked CVEs found:", len(seen))
