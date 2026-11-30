"""
Reproducible Shodan probes behind the exposure-pitfall paragraph of the NOMS paper.
All are count queries (no query credits). Output: pitfall_counts.json

Usage: SHODAN_API_KEY=... .venv/bin/python pitfall_probe.py
"""

import json
import os
import time
from datetime import date

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])
ALIYUN = 'org:"Aliyun Computing Co., LTD","Aliyun Computing Co.LTD"'
Q = {
    # circularity / default-port module (OpenSSH CVE)
    "ssh_total": "vuln:CVE-2023-38408",
    "ssh_product_openssh": "vuln:CVE-2023-38408 product:OpenSSH",
    "ssh_module": "vuln:CVE-2023-38408 shodan.module:ssh",
    "ssh_port22": "vuln:CVE-2023-38408 port:22",
    "ssh_not22": "vuln:CVE-2023-38408 -port:22",
    "ssh_not22_aliyun": f"vuln:CVE-2023-38408 -port:22 {ALIYUN}",
    # cross-protocol tag (Squid "FTP" CVE)
    "squid_total": "vuln:CVE-2023-49285",
    "squid_product": 'vuln:CVE-2023-49285 product:"Squid http proxy"',
    "squid_ftp_module": "vuln:CVE-2023-49285 shodan.module:ftp",
    # ALPN coverage
    "nginx_tls": "product:nginx has_ssl:true",
    "nginx_tls_alpn": "product:nginx has_ssl:true ssl.alpn:http/1.1,h2",
    "nginx_tls_h2": "product:nginx has_ssl:true ssl.alpn:h2",
}
out = {"date": str(date.today())}
for k, q in Q.items():
    for attempt in range(4):
        try:
            out[k] = api.count(q)["total"]
            break
        except shodan.APIError as e:
            time.sleep(2 ** attempt)
            out[k] = f"error: {e}"
    time.sleep(1)
    print(f"{k:22s} {out[k]}")
json.dump(out, open(os.path.join(os.path.dirname(__file__), "pitfall_counts.json"), "w"), indent=1)
