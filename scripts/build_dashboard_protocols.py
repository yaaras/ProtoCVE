"""
Build docs/protocols.json for the dashboard's protocol pages from the dashboard data itself
(docs/index.json + docs/data/cves_<year>.json), docs/kev.json and docs/shodan.json.

Per protocol (as it appears in the Protocol Vectors): CVE count, relation and origin split for that protocol's entries,
per-year counts, top vendors and products, severity, CWE, co-occurring protocols, KEV CVEs, Protocol Specification Flaws
(DR.LG), and Shodan exposure (per-protocol TRR and the most-measured CVEs).

Run after generate_dashboard_json.py and build_dashboard_shodan.py:
  python scripts/build_dashboard_protocols.py
"""

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

LAYERS = {
    "Application": "HTTP, HTTPS, HTTP/2, HTTP/3, DNS, FTP, FTPS, SFTP, SSH, SMTP, SMTPS, POP3, IMAP, IMAPS, LDAP, SNMP, NTP, "
                   "TELNET, RDP, VNC, SMB, SMB2, CIFS, NFS, AFP, MYSQL, POSTGRESQL, MSSQL, REDIS, MONGODB, MQTT, COAP, AMQP, "
                   "XMPP, SIP, H.323, RTP, RTSP, RTMP, WEBSOCKET, GRPC, SOAP, WEBDAV, NNTP, IRC, TFTP, RADIUS, KERBEROS, NTLM, "
                   "BGP, OSPF, RIP, DHCP, DHCPV6, MDNS, TLS, SSL, SSL/TLS, DTLS, LLDP, SYSLOG, OAUTH, SAML, OPENID, EAP, "
                   "STARTTLS, NETCONF, RESTCONF",
    "Transport": "TCP, UDP, SCTP, QUIC, DCCP, MPTCP",
    "Network": "IP, IPV4, IPV6, ICMP, ICMPV6, ARP, NDP, IGMP, MPLS",
    "Link": "ETHERNET, WI-FI, WIFI, BLUETOOTH, ZIGBEE, Z-WAVE, NFC, LORA, 6LOWPAN, WIMAX",
    "Other": "MODBUS, OPC-UA, OPC UA, DNP3, BACNET, CAN, PROFINET, ETHERNET/IP, IEC-104, PPTP, L2TP, PPP, GRE, VXLAN, IKE, "
             "IKEV1, IKEV2, IPSEC, ISCSI, LTE",
}
LAYER_OF = {p.strip(): layer for layer, s in LAYERS.items() for p in s.split(",")}
PV_PREFIX = re.compile(r"^PV:[\d.]+/")


def pv_entries(pv):
    """PV:1.0/DNS:DR.LG&HTTP/2:DP.IM -> [("DNS", "DR", "LG"), ("HTTP/2", "DP", "IM")]"""
    out = []
    for part in PV_PREFIX.sub("", pv or "").split("&"):
        if ":" not in part:
            continue
        proto, codes = part.rsplit(":", 1)
        rel, _, ori = codes.partition(".")
        if rel in ("DR", "DP"):
            out.append((proto, rel, ori))
    return out
TOP = 15


def clean(v):
    v = (v or "").strip()
    return "" if v.lower() in ("", "n/a", "unknown") else v


def main():
    index = json.load(open(DOCS / "index.json"))
    kev = {v["cveID"] for v in json.load(open(DOCS / "kev.json"))["vulnerabilities"]}
    shodan = json.load(open(DOCS / "shodan.json"))
    sh_proto = {p["protocol"].upper(): p for p in shodan["per_protocol"]}

    P = defaultdict(lambda: {"n": 0, "dr": 0, "dp": 0, "lg": 0, "im": 0, "years": defaultdict(lambda: [0, 0, 0]),
                             "vendors": Counter(), "vendor_lg": Counter(), "vendor_dr": Counter(), "products": Counter(),
                             "severity": Counter(), "cwe": Counter(), "co": Counter(), "kev": [], "spec": [], "spec_n": 0,
                             "sh_cves": []})
    for y in index["years"]:
        for d in json.load(open(DOCS / y["file"])):
            entries = {}
            for proto, rel, ori in pv_entries(d.get("protocol_vector")):
                entries.setdefault(proto, (rel, ori))
            year = d["cve_id"].split("-")[1]
            vendor, product = clean(d.get("vendor")), clean(d.get("product"))
            row = [d["cve_id"], vendor, product, d.get("severity") or "", (d.get("description") or "")[:180]]
            for proto, (rel, ori) in entries.items():
                s = P[proto]
                s["n"] += 1
                s["dr" if rel == "DR" else "dp"] += 1
                s["lg" if ori == "LG" else "im"] += 1
                yr = s["years"][year]
                yr[0] += 1
                yr[1] += rel == "DR"
                yr[2] += ori == "LG"
                if vendor:
                    s["vendors"][vendor] += 1
                    s["vendor_lg"][vendor] += ori == "LG"
                    s["vendor_dr"][vendor] += rel == "DR"
                    if product:
                        s["products"][(vendor, product)] += 1
                s["severity"][d.get("severity") or "N/A"] += 1
                if d.get("cwe_id"):
                    s["cwe"][d["cwe_id"]] += 1
                for other in entries:
                    if other != proto:
                        s["co"][other] += 1
                if d["cve_id"] in kev:
                    s["kev"].append(row)
                if rel == "DR" and ori == "LG":
                    s["spec_n"] += 1
                    s["spec"].append(row)
                sc = shodan["cves"].get(d["cve_id"])
                if sc:
                    for p_name, v, e, t, method, _f in sc["p"]:
                        if p_name.upper() == proto.upper():
                            s["sh_cves"].append([d["cve_id"], v, e, t])

    out = {"generated_from": "docs/data (dashboard data), docs/kev.json, docs/shodan.json", "protocols": {}}
    for proto, s in P.items():
        newest = lambda rows: sorted(rows, key=lambda r: [int(x) for x in r[0].split("-")[1:]], reverse=True)  # noqa: E731
        sh = sh_proto.get(proto.upper())
        out["protocols"][proto] = {
            "layer": LAYER_OF.get(proto.upper(), "Other / unlisted"),
            "n": s["n"], "dr": s["dr"], "dp": s["dp"], "lg": s["lg"], "im": s["im"],
            "years": {y: v for y, v in sorted(s["years"].items())},
            "vendors": [[v, c, s["vendor_dr"][v], s["vendor_lg"][v]] for v, c in s["vendors"].most_common(TOP)],
            "products": [[v, p, c] for (v, p), c in s["products"].most_common(TOP)],
            "severity": dict(s["severity"]),
            "cwe": s["cwe"].most_common(10),
            "co": s["co"].most_common(8),
            "kev_n": len(s["kev"]), "kev": newest(s["kev"])[:50],
            "spec_n": s["spec_n"], "spec": newest(s["spec"])[:25],
            "shodan": None if not sh else {"cves": sh["cves"], "vuln": sh["vuln"], "exposed": sh["exposed"],
                                           "trr": sh["trr"], "method": sh["method"]},
            "shodan_top": sorted(s["sh_cves"], key=lambda r: -r[1])[:15],
        }
    (DOCS / "protocols.json").write_text(json.dumps(out, separators=(",", ":")))
    print(f"{len(out['protocols'])} protocols -> docs/protocols.json ({(DOCS / 'protocols.json').stat().st_size / 1e3:.0f} kB)")


if __name__ == "__main__":
    main()
