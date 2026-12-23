"""Keep only the Phase-2 rows that count toward the corpus numbers in the paper/thesis: successful outputs,
relation Directly Related or Dependent, protocol normalised to one of the 97 validated protocols that occurs >= 2 times
in the Phase-1 output (same rule as the paper's corpus numbers). Protocol names are normalised to the
paper's canonical names, one row per (CVE, protocol). Output feeds generate_dashboard_json.py.

Usage: python scripts/filter_pass2_for_dashboard.py --run output/nvd20261121 --out /tmp/pass2_dashboard.csv
"""
import argparse, csv, json, sys
from collections import Counter
from pathlib import Path
csv.field_size_limit(10**9)
import re

# Protocol normalisation (same as the paper's corpus tables): the 97 validated protocols, aliases, version suffixes.
LAYERS = {
    "Application": "HTTP, HTTPS, DNS, FTP, SFTP, SSH, SMTP, POP3, IMAP, LDAP, SNMP, NTP, Telnet, RDP, VNC, SMB, CIFS, NFS, AFP, "
                   "MySQL, PostgreSQL, MSSQL, Redis, MongoDB, MQTT, CoAP, AMQP, XMPP, SIP, H.323, RTP, RTSP, RTMP, WebSocket, gRPC, "
                   "SOAP, WebDAV, NNTP, IRC, TFTP, RADIUS, Kerberos, NTLM, BGP, OSPF, RIP, DHCP, DHCPv6, mDNS, TLS, SSL, DTLS, LLDP, "
                   "Syslog, OAuth, SAML, OpenID, EAP",
    "Transport": "TCP, UDP, SCTP, QUIC, DCCP",
    "Network": "IP, IPv6, ICMP, ICMPv6, ARP, NDP, IGMP, MPLS",
    "Link": "Ethernet, Wi-Fi, Bluetooth, Zigbee, Z-Wave, NFC, LoRa, 6LoWPAN, WiMAX",
    "Other": "Modbus, OPC-UA, DNP3, BACnet, CAN, Profinet, EtherNet/IP, IEC-104, PPTP, L2TP, PPP, GRE, VXLAN, IKE, IPsec, "
             "iSCSI, LTE",
}
LAYER_OF = {p.strip(): layer for layer, s in LAYERS.items() for p in s.split(",")}
CANON = {p.upper(): p for p in LAYER_OF}
assert len(CANON) == 97, len(CANON)
ALIASES = {
    "WIFI": "Wi-Fi", "WI-FI": "Wi-Fi", "802.11": "Wi-Fi", "IEEE 802.11": "Wi-Fi", "WLAN": "Wi-Fi", "WPA": "Wi-Fi",
    "WPA2": "Wi-Fi", "WPA3": "Wi-Fi", "802.11/WI-FI": "Wi-Fi",
    "BLE": "Bluetooth", "BLUETOOTH LOW ENERGY": "Bluetooth", "BLUETOOTH LE": "Bluetooth",
    "SSL/TLS": "TLS", "TLS/SSL": "TLS", "OPC UA": "OPC-UA", "ZWAVE": "Z-Wave", "LORAWAN": "LoRa",
    "WEBSOCKETS": "WebSocket", "IEC 104": "IEC-104", "IEC 60870-5-104": "IEC-104", "ETHERNET/IP": "EtherNet/IP",
}
VER = re.compile(r"^(.*?)(?:[\s/_-]*V?\d+(?:\.\d+)*[A-Z]?)$")


def norm(raw):
    u = " ".join(str(raw).strip().upper().split())
    if u in CANON:
        return CANON[u]
    if u in ALIASES:
        return ALIASES[u]
    m = VER.match(u)
    if m and m.group(1):
        b = m.group(1).strip()
        if b in CANON:
            return CANON[b]
        if b in ALIASES:
            return ALIASES[b]
    return None



_norm_paper = norm
HTTP_VERSIONS = {"HTTP/2": "HTTP/2", "HTTP2": "HTTP/2", "HTTP/3": "HTTP/3", "HTTP3": "HTTP/3"}


def norm(raw):
    """Paper normalisation, except that HTTP/2 and HTTP/3 stay separate protocols on the dashboard (the paper's corpus
    tables fold them into HTTP; HTTP/2 is a study protocol with its own Shodan measurement)."""
    u = " ".join(str(raw).strip().upper().split())
    return HTTP_VERSIONS.get(u) or _norm_paper(raw)


ap = argparse.ArgumentParser(); ap.add_argument("--run", required=True); ap.add_argument("--out", required=True)
a = ap.parse_args(); run = Path(a.run)
cnt = Counter()
for r in csv.DictReader(open(run / "pass1/pass1_results.csv", encoding="utf-8")):
    try: lst = json.loads(r["protocols"] or "[]")
    except json.JSONDecodeError: continue
    for s in {x.strip().upper() for x in lst if x and x.strip()}:
        n = norm(s)
        if n: cnt[n] += 1
valid = {p for p, c in cnt.items() if c >= 2}
rd = csv.DictReader(open(run / "pass2/pass2_results.csv", encoding="utf-8"))
# One row per (CVE, canonical protocol), named as in the paper (SSL/TLS -> TLS, version suffixes and aliases folded);
# a Directly Related entry wins over Dependent, as in the paper's corpus tables.
keep = {}
for r in rd:
    if r.get("success") != "True" or r["predicted_relation"] not in ("Directly Related", "Dependent"): continue
    p = norm(r["protocol"])
    if p not in valid: continue
    k = (r["cve_id"], p)
    if k in keep and keep[k]["predicted_relation"] == "Directly Related": continue
    if k in keep and r["predicted_relation"] != "Directly Related": continue
    keep[k] = {**r, "protocol": p}
with open(a.out, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rd.fieldnames); w.writeheader()
    for row in keep.values(): w.writerow(row)
print(f"kept {len(keep):,} (CVE, protocol) rows, {len({c for c, _ in keep}):,} CVEs -> {a.out}")
