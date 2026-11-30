#!/usr/bin/env python3
"""
Sample recent CVEs (2024-2026) for timeliness evaluation.

Addresses reviewer concern: "CVE age vs performance: Analyze whether system
works on new CVEs (most operationally important) vs older well-documented ones"

This creates a test set of protocol-related CVEs from 2024-2026 to evaluate
whether ProtoCVE generalizes to vulnerabilities that post-date the model's
training data.

Selection criteria:
- Published in 2024, 2025, or 2026
- Contains protocol-related keywords (same as existing dataset)
- Has sufficient description length
- Balanced across protocols where possible

Output: recent_cves_test.csv for evaluation
"""

import csv
import json
import random
from collections import defaultdict
from pathlib import Path

# Paths
CVELIST_DIR = Path(__file__).parent.parent.parent / "cvelistV5" / "cves"
EXISTING_DATASET = (
    Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
)
OUTPUT_PATH = Path(__file__).parent.parent / "data" / "recent_cves_test.csv"

# Protocol keywords (same as used in original dataset construction)
PROTOCOL_KEYWORDS = {
    "dns": ["dns", "domain name", "bind", "dnsmasq", "unbound", "powerdns", "knot"],
    "ssh": ["ssh", "openssh", "dropbear", "libssh", "paramiko", "secure shell"],
    "http": [
        "http",
        "https",
        "web server",
        "apache",
        "nginx",
        "iis",
        "tomcat",
        "http/2",
        "h2",
    ],
    "ftp": ["ftp", "vsftpd", "proftpd", "pureftpd", "file transfer protocol"],
    "smtp": ["smtp", "mail server", "postfix", "exim", "sendmail", "mail transfer"],
    "pop3": ["pop3", "dovecot", "mail", "imap"],
    "ssl": ["ssl", "tls", "openssl", "certificate", "x509", "gnutls", "boringssl"],
    "dhcp": ["dhcp", "isc-dhcp", "dnsmasq"],
    "icmp": ["icmp", "ping", "traceroute"],
    "arp": ["arp", "address resolution"],
    "bgp": ["bgp", "border gateway", "routing protocol", "quagga", "bird"],
    "snmp": ["snmp", "net-snmp", "simple network management"],
    "ldap": ["ldap", "active directory", "openldap"],
    "rdp": ["rdp", "remote desktop", "mstsc"],
    "smb": ["smb", "cifs", "samba", "windows file sharing"],
    "ntp": ["ntp", "network time", "chrony", "ntpd"],
    "mqtt": ["mqtt", "mosquitto"],
    "sip": ["sip", "voip", "asterisk", "session initiation"],
}

# Years to sample
TARGET_YEARS = ["2024", "2025", "2026"]

# Minimum description length
MIN_DESC_LENGTH = 80


def load_existing_cve_ids() -> set[str]:
    """Load CVE IDs already in the labeled dataset."""
    cve_ids = set()
    if EXISTING_DATASET.exists():
        with open(EXISTING_DATASET, encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                cve_ids.add(row["CVE-ID"].strip())
    return cve_ids


def detect_protocol(text: str) -> str | None:
    """Detect which protocol a CVE description relates to."""
    text_lower = text.lower()

    for protocol, keywords in PROTOCOL_KEYWORDS.items():
        for kw in keywords:
            if kw in text_lower:
                return protocol.upper()

    return None


def extract_cve_data(cve_json: dict) -> dict | None:
    """Extract CVE data from JSON."""
    try:
        cve_id = cve_json.get("cveMetadata", {}).get("cveId", "")
        if not cve_id:
            return None

        pub_date = cve_json.get("cveMetadata", {}).get("datePublished", "")
        year = pub_date[:4] if pub_date else ""

        cna = cve_json.get("containers", {}).get("cna", {})

        # Get English description
        description = ""
        for desc in cna.get("descriptions", []):
            if desc.get("lang", "").startswith("en"):
                description = desc.get("value", "")
                break

        if not description or len(description) < MIN_DESC_LENGTH:
            return None

        # Get CWE
        cwe_id = ""
        for problem in cna.get("problemTypes", []):
            for desc in problem.get("descriptions", []):
                cwe = desc.get("cweId", "")
                if cwe:
                    cwe_id = cwe
                    break

        # Get vendor/product
        vendor = ""
        product = ""
        affected = cna.get("affected", [])
        if affected:
            vendor = affected[0].get("vendor", "")
            product = affected[0].get("product", "")

        # Get severity
        severity = ""
        for metric in cna.get("metrics", []):
            cvss = metric.get("cvssV3_1") or metric.get("cvssV3_0")
            if cvss:
                severity = cvss.get("baseSeverity", "")
                break

        return {
            "cve_id": cve_id,
            "description": description,
            "cwe_id": cwe_id,
            "vendor": vendor,
            "product": product,
            "severity": severity,
            "year": year,
        }
    except Exception:
        return None


def sample_recent_cves(
    existing_ids: set[str],
    n_per_year: int = 50,
    seed: int = 42,
) -> list[dict]:
    """Sample protocol-related CVEs from 2024-2026."""
    random.seed(seed)

    candidates_by_year_protocol = defaultdict(lambda: defaultdict(list))

    print(f"Scanning CVElist for years: {TARGET_YEARS}")

    for year in TARGET_YEARS:
        year_dir = CVELIST_DIR / year
        if not year_dir.exists():
            print(f"  Warning: {year} directory not found")
            continue

        count = 0
        for sub_dir in year_dir.iterdir():
            if not sub_dir.is_dir():
                continue

            for cve_file in sub_dir.glob("CVE-*.json"):
                try:
                    with open(cve_file, encoding="utf-8") as f:
                        cve_json = json.load(f)

                    data = extract_cve_data(cve_json)
                    if not data:
                        continue

                    if data["cve_id"] in existing_ids:
                        continue

                    # Detect protocol
                    protocol = detect_protocol(data["description"])
                    if protocol:
                        data["detected_protocol"] = protocol
                        candidates_by_year_protocol[year][protocol].append(data)
                        count += 1

                except Exception:
                    continue

        print(f"  {year}: {count} protocol-related CVEs found")

    # Sample balanced by year and protocol
    samples = []

    for year in TARGET_YEARS:
        year_samples = []
        protocols = list(candidates_by_year_protocol[year].keys())

        if not protocols:
            continue

        # Try to get even distribution across protocols
        per_protocol = max(1, n_per_year // len(protocols))

        for protocol in protocols:
            pool = candidates_by_year_protocol[year][protocol]
            random.shuffle(pool)
            year_samples.extend(pool[:per_protocol])

        # Fill remainder randomly
        all_year = []
        for p in protocols:
            all_year.extend(candidates_by_year_protocol[year][p])
        random.shuffle(all_year)

        remaining = [c for c in all_year if c not in year_samples]
        year_samples.extend(remaining[: n_per_year - len(year_samples)])

        samples.extend(year_samples[:n_per_year])
        print(f"  Sampled {len(year_samples[:n_per_year])} from {year}")

    return samples


def main():
    print("=" * 60)
    print("Sampling Recent CVEs (2024-2026) for Timeliness Analysis")
    print("=" * 60)

    existing_ids = load_existing_cve_ids()
    print(f"\nExisting labeled CVEs: {len(existing_ids)}")

    samples = sample_recent_cves(
        existing_ids=existing_ids,
        n_per_year=50,
    )

    print(f"\nTotal recent CVEs sampled: {len(samples)}")

    # Count by protocol
    protocol_counts = defaultdict(int)
    for s in samples:
        protocol_counts[s["detected_protocol"]] += 1

    print("\nProtocol distribution:")
    for proto, count in sorted(protocol_counts.items(), key=lambda x: -x[1]):
        print(f"  {proto}: {count}")

    # Write output
    fieldnames = [
        "CVE-ID",
        "Description",
        "Detected-Protocol",
        "CWE-ID",
        "Vendor",
        "Product",
        "Severity",
        "Year",
        "Ground-Truth-Relation",
        "Ground-Truth-Origin",
        "Notes",
    ]

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for sample in samples:
            writer.writerow(
                {
                    "CVE-ID": sample["cve_id"],
                    "Description": sample["description"],
                    "Detected-Protocol": sample["detected_protocol"],
                    "CWE-ID": sample.get("cwe_id", ""),
                    "Vendor": sample.get("vendor", ""),
                    "Product": sample.get("product", ""),
                    "Severity": sample.get("severity", ""),
                    "Year": sample.get("year", ""),
                    "Ground-Truth-Relation": "",  # To be filled
                    "Ground-Truth-Origin": "",  # To be filled
                    "Notes": "",
                }
            )

    print(f"\nOutput written to: {OUTPUT_PATH}")
    print("Next step: Run ProtoCVE classification and verify subset manually")


if __name__ == "__main__":
    main()
