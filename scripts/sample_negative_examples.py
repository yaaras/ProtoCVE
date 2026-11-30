#!/usr/bin/env python3
"""
Sample negative examples for ProtoCVE evaluation.

Creates a dataset of CVEs that should be classified as "Unrelated" to network protocols.

Sources:
1. Academic paper CVEs (from cve_academic_papers.json) - high-profile, well-documented
2. Random NVD sampling from non-network CWE categories

CWE categories for negative sampling (local/non-network vulnerabilities):
- CWE-22: Path Traversal (local file)
- CWE-78: OS Command Injection (may be local)
- CWE-269: Improper Privilege Management (local privesc)
- CWE-264: Permissions, Privileges, Access Control
- CWE-416: Use After Free (memory, often local)
- CWE-787: Out-of-bounds Write (memory, often local)
- CWE-451: UI Misrepresentation (local)
- CWE-502: Deserialization (often local context)
- CWE-94: Code Injection (may be local)

Filters out CVEs that:
- Mention network protocols explicitly
- Are already in the labeled dataset
- Have insufficient description

Output: negative_examples.csv for LLM pre-labeling and human review.
"""

import csv
import json
import random
import re
import sys
from pathlib import Path
from collections import defaultdict

# Add paths
sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

# Paths
CVELIST_DIR = Path(__file__).parent.parent.parent / "cvelistV5" / "cves"
ACADEMIC_CVES_PATH = (
    Path(__file__).parent.parent.parent / "data" / "cve_academic_papers.json"
)
EXISTING_DATASET_PATH = (
    Path(__file__).parent.parent / "data" / "cve_protocol_dataset_paper.csv"
)
OUTPUT_PATH = Path(__file__).parent.parent / "data" / "negative_examples.csv"

# CWE categories for negative sampling (local/non-network vulns)
NEGATIVE_CWES = {
    "CWE-22",  # Path Traversal
    "CWE-269",  # Improper Privilege Management
    "CWE-264",  # Permissions/Privileges
    "CWE-416",  # Use After Free
    "CWE-787",  # Out-of-bounds Write
    "CWE-451",  # UI Misrepresentation
    "CWE-502",  # Deserialization
    "CWE-94",  # Code Injection
    "CWE-427",  # Uncontrolled Search Path
    "CWE-732",  # Incorrect Permission Assignment
    "CWE-276",  # Incorrect Default Permissions
}

# Keywords that suggest network involvement (filter these out)
NETWORK_KEYWORDS = {
    "http",
    "https",
    "ftp",
    "ssh",
    "dns",
    "smtp",
    "pop3",
    "imap",
    "tcp",
    "udp",
    "ssl",
    "tls",
    "icmp",
    "arp",
    "dhcp",
    "snmp",
    "ldap",
    "smb",
    "rdp",
    "telnet",
    "bgp",
    "ntp",
    "sip",
    "mqtt",
    "remote code execution via network",
    "network protocol",
    "web server",
    "web application",
    "api endpoint",
    "rest api",
    "websocket",
    "grpc",
    "rpc",
    "soap",
    "wsdl",
}

# Minimum description length
MIN_DESC_LENGTH = 50


def load_existing_cve_ids() -> set[str]:
    """Load CVE IDs already in the labeled dataset."""
    cve_ids = set()
    if EXISTING_DATASET_PATH.exists():
        with open(EXISTING_DATASET_PATH, encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                cve_ids.add(row["CVE-ID"].strip())
    return cve_ids


def load_academic_cves() -> list[dict]:
    """Load CVEs from academic papers JSON."""
    if not ACADEMIC_CVES_PATH.exists():
        print(f"Warning: Academic CVEs file not found at {ACADEMIC_CVES_PATH}")
        return []

    with open(ACADEMIC_CVES_PATH, encoding="utf-8") as f:
        data = json.load(f)

    # Extract CVE IDs from all sections
    cve_pattern = re.compile(r"CVE-\d{4}-\d+")
    cve_ids = set()

    def extract_cves(obj):
        if isinstance(obj, str):
            cve_ids.update(cve_pattern.findall(obj))
        elif isinstance(obj, dict):
            for v in obj.values():
                extract_cves(v)
        elif isinstance(obj, list):
            for item in obj:
                extract_cves(item)

    extract_cves(data)
    return [{"cve_id": cve_id, "source": "academic"} for cve_id in sorted(cve_ids)]


def has_network_keywords(text: str) -> bool:
    """Check if text contains network-related keywords."""
    text_lower = text.lower()
    for kw in NETWORK_KEYWORDS:
        if kw in text_lower:
            return True
    return False


def extract_cve_data(cve_json: dict) -> dict | None:
    """Extract CVE ID, description, CWE, and metadata from CVE JSON."""
    try:
        cve_id = cve_json.get("cveMetadata", {}).get("cveId", "")
        if not cve_id:
            return None

        # Get publication date
        pub_date = cve_json.get("cveMetadata", {}).get("datePublished", "")
        year = ""
        if pub_date:
            try:
                year = pub_date[:4]
            except:
                pass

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
            cvss = (
                metric.get("cvssV3_1")
                or metric.get("cvssV3_0")
                or metric.get("cvssV2_0")
            )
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


def sample_from_nvd(
    existing_ids: set[str],
    target_cwes: set[str],
    n_samples: int = 150,
    seed: int = 42,
) -> list[dict]:
    """Sample CVEs from NVD with specific CWE categories."""
    random.seed(seed)

    candidates_by_year = defaultdict(list)

    print(f"Scanning CVElist directory: {CVELIST_DIR}")

    if not CVELIST_DIR.exists():
        print(f"Warning: CVElist directory not found at {CVELIST_DIR}")
        return []

    # Walk through all CVE JSON files
    for year_dir in sorted(CVELIST_DIR.iterdir()):
        if not year_dir.is_dir() or not year_dir.name.isdigit():
            continue

        year = year_dir.name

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

                    # Skip if already in dataset
                    if data["cve_id"] in existing_ids:
                        continue

                    # Skip if has network keywords
                    if has_network_keywords(data["description"]):
                        continue

                    # Check if matches target CWE
                    if data["cwe_id"] in target_cwes:
                        candidates_by_year[year].append(data)

                except Exception:
                    continue

    # Stratified sampling by year
    all_candidates = []
    years = sorted(candidates_by_year.keys())

    print("\nCandidates by year:")
    for year in years:
        count = len(candidates_by_year[year])
        print(f"  {year}: {count}")
        all_candidates.extend(candidates_by_year[year])

    print(f"\nTotal candidates: {len(all_candidates)}")

    # Sample proportionally by year
    if len(all_candidates) <= n_samples:
        return all_candidates

    # Stratified sample
    samples = []
    samples_per_year = max(1, n_samples // len(years))

    for year in years:
        year_candidates = candidates_by_year[year]
        random.shuffle(year_candidates)
        samples.extend(year_candidates[:samples_per_year])

    # Fill remainder randomly
    remaining = [c for c in all_candidates if c not in samples]
    random.shuffle(remaining)
    samples.extend(remaining[: n_samples - len(samples)])

    return samples[:n_samples]


def fetch_cve_description(cve_id: str) -> dict | None:
    """Fetch CVE description from CVElist files."""
    # Parse CVE ID to find file
    match = re.match(r"CVE-(\d{4})-(\d+)", cve_id)
    if not match:
        return None

    year = match.group(1)
    num = match.group(2)

    # Determine subdirectory (CVEs are grouped by xxx ranges)
    num_int = int(num)
    subdir = f"{num_int // 1000:02d}xxx" if num_int >= 1000 else "0xxx"

    cve_path = CVELIST_DIR / year / subdir / f"{cve_id}.json"

    if not cve_path.exists():
        # Try alternative paths
        for sub in CVELIST_DIR.glob(f"{year}/*/{cve_id}.json"):
            cve_path = sub
            break

    if not cve_path.exists():
        return None

    try:
        with open(cve_path, encoding="utf-8") as f:
            cve_json = json.load(f)
        return extract_cve_data(cve_json)
    except:
        return None


def main():
    print("=" * 60)
    print("Sampling Negative Examples for ProtoCVE Evaluation")
    print("=" * 60)

    # Load existing CVE IDs
    existing_ids = load_existing_cve_ids()
    print(f"\nExisting labeled CVEs: {len(existing_ids)}")

    # Load academic CVEs
    academic_cves = load_academic_cves()
    print(f"Academic paper CVEs: {len(academic_cves)}")

    # Fetch descriptions for academic CVEs
    academic_samples = []
    for item in academic_cves:
        cve_id = item["cve_id"]
        if cve_id in existing_ids:
            continue

        data = fetch_cve_description(cve_id)
        if data:
            data["source"] = "academic"
            academic_samples.append(data)

    print(f"Academic CVEs with descriptions: {len(academic_samples)}")

    # Sample from NVD with negative CWEs
    nvd_samples = sample_from_nvd(
        existing_ids=existing_ids | {s["cve_id"] for s in academic_samples},
        target_cwes=NEGATIVE_CWES,
        n_samples=150,
    )

    for s in nvd_samples:
        s["source"] = "nvd_negative_cwe"

    print(f"NVD negative CWE samples: {len(nvd_samples)}")

    # Separate academic CVEs (protocol-related, for validation) from NVD negatives
    # Academic CVEs are high-profile protocol vulns - NOT negative examples!
    # They should be used to test recall, not false positive rate

    print(
        "\n--- Note: Academic CVEs are protocol-related (BEAST, Heartbleed, etc.) ---"
    )
    print("--- These are for VALIDATION, not negative examples ---")

    # Define fieldnames for CSV output
    fieldnames = [
        "CVE-ID",
        "Description",
        "CWE-ID",
        "Vendor",
        "Product",
        "Severity",
        "Year",
        "Source",
        "Expected-Relation",
        "LLM-Prediction",
        "Human-Verified",
    ]

    # Write academic CVEs to separate file for validation
    academic_output = OUTPUT_PATH.parent / "academic_validation_cves.csv"
    with open(academic_output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for sample in academic_samples:
            writer.writerow(
                {
                    "CVE-ID": sample["cve_id"],
                    "Description": sample["description"],
                    "CWE-ID": sample.get("cwe_id", ""),
                    "Vendor": sample.get("vendor", ""),
                    "Product": sample.get("product", ""),
                    "Severity": sample.get("severity", ""),
                    "Year": sample.get("year", ""),
                    "Source": sample.get("source", ""),
                    "Expected-Relation": "Unknown",  # Need to classify
                    "LLM-Prediction": "",
                    "Human-Verified": "",
                }
            )
    print(f"Academic validation CVEs written to: {academic_output}")

    # Only NVD samples are true negatives
    all_samples = nvd_samples
    print(f"\nTrue negative examples (NVD): {len(all_samples)}")

    # Write to CSV
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for sample in all_samples:
            writer.writerow(
                {
                    "CVE-ID": sample["cve_id"],
                    "Description": sample["description"],
                    "CWE-ID": sample.get("cwe_id", ""),
                    "Vendor": sample.get("vendor", ""),
                    "Product": sample.get("product", ""),
                    "Severity": sample.get("severity", ""),
                    "Year": sample.get("year", ""),
                    "Source": sample.get("source", ""),
                    "Expected-Relation": "Unrelated",  # Expected label for negatives
                    "LLM-Prediction": "",  # To be filled by LLM
                    "Human-Verified": "",  # To be filled by reviewer
                }
            )

    print(f"\nOutput written to: {OUTPUT_PATH}")
    print(f"Next step: Run LLM pre-labeling on {len(all_samples)} examples")


if __name__ == "__main__":
    main()
