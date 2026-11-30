#!/usr/bin/env python3
"""
Extract truly local-only CVEs from NVD data for Phase 1 negative examples.
These should NOT involve any network protocols.
"""

import json
import re
import csv
from pathlib import Path

NVD_PATH = Path("/Users/yaara.shriki/wiz/cvep/nvd/CVE-all.json")
OUTPUT_PATH = Path(__file__).parent.parent / "data" / "negative_examples_local.csv"

# CWEs that indicate local-only vulnerabilities
LOCAL_CWES = {
    "CWE-269",  # Improper Privilege Management
    "CWE-362",  # Race Condition
    "CWE-367",  # TOCTOU Race Condition
    "CWE-250",  # Execution with Unnecessary Privileges
    "CWE-732",  # Incorrect Permission Assignment
    "CWE-276",  # Incorrect Default Permissions
    "CWE-427",  # Uncontrolled Search Path Element (DLL hijacking)
    "CWE-426",  # Untrusted Search Path
    "CWE-59",  # Improper Link Resolution (symlink attacks)
    "CWE-61",  # UNIX Symbolic Link Following
    "CWE-378",  # Creation of Temporary File With Insecure Permissions
    "CWE-379",  # Creation of Temporary File in Directory with Insecure Permissions
    "CWE-770",  # Allocation of Resources Without Limits (local DoS)
    "CWE-667",  # Improper Locking (local race)
    "CWE-415",  # Double Free (when local-only)
    "CWE-416",  # Use After Free (when local, e.g., kernel)
    "CWE-787",  # Out-of-bounds Write (when local file parsing)
    "CWE-122",  # Heap-based Buffer Overflow (when local)
    "CWE-121",  # Stack-based Buffer Overflow (when local)
}

# Keywords that STRONGLY indicate local-only vulnerabilities
LOCAL_KEYWORDS = [
    r"local\s+attacker",
    r"local\s+user",
    r"local\s+privilege",
    r"local\s+escalation",
    r"privilege\s+escalation.*local",
    r"local.*privilege\s+escalation",
    r"physical\s+access",
    r"physically\s+access",
    r"local\s+code\s+execution",
    r"local\s+denial\s+of\s+service",
    r"local\s+dos",
    r"setuid",
    r"suid",
    r"kernel\s+vulnerability",
    r"kernel\s+bug",
    r"kernel\s+driver",
    r"kernel\s+module",
    r"dll\s+hijacking",
    r"dll\s+preload",
    r"uncontrolled\s+search\s+path",
    r"dylib\s+hijacking",
    r"local\s+buffer\s+overflow",
    r"symlink\s+attack",
    r"symbolic\s+link\s+attack",
    r"symlink\s+following",
    r"toctou",
    r"time-of-check",
    r"insecure\s+permissions",
    r"insecure\s+file\s+permissions",
    r"local\s+information\s+disclosure",
    # Strong local indicators
    r"via\s+local\s+access",
    r"locally\s+authenticated",
    r"authenticated\s+local",
    r"unprivileged\s+local",
    r"low-privileged\s+local",
    r"malicious\s+file",  # local file processing
    r"crafted\s+file",  # local file processing
    r"parsing.*file",  # local file parsing
    r"processing.*file",  # local file processing
    r"open.*malicious.*file",
    r"unquoted\s+service\s+path",
    r"service\s+path",
    r"named\s+pipe",
    r"ioctl",
    r"driver",
    r"system\s+privileges",
    r"nt\s+authority",
    r"root\s+privileges",
    r"root\s+user",
    r"escalate.*system",
    r"escalate.*root",
    r"elevate.*privileges",
]

# Keywords that indicate network/remote - EXCLUDE these
EXCLUDE_KEYWORDS = [
    r"\bhttp\b",
    r"\bhttps\b",
    r"web\s+server",
    r"web\s+application",
    r"web\s+interface",
    r"web\s+api",
    r"\bapi\s+endpoint",
    r"rest\s+api",
    r"soap\s+api",
    r"graphql",
    r"remote\s+attacker",
    r"remote\s+code\s+execution",
    r"remotely\s+exploit",
    r"\brce\b",
    r"unauthenticated\s+remote",
    r"network\s+attacker",
    r"network-based",
    r"across\s+the\s+network",
    r"over\s+the\s+network",
    r"via\s+network",
    r"malicious\s+website",
    r"malicious\s+web\s+page",
    r"malicious\s+page",
    r"visit\s+a\s+malicious",
    r"crafted\s+url",
    r"path\s+traversal.*endpoint",
    r"directory\s+traversal.*server",
    r"sql\s+injection",
    r"ssrf",
    r"csrf",
    r"\bxss\b",
    r"cross-site\s+scripting",
    r"cross\s+site\s+scripting",
    r"server-side",
    r"\bsmtp\b",
    r"\bftp\b",
    r"\bssh\b",
    r"\btelnet\b",
    r"\bdns\b",
    r"\bsnmp\b",
    r"\bmqtt\b",
    r"\bldap\b",
    r"tcp/ip",
    r"\budp\b",
    r"socket",
    r"\bport\s+\d+\b",
    r"listening\s+port",
    r"network\s+service",
    r"network\s+protocol",
    # Browser vulnerabilities can be triggered via web pages
    r"crafted\s+html\s+page",
    r"html\s+page",
    r"malicious\s+extension",
    r"chrome\s+extension",
    r"firefox\s+extension",
    r"browser\s+extension",
    r"install.*extension",
    r"extension.*install",
    r"convinced.*install",
    r"visit.*page",
    # WordPress/CMS typically web
    r"wordpress",
    r"wp-admin",
    r"wordpress\.org",
    r"plugin\s+for\s+wordpress",
    # Network-related
    r"local\s+network\s+segment",
    r"adjacent\s+network",
    r"network\s+traffic",
    r"network\s+position",
    r"privileged\s+network",
    r"local\s+network",
    # More remote indicators
    r"from\s+remote",
    r"remotely",
    r"initiated\s+remotely",
    r"launched\s+remotely",
    r"unauthenticated\s+attacker",
    r"without\s+authentication",
]


def matches_local_keyword(description):
    """Check if description matches local-only keywords."""
    desc_lower = description.lower()
    for pattern in LOCAL_KEYWORDS:
        if re.search(pattern, desc_lower):
            return True
    return False


def matches_exclude_keyword(description):
    """Check if description matches network/remote exclusion keywords."""
    desc_lower = description.lower()
    for pattern in EXCLUDE_KEYWORDS:
        if re.search(pattern, desc_lower):
            return True
    return False


def is_truly_local(cve_item):
    """Determine if a CVE is truly local-only."""
    descriptions = cve_item.get("descriptions", [])
    en_desc = ""
    for d in descriptions:
        if d.get("lang") == "en":
            en_desc = d.get("value", "")
            break

    if not en_desc:
        return False, "", ""

    # Get CWE
    cwe_id = ""
    weaknesses = cve_item.get("weaknesses", [])
    for w in weaknesses:
        for desc in w.get("description", []):
            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                cwe_id = desc.get("value")
                break
        if cwe_id:
            break

    # Must NOT match network/remote keywords
    if matches_exclude_keyword(en_desc):
        return False, "", ""

    # Additional filtering for truly local - exclude WordPress and web-based
    desc_lower = en_desc.lower()
    if (
        "wordpress" in desc_lower
        or "wp-admin" in desc_lower
        or "plugin for wordpress" in desc_lower
    ):
        return False, "", ""
    if "web administration" in desc_lower or "web interface" in desc_lower:
        return False, "", ""
    if "browser" in desc_lower and "extension" in desc_lower:
        return False, "", ""
    # Exclude web servers, URL handling, HTTP-related
    if "jetty" in desc_lower or "tomcat" in desc_lower or "nginx" in desc_lower:
        return False, "", ""
    if "url" in desc_lower and ("http" in desc_lower or "uri" in desc_lower):
        return False, "", ""
    if (
        "openshift" in desc_lower
        or "kubernetes" in desc_lower
        or "container platform" in desc_lower
    ):
        return False, "", ""
    if "mcp" in desc_lower or "api server" in desc_lower:
        return False, "", ""
    # Exclude network daemons and services
    if "dnsmasq" in desc_lower or "dhcp" in desc_lower or "dhcpv6" in desc_lower:
        return False, "", ""
    if "matrix" in desc_lower or "mattermost" in desc_lower or "irc" in desc_lower:
        return False, "", ""
    if "connector" in desc_lower and ("endpoint" in desc_lower or "host" in desc_lower):
        return False, "", ""

    # Must have LOCAL keyword explicitly - we want truly local
    has_local_keyword = matches_local_keyword(en_desc)

    # Strong local CWEs that are almost always local
    STRONG_LOCAL_CWES = {
        "CWE-427",  # DLL hijacking
        "CWE-426",  # Untrusted Search Path
        "CWE-428",  # Unquoted search path
        "CWE-59",  # Symlink attacks
        "CWE-61",  # UNIX Symbolic Link Following
        "CWE-367",  # TOCTOU Race Condition
        "CWE-378",  # Temp file insecure permissions
        "CWE-379",  # Temp file in insecure dir
    }
    has_strong_local_cwe = cwe_id in STRONG_LOCAL_CWES

    # Accept if has local keyword, or has strong local CWE
    if has_local_keyword or has_strong_local_cwe:
        return True, en_desc, cwe_id

    return False, "", ""


def main():
    print("Loading NVD data (streaming)...")

    local_cves = []
    processed = 0

    with open(NVD_PATH, "r") as f:
        data = json.load(f)

    cve_items = data.get("cve_items", [])
    total = len(cve_items)
    print(f"Processing {total} CVE items...")

    for item in cve_items:
        processed += 1
        if processed % 50000 == 0:
            print(
                f"  Processed {processed}/{total} ({100 * processed / total:.1f}%)..."
            )

        is_local, description, cwe_id = is_truly_local(item)
        if is_local:
            local_cves.append(
                {
                    "cve_id": item.get("id"),
                    "description": description,
                    "cwe_id": cwe_id,
                    "expected": "Unrelated",
                }
            )

    print(f"\nFound {len(local_cves)} truly local-only CVEs")

    # Sort by CVE ID (most recent first) and take top 100
    local_cves.sort(key=lambda x: x["cve_id"], reverse=True)

    # Write output
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["CVE-ID", "Description", "CWE-ID", "Expected-Relation"]
        )
        writer.writeheader()
        for cve in local_cves[:100]:  # Top 100
            writer.writerow(
                {
                    "CVE-ID": cve["cve_id"],
                    "Description": cve["description"],
                    "CWE-ID": cve["cwe_id"],
                    "Expected-Relation": cve["expected"],
                }
            )

    print(f"Wrote {min(len(local_cves), 100)} CVEs to {OUTPUT_PATH}")

    # Show some examples
    print("\nSample local-only CVEs:")
    for cve in local_cves[:5]:
        print(f"  {cve['cve_id']} ({cve['cwe_id']}): {cve['description'][:150]}...")


if __name__ == "__main__":
    main()
