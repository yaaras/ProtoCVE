# ProtoCVE Evaluation Methodology

This document describes the methodology used to evaluate ProtoCVE on additional test sets beyond the original annotated dataset. This can be incorporated into the paper's methodology or supplementary materials.

## Overview

We extend the ProtoCVE evaluation with three additional test sets:

1. **Negative Examples**: CVEs that should NOT be classified as protocol-related (false positive test)
2. **Recent CVEs (2024-2026)**: CVEs published after the model's training cutoff (timeliness test)
3. **Academic Paper CVEs**: High-profile CVEs from security research papers (recall validation)

## 1. Negative Examples Dataset

### Purpose
Test the system's false positive rate by evaluating CVEs from categories unlikely to involve network protocols.

### Sampling Strategy
We sample CVEs from CWE categories associated with local or non-network vulnerabilities:

| CWE ID | Category | Description |
|--------|----------|-------------|
| CWE-22 | Path Traversal | Local file system access |
| CWE-269 | Improper Privilege Management | Local privilege escalation |
| CWE-264 | Permissions/Privileges | Access control issues |
| CWE-416 | Use After Free | Memory corruption (local) |
| CWE-787 | Out-of-bounds Write | Memory corruption (local) |
| CWE-451 | UI Misrepresentation | User interface issues |
| CWE-502 | Deserialization | Data processing issues |
| CWE-94 | Code Injection | Local code execution |
| CWE-427 | Uncontrolled Search Path | DLL hijacking, etc. |
| CWE-732 | Incorrect Permission Assignment | File permissions |
| CWE-276 | Incorrect Default Permissions | Default configuration |

### Filtering
To avoid contaminating the negative set with network-related CVEs, we exclude descriptions containing network keywords:
- Protocol names: HTTP, HTTPS, FTP, SSH, DNS, SMTP, TCP, UDP, SSL, TLS, etc.
- Network contexts: "web server", "API endpoint", "remote code execution via network"

### Expected Results
- **Target**: <5% of negative examples should have protocols detected
- **Metric**: False Positive Rate = (CVEs with detected protocols) / (Total negative CVEs)

## 2. Recent CVEs Dataset (2024-2026)

### Purpose
Evaluate ProtoCVE's performance on vulnerabilities disclosed after the LLM's training data cutoff, testing generalization to novel CVEs.

### Sampling Strategy
- Stratified random sample from NVD
- 50 CVEs per year from 2024, 2025, 2026
- No CWE filtering (general population sample)

### Evaluation Metrics
- Detection rate by year (should be consistent across years)
- Relation classification accuracy (requires manual verification of subset)
- Protocol distribution comparison to original dataset

## 3. Academic Paper CVEs

### Purpose
Validate recall on well-documented, high-profile vulnerabilities that have been thoroughly analyzed in academic literature.

### Sources
CVEs extracted from papers at USENIX Security, ACM CCS, IEEE S&P, NDSS, and related venues. Examples include:
- BEAST (CVE-2011-3389)
- Heartbleed (CVE-2014-0160)
- POODLE (CVE-2014-3566)
- Shellshock (CVE-2014-6271)
- DROWN (CVE-2016-0800)
- WannaCry/EternalBlue (CVE-2017-0144)
- KRACK (CVE-2017-13077)
- Spectre/Meltdown (CVE-2017-5753, CVE-2017-5754)
- BlueKeep (CVE-2019-0708)
- Log4Shell (CVE-2021-44228)

### Expected Results
- Most academic CVEs should have protocols detected
- Protocol assignments should match known vulnerability characteristics
- Can serve as ground truth for accuracy validation

## LLM Classification Pipeline

### Phase 1: Protocol Detection

**Prompt Design**: Zero-shot with in-context formatting guidance

```
System Prompt:
You are an expert security analyst specializing in network protocols and CVE analysis.

Your task is to identify ALL network protocols that are relevant to a given CVE description.

NETWORK PROTOCOLS include:
- Transport layer: TCP, UDP
- Application layer: HTTP, HTTPS, DNS, DHCP, FTP, SSH, SMTP, POP3, IMAP, SNMP, NTP, SIP, RDP, SMB, LDAP, BGP, MQTT, etc.
- Security protocols: SSL, TLS, IPsec, WPA, WPA2
- Network/Link layer: ICMP, ARP, IPv4, IPv6

IMPORTANT:
- Infer protocols from context (e.g., "web server" implies HTTP, "mail server" implies SMTP)
- Include protocols mentioned explicitly AND those implied by the software type
- If no network protocols are relevant, return an empty list
- Output ONLY valid JSON
```

**User Prompt**:
```
Analyze this CVE and identify all relevant network protocols:

CVE-ID: {cve_id}
Description: {description}

Return a JSON object with this exact format:
{"protocols": ["PROTOCOL1", "PROTOCOL2", ...]}
```

### Phase 2: Relation & Origin Classification

**Prompt Design**: Few-shot chain-of-thought prompting

```
System Prompt:
You are an expert security analyst classifying the relationship between CVEs and network protocols.

For each CVE-protocol pair, determine:

1. RELATIONSHIP (how the CVE relates to the protocol):
   - Directly-Related (DR): The vulnerability is IN the protocol implementation itself
   - Dependent-Related (DP): The vulnerability uses the protocol but isn't in protocol code
   - Unrelated (UN): The protocol is mentioned but vulnerability doesn't involve it

2. ORIGIN (root cause of the flaw):
   - Implementation (IM): Bug in code implementing the protocol/feature
   - Logic (LG): Flaw in protocol specification or design logic

Provide chain-of-thought reasoning before your classification.
```

**User Prompt**:
```
CVE-ID: {cve_id}
Protocol: {protocol}
Description: {description}

Classify this CVE-protocol relationship.

Respond with JSON:
{
  "reasoning": "Step-by-step analysis...",
  "relationship": "Directly-Related" | "Dependent-Related" | "Unrelated",
  "origin": "Implementation" | "Logic"
}
```

### Output Format

Classifications are serialized as Protocol Vectors:
```
PV:1.0/HTTP:DR.IM/TLS:DR.LG
```

Format: `PV:<version>/<PROTOCOL>:<relation>.<origin>[/...]`

## Verification Process

### LLM-Assisted Pre-Labeling
1. Run ProtoCVE pipeline on all test CVEs
2. Generate Protocol Vectors and chain-of-thought reasoning
3. Export results for human review

### Human Verification
1. Domain expert reviews random sample (20-30% of each dataset)
2. Verifies:
   - Detected protocols are correct
   - Relation classification is accurate
   - Origin classification is accurate
3. Disagreements documented and adjudicated

### Metrics Calculated
- **False Positive Rate** (negative examples): % incorrectly assigned protocols
- **Detection Accuracy** (academic CVEs): % correctly detected protocols
- **Classification Accuracy** (all datasets): % correct relation/origin labels
- **Consistency by Year**: Performance variance across CVE publication years

## File Locations

- Sampling scripts: `ProtoCVE/scripts/sample_*.py`
- Classification script: `ProtoCVE/scripts/classify_evaluation_datasets.py`
- Output data: `ProtoCVE/output/evaluation_classification/`
- HTML report: `ProtoCVE/output/evaluation_classification/classification_report.html`
