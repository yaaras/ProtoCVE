"""
Prompt templates for CVE-to-protocol classification.

Supports:
  - 6 shot levels: zero-shot through five-shot
  - 4 template types: Regular, CoT, Vendor, and CoT-Vendor
  - Total: 24 prompt configurations

All prompts classify BOTH Relationship and Origin in a single LLM call,
returning structured JSON output.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from data_utils import CVERecord

# ---------------------------------------------------------------------------
# Pass 1: Protocol Detection
# ---------------------------------------------------------------------------

# V1: prompt used for the April 2026 corpus run and the submitted paper.
SYSTEM_PROMPT_DISCOVERY_V1 = """\
You are a cybersecurity expert analyzing CVE descriptions to identify \
network reachability requirements for exploitation.

Identify ALL network protocols that must be reachable for the vulnerability \
to be exploited. Include:

**Transport Layer:** TCP, UDP
**Application Layer:** HTTP, HTTPS, DNS, SSH, FTP, SMTP, POP3, IMAP, \
DHCP, BGP, SSL/TLS, SNMP, RDP, SMB, LDAP, NTP, Telnet, MySQL, PostgreSQL, \
Redis, Memcached, MQTT, SIP, etc.
**Network/Link Layer:** ICMP, ARP, IPv6

Consider:
- Protocols explicitly mentioned
- Protocols implied by software type (e.g., "web application" → HTTP/HTTPS)
- Protocols required as transport (e.g., web app vuln requires HTTP)
- Multiple protocols if applicable (e.g., HTTPS = HTTP + TLS)
- REST/gRPC/HTTP API vulnerabilities (access control, auth bypass, \
broken authorization in API endpoints) → HTTP/HTTPS even if not stated

Examples:
- SQL injection in web app → ["HTTP"] or ["HTTPS", "TLS"]
- DNS server crash → ["DNS", "UDP"]
- SSH buffer overflow → ["SSH", "TCP"]
- TLS certificate validation bug → ["TLS", "TCP"]
- Broken access control in REST API endpoint → ["HTTP"]
- Cross-namespace workflow manipulation via API call → ["HTTP"]

Respond with ONLY a JSON object:
{{"protocols": ["<protocol1>", "<protocol2>", ...]}}

If no network protocol is involved (local-only vulnerability), return: \
{{"protocols": []}}"""


# V2: identical to SYSTEM_PROMPT_DISCOVERY_V1 except for transport-layer handling.
# V1 listed TCP/UDP as candidates and added TCP only in the SSH/TLS examples, so
# gpt-4o-mini emitted TCP for ~98% of SSH/TLS/FTP CVEs but ~37% of HTTP and ~28%
# of DNS CVEs (section8/findings.md S5). V2 excludes carriers unless the bug is
# in the transport/network stack itself.
SYSTEM_PROMPT_DISCOVERY_V2 = """\
You are a cybersecurity expert analyzing CVE descriptions to identify \
network reachability requirements for exploitation.

Identify ALL network protocols that must be reachable for the vulnerability \
to be exploited. Include:

**Application Layer:** HTTP, HTTPS, DNS, SSH, FTP, SMTP, POP3, IMAP, \
DHCP, BGP, SSL/TLS, SNMP, RDP, SMB, LDAP, NTP, Telnet, MySQL, PostgreSQL, \
Redis, Memcached, MQTT, SIP, etc.
**Network/Link Layer:** ICMP, ARP, IPv6

Consider:
- Protocols explicitly mentioned
- Protocols implied by software type (e.g., "web application" → HTTP/HTTPS)
- Protocols required as transport (e.g., web app vuln requires HTTP)
- Multiple protocols if applicable (e.g., HTTPS = HTTP + TLS)
- REST/gRPC/HTTP API vulnerabilities (access control, auth bypass, \
broken authorization in API endpoints) → HTTP/HTTPS even if not stated

Transport layer (TCP, UDP, IP): do NOT list these just because another \
protocol runs over them. List TCP, UDP, IPv4 or IPv6 ONLY when the \
vulnerable code is the transport/network stack itself (e.g., TCP sequence \
prediction, SYN flood, IP fragment reassembly), or when the description \
names only a raw TCP/UDP port or socket and no higher-level protocol.

Examples:
- SQL injection in web app → ["HTTP"] or ["HTTPS", "TLS"]
- DNS server crash → ["DNS"]
- SSH buffer overflow → ["SSH"]
- TLS certificate validation bug → ["TLS"]
- Broken access control in REST API endpoint → ["HTTP"]
- Cross-namespace workflow manipulation via API call → ["HTTP"]
- Kernel crash on crafted TCP SYN packets → ["TCP"]
- Service crash via data sent to UDP port 5000 (no protocol named) → ["UDP"]

Respond with ONLY a JSON object:
{{"protocols": ["<protocol1>", "<protocol2>", ...]}}

If no network protocol is involved (local-only vulnerability), return: \
{{"protocols": []}}"""


# V3 = V2 + guard against V2's over-correction to [] (section8/findings.md S14):
# product-implied protocols must be named, and TCP/UDP is the explicit fallback
# for remotely reachable bugs with no identifiable application protocol.
SYSTEM_PROMPT_DISCOVERY_V3 = SYSTEM_PROMPT_DISCOVERY_V2.replace(
    """- Service crash via data sent to UDP port 5000 (no protocol named) → ["UDP"]
""",
    """- Service crash via data sent to UDP port 5000 (no protocol named) → ["UDP"]
- Authenticated SQL query bug in PostgreSQL server → ["PostgreSQL"]
- Kerberos KDC crash via crafted TGS-REQ → ["Kerberos"]

Do NOT return an empty list for a vulnerability that a remote or adjacent \
attacker exploits over the network (including man-in-the-middle and \
cleartext-transmission issues). First name the application protocol the \
affected product speaks, even if the description does not spell it out \
(e.g., database server → its wire protocol, KDC → Kerberos, portmapper → RPC, \
VoIP/Lync/Skype → SIP). Only if no application protocol can be identified, \
return ["TCP"] or ["UDP"] (use ["TCP"] when unsure which).
""")
assert SYSTEM_PROMPT_DISCOVERY_V3 != SYSTEM_PROMPT_DISCOVERY_V2

# V4 = V3 with the closing instruction narrowed: in V3 the final "no network
# protocol -> []" line still won over the remote-attacker rule for ~12% of
# transport-only CVEs (section8/findings.md S15).
SYSTEM_PROMPT_DISCOVERY_V4 = SYSTEM_PROMPT_DISCOVERY_V3.replace(
    """If no network protocol is involved (local-only vulnerability), return: \
{{"protocols": []}}""",
    """Return {{"protocols": []}} ONLY for local-only vulnerabilities: the \
attacker needs a local account, local file, local process, or physical \
access. Any "remote attacker", "unauthenticated remote", "via the network" \
or crafted packet/request wording means the list must NOT be empty.""")
assert SYSTEM_PROMPT_DISCOVERY_V4 != SYSTEM_PROMPT_DISCOVERY_V3

# V5 = V3 + wireless link-layer candidates. V1 and V3 both returned [] for most
# Wi-Fi/WPA/Bluetooth CVEs (V3 also lost KRACK); findings.md S22.
SYSTEM_PROMPT_DISCOVERY_V5 = SYSTEM_PROMPT_DISCOVERY_V3.replace(
    "**Network/Link Layer:** ICMP, ARP, IPv6",
    "**Network/Link Layer:** ICMP, ARP, IPv6\n"
    "**Wireless/Link Layer:** 802.11, WPA2, WPA3, Bluetooth, Zigbee")
assert SYSTEM_PROMPT_DISCOVERY_V5 != SYSTEM_PROMPT_DISCOVERY_V3

# Default Phase-1 prompt (2026-11-21): V5. Every caller imports SYSTEM_PROMPT_DISCOVERY.
# A/B evidence: output/tcp_prompt_ab/, section8/findings.md S14-S16, S22.
SYSTEM_PROMPT_DISCOVERY = SYSTEM_PROMPT_DISCOVERY_V5


USER_PROMPT_DISCOVERY = """\
CVE-ID: {cve_id}
Description: {description}"""


# ---------------------------------------------------------------------------
# Pass 2: Classification (System prompts)
# ---------------------------------------------------------------------------

SYSTEM_PROMPT_REGULAR = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software where the SPECIFIC PROTOCOL BEING \
CLASSIFIED is the attack vector. The vulnerability is in application logic \
(not protocol handling), but exploitation requires THIS protocol. \
Example: For HTTP — SQL injection, XSS, or command injection in a web app \
are Dependent on HTTP because HTTP carries the attack payload.
- Unrelated: The protocol appears in the CVE description but is NOT the \
attack vector for THIS vulnerability. Common cases: (1) Protocol is in \
product name only (e.g., "SMTP Mailer plugin" XSS — the XSS is via HTTP, \
not SMTP), (2) Protocol is mentioned as context (e.g., "BGP management \
tool" has web UI XSS — unrelated to BGP), (3) Protocol is one of many \
listed features.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding error where the \
developer attempted to implement a requirement but did so incorrectly — \
buffer overflow, integer overflow, use-after-free, memory safety issues, \
or a flawed attempt to implement a correctly-specified algorithm (e.g., \
an off-by-one in a parser, an incorrect bounds check, a size miscalculation).
- Logic: The vulnerability stems from a security design or specification \
flaw where the software NEVER ATTEMPTS to enforce a required security \
property. This includes: (1) Protocol design flaws (downgrade attacks, \
missing port randomization, weak authentication design); \
(2) Cryptographic specification violations — when code completely omits \
a property mandated by the algorithm/RFC, such as never incrementing a \
GCM nonce (violates the unique-nonce requirement), never verifying an \
AEAD authentication tag (violates the AEAD contract), or never validating \
required signature parameters (e.g., rejecting r=0 or s=0); \
(3) Authorization or access-control design flaws where the security model \
is logically incorrect — wrong field validated, confused deputy, token \
checked for existence but not purpose, missing ownership check. \
KEY TEST: if the specification REQUIRES property X and the code never \
attempts to enforce X → Logic. If the code attempts X but implements \
it incorrectly → Implementation.

Respond with ONLY a JSON object:
{{"relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""


SYSTEM_PROMPT_COT = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability. Think step by step.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software where the SPECIFIC PROTOCOL BEING \
CLASSIFIED is the attack vector. The vulnerability is in application logic \
(not protocol handling), but exploitation requires THIS protocol. \
Example: For HTTP — SQL injection, XSS, or command injection in a web app \
are Dependent on HTTP because HTTP carries the attack payload.
- Unrelated: The protocol appears in the CVE description but is NOT the \
attack vector for THIS vulnerability. Common cases: (1) Protocol is in \
product name only (e.g., "SMTP Mailer plugin" XSS — the XSS is via HTTP, \
not SMTP), (2) Protocol is mentioned as context (e.g., "BGP management \
tool" has web UI XSS — unrelated to BGP), (3) Protocol is one of many \
listed features.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding error where the \
developer attempted to implement a requirement but did so incorrectly — \
buffer overflow, integer overflow, use-after-free, memory safety issues, \
or a flawed attempt to implement a correctly-specified algorithm (e.g., \
an off-by-one in a parser, an incorrect bounds check, a size miscalculation).
- Logic: The vulnerability stems from a security design or specification \
flaw where the software NEVER ATTEMPTS to enforce a required security \
property. This includes: (1) Protocol design flaws (downgrade attacks, \
missing port randomization, weak authentication design); \
(2) Cryptographic specification violations — when code completely omits \
a property mandated by the algorithm/RFC, such as never incrementing a \
GCM nonce (violates the unique-nonce requirement), never verifying an \
AEAD authentication tag (violates the AEAD contract), or never validating \
required signature parameters (e.g., rejecting r=0 or s=0); \
(3) Authorization or access-control design flaws where the security model \
is logically incorrect — wrong field validated, confused deputy, token \
checked for existence but not purpose, missing ownership check. \
KEY TEST: if the specification REQUIRES property X and the code never \
attempts to enforce X → Logic. If the code attempts X but implements \
it incorrectly → Implementation.
First, provide your reasoning in a "reasoning" field, then give your \
classification. Respond with ONLY a JSON object:
{{"reasoning": "<your step-by-step analysis>", "relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""


SYSTEM_PROMPT_VENDOR = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability. You will be \
provided with the affected vendor and product/software when available — \
use this information to better assess whether the vulnerability is in \
the protocol itself or in a specific vendor's implementation.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software where the SPECIFIC PROTOCOL BEING \
CLASSIFIED is the attack vector. The vulnerability is in application logic \
(not protocol handling), but exploitation requires THIS protocol. \
Example: For HTTP — SQL injection, XSS, or command injection in a web app \
are Dependent on HTTP because HTTP carries the attack payload.
- Unrelated: The protocol appears in the CVE description but is NOT the \
attack vector for THIS vulnerability. Common cases: (1) Protocol is in \
product name only (e.g., "SMTP Mailer plugin" XSS — the XSS is via HTTP, \
not SMTP), (2) Protocol is mentioned as context (e.g., "BGP management \
tool" has web UI XSS — unrelated to BGP), (3) Protocol is one of many \
listed features.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding error where the \
developer attempted to implement a requirement but did so incorrectly — \
buffer overflow, integer overflow, use-after-free, memory safety issues, \
or a flawed attempt to implement a correctly-specified algorithm (e.g., \
an off-by-one in a parser, an incorrect bounds check, a size miscalculation).
- Logic: The vulnerability stems from a security design or specification \
flaw where the software NEVER ATTEMPTS to enforce a required security \
property. This includes: (1) Protocol design flaws (downgrade attacks, \
missing port randomization, weak authentication design); \
(2) Cryptographic specification violations — when code completely omits \
a property mandated by the algorithm/RFC, such as never incrementing a \
GCM nonce (violates the unique-nonce requirement), never verifying an \
AEAD authentication tag (violates the AEAD contract), or never validating \
required signature parameters (e.g., rejecting r=0 or s=0); \
(3) Authorization or access-control design flaws where the security model \
is logically incorrect — wrong field validated, confused deputy, token \
checked for existence but not purpose, missing ownership check. \
KEY TEST: if the specification REQUIRES property X and the code never \
attempts to enforce X → Logic. If the code attempts X but implements \
it incorrectly → Implementation.

Respond with ONLY a JSON object:
{{"relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""


SYSTEM_PROMPT_COT_VENDOR = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability. You will be \
provided with the affected vendor and product/software when available — \
use this information to better assess whether the vulnerability is in \
the protocol itself or in a specific vendor's implementation. Think step \
by step.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software where the SPECIFIC PROTOCOL BEING \
CLASSIFIED is the attack vector. The vulnerability is in application logic \
(not protocol handling), but exploitation requires THIS protocol. \
Example: For HTTP — SQL injection, XSS, or command injection in a web app \
are Dependent on HTTP because HTTP carries the attack payload.
- Unrelated: The protocol appears in the CVE description but is NOT the \
attack vector for THIS vulnerability. Common cases: (1) Protocol is in \
product name only (e.g., "SMTP Mailer plugin" XSS — the XSS is via HTTP, \
not SMTP), (2) Protocol is mentioned as context (e.g., "BGP management \
tool" has web UI XSS — unrelated to BGP), (3) Protocol is one of many \
listed features.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding error where the \
developer attempted to implement a requirement but did so incorrectly — \
buffer overflow, integer overflow, use-after-free, memory safety issues, \
or a flawed attempt to implement a correctly-specified algorithm (e.g., \
an off-by-one in a parser, an incorrect bounds check, a size miscalculation).
- Logic: The vulnerability stems from a security design or specification \
flaw where the software NEVER ATTEMPTS to enforce a required security \
property. This includes: (1) Protocol design flaws (downgrade attacks, \
missing port randomization, weak authentication design); \
(2) Cryptographic specification violations — when code completely omits \
a property mandated by the algorithm/RFC, such as never incrementing a \
GCM nonce (violates the unique-nonce requirement), never verifying an \
AEAD authentication tag (violates the AEAD contract), or never validating \
required signature parameters (e.g., rejecting r=0 or s=0); \
(3) Authorization or access-control design flaws where the security model \
is logically incorrect — wrong field validated, confused deputy, token \
checked for existence but not purpose, missing ownership check. \
KEY TEST: if the specification REQUIRES property X and the code never \
attempts to enforce X → Logic. If the code attempts X but implements \
it incorrectly → Implementation.
First, provide your reasoning in a "reasoning" field, then give your \
classification. Respond with ONLY a JSON object:
{{"reasoning": "<your step-by-step analysis>", "relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""

# ---------------------------------------------------------------------------
# User prompt templates
# ---------------------------------------------------------------------------

USER_PROMPT_TEMPLATE = """\
Classify the following CVE for the protocol **{protocol}**.

CVE-ID: {cve_id}
Description: {description}"""


USER_PROMPT_VENDOR_TEMPLATE = """\
Classify the following CVE for the protocol **{protocol}**.

CVE-ID: {cve_id}
Vendor: {vendor}
Product: {software}
Description: {description}"""

# ---------------------------------------------------------------------------
# Few-shot example formatting
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# Phase 2 prompt selection (2026-11-22)
# The definitions above add an origin "KEY TEST" (Logic = code NEVER ATTEMPTS a required property),
# written after the April 2026 corpus run. On the 255-CVE eval set it lowers origin accuracy
# (80.8% -> 76.5% same-protocol, 73.3% -> 64.7% cross-protocol; analysis/origin_prompt_ab.py,
# section8/findings.md S40), so they are kept as *_KEYTEST and the committed (April) prompts below are active.
# ---------------------------------------------------------------------------
SYSTEM_PROMPT_REGULAR_KEYTEST = SYSTEM_PROMPT_REGULAR
SYSTEM_PROMPT_COT_KEYTEST = SYSTEM_PROMPT_COT
SYSTEM_PROMPT_VENDOR_KEYTEST = SYSTEM_PROMPT_VENDOR
SYSTEM_PROMPT_COT_VENDOR_KEYTEST = SYSTEM_PROMPT_COT_VENDOR

# Committed versions (git HEAD b1d432c), verbatim:
SYSTEM_PROMPT_REGULAR = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software that uses the protocol as a \
transport or auxiliary mechanism, but the vulnerability is in the \
application logic, not in the protocol handling code itself.
- Unrelated: The protocol is mentioned only incidentally (in product \
description, as context, or as a transport) but the vulnerability has \
no connection to the protocol's handling or usage.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding/implementation \
error (buffer overflow, memory safety, input validation, etc.).
- Logic: The vulnerability stems from a design or logical flaw in the \
protocol specification, algorithm, or security architecture (e.g., \
missing port randomization, weak authentication design, protocol \
downgrade attacks).

Respond with ONLY a JSON object:
{{"relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""
SYSTEM_PROMPT_COT = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability. Think step by step.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software that uses the protocol as a \
transport or auxiliary mechanism, but the vulnerability is in the \
application logic, not in the protocol handling code itself.
- Unrelated: The protocol is mentioned only incidentally (in product \
description, as context, or as a transport) but the vulnerability has \
no connection to the protocol's handling or usage.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding/implementation \
error (buffer overflow, memory safety, input validation, etc.).
- Logic: The vulnerability stems from a design or logical flaw in the \
protocol specification, algorithm, or security architecture (e.g., \
missing port randomization, weak authentication design, protocol \
downgrade attacks).
First, provide your reasoning in a "reasoning" field, then give your \
classification. Respond with ONLY a JSON object:
{{"reasoning": "<your step-by-step analysis>", "relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""
SYSTEM_PROMPT_VENDOR = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability. You will be \
provided with the affected vendor and product/software when available — \
use this information to better assess whether the vulnerability is in \
the protocol itself or in a specific vendor's implementation.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software that uses the protocol as a \
transport or auxiliary mechanism, but the vulnerability is in the \
application logic, not in the protocol handling code itself.
- Unrelated: The protocol is mentioned only incidentally (in product \
description, as context, or as a transport) but the vulnerability has \
no connection to the protocol's handling or usage.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding/implementation \
error (buffer overflow, memory safety, input validation, etc.).
- Logic: The vulnerability stems from a design or logical flaw in the \
protocol specification, algorithm, or security architecture (e.g., \
missing port randomization, weak authentication design, protocol \
downgrade attacks).

Respond with ONLY a JSON object:
{{"relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""
SYSTEM_PROMPT_COT_VENDOR = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerability classification.

Your task is to classify a CVE's relationship to a given network protocol \
and determine the vulnerability's origin. You must also identify ALL \
network protocols that are relevant to the vulnerability. You will be \
provided with the affected vendor and product/software when available — \
use this information to better assess whether the vulnerability is in \
the protocol itself or in a specific vendor's implementation. Think step \
by step.

**Relationship Classes:**
- Directly Related: The CVE affects code that directly implements, parses, \
or handles the protocol — including bugs in protocol parsers, message \
handlers, state machines, or protocol-specific logic in any software. \
This includes vulnerabilities in protocol servers/clients (e.g., a DNS \
server crashing on malformed queries, an SSH implementation with a \
buffer overflow in packet handling).
- Dependent: The CVE affects software that uses the protocol as a \
transport or auxiliary mechanism, but the vulnerability is in the \
application logic, not in the protocol handling code itself.
- Unrelated: The protocol is mentioned only incidentally (in product \
description, as context, or as a transport) but the vulnerability has \
no connection to the protocol's handling or usage.

**Origin Classes:**
- Implementation: The vulnerability stems from a coding/implementation \
error (buffer overflow, memory safety, input validation, etc.).
- Logic: The vulnerability stems from a design or logical flaw in the \
protocol specification, algorithm, or security architecture (e.g., \
missing port randomization, weak authentication design, protocol \
downgrade attacks).
First, provide your reasoning in a "reasoning" field, then give your \
classification. Respond with ONLY a JSON object:
{{"reasoning": "<your step-by-step analysis>", "relationship": "<Directly Related|Dependent|Unrelated>", "protocols": ["<protocol1>", "<protocol2>", ...], "origin": "<Implementation|Logic>"}}"""


def format_few_shot_example(
    record: CVERecord,
    include_reasoning: bool = False,
    include_cpe: bool = False,
) -> tuple[str, str]:
    """Format a single CVERecord as a few-shot (user, assistant) message pair.

    For CoT prompts (include_reasoning=True), includes a synthetic
    reasoning string derived from the record's labels.
    For vendor prompts (include_cpe=True), includes vendor/product info.
    """
    if include_cpe:
        user_part = USER_PROMPT_VENDOR_TEMPLATE.format(
            protocol=record.protocol,
            cve_id=record.cve_id,
            vendor=record.vendor or "Unknown",
            software=record.software or "Unknown",
            description=record.description,
        )
    else:
        user_part = USER_PROMPT_TEMPLATE.format(
            protocol=record.protocol,
            cve_id=record.cve_id,
            description=record.description,
        )

    # Normalize "Related" to "Directly Related" for consistency
    relation = (
        "Directly Related"
        if record.relation in ("Related", "Directly Related")
        else record.relation
    )

    if include_reasoning:
        reasoning = (
            record.reasoning
            if record.reasoning
            else _generate_example_reasoning(record)
        )
        assistant_part = (
            '{"reasoning": "' + reasoning + '", '
            '"relationship": "' + relation + '", '
            '"protocols": ["' + record.protocol + '"], '
            '"origin": "' + record.origin + '"}'
        )
    else:
        assistant_part = (
            '{"relationship": "' + relation + '", '
            '"protocols": ["' + record.protocol + '"], '
            '"origin": "' + record.origin + '"}'
        )

    return user_part, assistant_part


def _generate_example_reasoning(record: CVERecord) -> str:
    """Generate synthetic reasoning text for a CoT few-shot example."""
    parts = []

    parts.append(f"The CVE description mentions {record.protocol}.")

    if record.relation in ("Related", "Directly Related"):
        parts.append(
            f"The vulnerability directly involves the {record.protocol} "
            f"protocol's operation or implementation, making it Directly Related."
        )
    elif record.relation == "Dependent":
        parts.append(
            f"The vulnerability is in application logic, not protocol handling, "
            f"but exploitation requires {record.protocol} as the attack vector, "
            f"making it Dependent."
        )

    if record.origin == "Implementation":
        parts.append(
            "The root cause is a coding or implementation error "
            "(e.g., buffer overflow, improper validation), so the origin "
            "is Implementation."
        )
    elif record.origin == "Logic":
        parts.append(
            "The root cause is a design or logical flaw in the protocol "
            "or algorithm, so the origin is Logic."
        )

    return " ".join(parts)


# ---------------------------------------------------------------------------
# Message builder
# ---------------------------------------------------------------------------


def build_messages(
    cve_id: str,
    description: str,
    protocol: str,
    use_cot: bool,
    few_shot_examples: list[CVERecord] | None = None,
    include_cpe: bool = False,
    vendor: str = "",
    software: str = "",
) -> list[dict[str, str]]:
    """Build the complete message list for an OpenAI API call.

    Args:
        use_cot: If True, use Chain-of-Thought system prompt.
        few_shot_examples: Pre-sampled examples (all will be included).
        include_cpe: If True, use vendor-specific system and user prompts.
        vendor: Vendor name for the CVE being classified.
        software: Software/product name for the CVE being classified.

    Returns:
        List of message dicts with "role" and "content" keys.
    """
    if include_cpe and use_cot:
        system_prompt = SYSTEM_PROMPT_COT_VENDOR
    elif include_cpe:
        system_prompt = SYSTEM_PROMPT_VENDOR
    elif use_cot:
        system_prompt = SYSTEM_PROMPT_COT
    else:
        system_prompt = SYSTEM_PROMPT_REGULAR

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_prompt},
    ]

    # Add few-shot examples as alternating user/assistant turns
    if few_shot_examples:
        for example in few_shot_examples:
            user_part, assistant_part = format_few_shot_example(
                example,
                include_reasoning=use_cot,
                include_cpe=include_cpe,
            )
            messages.append({"role": "user", "content": user_part})
            messages.append({"role": "assistant", "content": assistant_part})

    # Add the actual query
    if include_cpe:
        user_message = USER_PROMPT_VENDOR_TEMPLATE.format(
            protocol=protocol,
            cve_id=cve_id,
            vendor=vendor or "Unknown",
            software=software or "Unknown",
            description=description,
        )
    else:
        user_message = USER_PROMPT_TEMPLATE.format(
            protocol=protocol,
            cve_id=cve_id,
            description=description,
        )
    messages.append({"role": "user", "content": user_message})

    return messages
