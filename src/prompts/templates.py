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

SYSTEM_PROMPT_DISCOVERY = """\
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

Examples:
- SQL injection in web app → ["HTTP"] or ["HTTPS", "TLS"]
- DNS server crash → ["DNS", "UDP"]
- SSH buffer overflow → ["SSH", "TCP"]
- TLS certificate validation bug → ["TLS", "TCP"]

Respond with ONLY a JSON object:
{{"protocols": ["<protocol1>", "<protocol2>", ...]}}

If no network protocol is involved (local-only vulnerability), return: \
{{"protocols": []}}"""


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
    relation = "Directly Related" if record.relation in ("Related", "Directly Related") else record.relation

    if include_reasoning:
        reasoning = record.reasoning if record.reasoning else _generate_example_reasoning(record)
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
            f"The vulnerability is in software that uses {record.protocol} "
            f"but is not a flaw in the protocol itself, making it Dependent."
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
