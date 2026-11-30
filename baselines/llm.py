"""
Method 5: LLM-Based Keyword Extraction

Reference:
  Leverages large language model world knowledge for security keyword generation.
  Inspired by:
  - Fang et al. (USENIX Security 2024), "LLM Agents can Autonomously Exploit
    One-day Vulnerabilities" — demonstrates LLM reasoning about CVE content.
  - Pearce et al. (USENIX Security 2022), "Examining Zero-Shot Vulnerability
    Repair with Large Language Models" — uses LLMs for security-relevant text.
  - Yin et al. (USENIX Security 2024), "Multitask-based Evaluation of
    Open-Source LLM on Software Vulnerability" — evaluates LLM capability
    on CVE-related tasks.

Approach:
  1. Prompt a large language model with protocol context and CVE relevance
     criteria, formulated as a structured extraction task.
  2. The prompt asks the LLM to reason about known vulnerability classes,
     attack vectors, and implementation pitfalls for each protocol.
  3. Parse the structured JSON output and return top-N keywords.
"""

import json
import re

from openai import OpenAI

from corpus import PROTOCOLS

SYSTEM_PROMPT = """\
You are a cybersecurity expert specializing in CVE analysis and network \
protocol vulnerabilities.

Your task is to generate keywords that would be most effective for searching \
CVE databases (NVD, MITRE, OSV) to find vulnerabilities related to ONE \
specific network protocol.

You are generating keywords for one of these protocols: {protocol_list}

CRITICAL RULES:
1. Each keyword MUST be unique to {protocol} — it should NOT also apply to \
any other protocol in the list above. If a keyword could match CVEs for \
multiple protocols, do NOT include it.
2. Prioritize these categories (in order):
   a. Specific implementations/daemons/libraries (e.g. "ProFTPD", "BIND", \
"OpenSSH", "Exim")
   b. Protocol-specific commands/messages/fields (e.g. "EHLO", "PASV", \
"AXFR", "HPACK")
   c. Named attacks unique to this protocol (e.g. "Kaminsky", "POODLE", \
"Heartbleed")
   d. Protocol-specific features with known CVE history (e.g. \
"renegotiation", "zone transfer", "X11 forwarding")
3. Do NOT include ANY of these:
   - The protocol name itself
   - Generic vulnerability types: buffer overflow, remote code execution, \
denial of service, memory corruption, command injection, cache poisoning, \
spoofing, man-in-the-middle, session hijacking, authentication bypass, \
race condition, privilege escalation, format string
   - Generic networking terms: server, client, packet, header, port, \
encryption, authentication, certificate

Output EXACTLY {n} keywords as a JSON array of strings. 1-2 words each."""

USER_PROMPT = """\
Generate {n} CVE-search keywords for the **{protocol}** protocol.

The keyword must ONLY appear in CVEs about {protocol}, not in CVEs about \
any of these other protocols: {other_protocols}

Categories to consider:
1. Software that implements {protocol} and has had CVEs (daemons, libraries)
2. Protocol-specific commands, message types, or fields
3. Named attacks or techniques that ONLY target {protocol}
4. Protocol features or mechanisms unique to {protocol}

Good example for DNS: ["AXFR", "BIND", "Kaminsky", "dnsmasq", "Unbound", \
"NXDOMAIN", "resolver", "rebinding", "TSIG", "wildcard"]
Bad example for DNS: ["cache poisoning", "amplification", "spoofing", \
"buffer overflow"] — these apply to many protocols.
"""


def extract_keywords(
    protocols: list[str] = PROTOCOLS,
    n: int = 10,
) -> dict[str, list[str]]:
    client = OpenAI()
    results = {}

    protocol_list = ", ".join(protocols)

    for proto in protocols:
        other = [p for p in protocols if p != proto]
        other_str = ", ".join(other)

        response = client.chat.completions.create(
            model="gpt-4o",
            max_tokens=512,
            messages=[
                {
                    "role": "system",
                    "content": SYSTEM_PROMPT.format(
                        n=n,
                        protocol=proto,
                        protocol_list=protocol_list,
                    ),
                },
                {
                    "role": "user",
                    "content": USER_PROMPT.format(
                        protocol=proto,
                        n=n,
                        other_protocols=other_str,
                    ),
                },
            ],
        )

        text = response.choices[0].message.content

        try:
            keywords = json.loads(text)
        except json.JSONDecodeError:
            match = re.search(r"\[.*?\]", text, re.DOTALL)
            if match:
                keywords = json.loads(match.group())
            else:
                keywords = []

        results[proto] = keywords[:n]

    return results
