"""
Data loading, label normalization, and few-shot example sampling.

Loads cve_protocol_dataset.csv, normalizes Relation and Origin labels to 3 classes each,
and provides stratified sampling for few-shot prompt construction.
"""

import csv
import json
import random
from dataclasses import dataclass
from pathlib import Path

RELATION_CLASSES = ("Directly Related", "Dependent", "Unrelated")
ORIGIN_CLASSES = ("Implementation", "Logic", "Unknown")

DATA_PATH = Path(__file__).parent / "cve_protocol_dataset.csv"
EXAMPLES_DIR = Path(__file__).parent / "prompts"

# Canonical protocol name mapping for matching variants.
_PROTOCOL_ALIASES: dict[str, str] = {
    "TLS": "SSL",
    "SSL/TLS": "SSL",
    "TLS/SSL": "SSL",
    "DHCPV6": "DHCP",
    "HTTP/2": "HTTP",
    "HTTP2": "HTTP",
    "HTTP/1.1": "HTTP",
    "ICMPV6": "ICMP",
    "SSHV2": "SSH",
    "SSH-2": "SSH",
    "SSH2": "SSH",
    "DNSSEC": "DNS",
}


def normalize_protocol(name: str) -> str:
    """Map protocol name to its canonical form for comparison."""
    upper = name.strip().upper()
    return _PROTOCOL_ALIASES.get(upper, upper)


@dataclass
class CVERecord:
    cve_id: str
    description: str
    protocol: str
    origin: str
    relation: str
    is_protocol: bool
    cwe_id: str
    severity: str
    raw_origin: str
    raw_relation: str
    vendor: str = ""
    software: str = ""
    reasoning: str = ""


def normalize_relation(raw: str) -> str:
    """Normalize relation labels to 3 classes: Directly Related, Dependent, Unrelated.

    - "Related" -> "Directly Related"
    - Combo values (e.g. "Related, Dependent") -> take first label
    - Empty string stays empty (unlabeled)
    """
    raw = raw.strip()
    if not raw:
        return ""
    first = raw.split(",")[0].strip()
    if first == "Related":
        first = "Directly Related"
    if first in RELATION_CLASSES:
        return first
    return raw


def normalize_origin(raw: str) -> str:
    """Normalize origin labels to 3 classes: Implementation, Logic, Unknown.

    - Combo values (e.g. "Logic, Implementation") -> take first label
    - Empty string stays empty (unlabeled)
    """
    raw = raw.strip()
    if not raw:
        return ""
    first = raw.split(",")[0].strip()
    if first in ORIGIN_CLASSES:
        return first
    return raw


def load_dataset(path: Path = DATA_PATH) -> list[CVERecord]:
    """Load and parse cve_protocol_dataset.csv into CVERecord objects with normalized labels."""
    records = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(
                CVERecord(
                    cve_id=row["CVE-ID"].strip(),
                    description=row["Description"].strip(),
                    protocol=row.get("Protocol", "").strip(),
                    origin=normalize_origin(row.get("Origin", "")),
                    relation=normalize_relation(row.get("Relation", "")),
                    is_protocol=row.get("isProtocol", "").strip().lower() == "true",
                    cwe_id=row.get("CWE-ID", "").strip(),
                    severity=row.get("Severity", "").strip(),
                    raw_origin=row.get("Origin", "").strip(),
                    raw_relation=row.get("Relation", "").strip(),
                    vendor=row.get("Vendor", "").strip(),
                    software=row.get("Software", "").strip(),
                )
            )
    return records


def get_labeled_records(records: list[CVERecord]) -> list[CVERecord]:
    """Filter to records that have protocol, relation, AND origin labels."""
    return [
        r
        for r in records
        if r.protocol and r.relation in RELATION_CLASSES and r.origin in ORIGIN_CLASSES
    ]


def sample_few_shot_examples(
    records: list[CVERecord],
    n_per_class: int,
    seed: int = 42,
    exclude_cve_id: str | None = None,
    protocol: str = "",
    example_source: str = "any",
) -> list[CVERecord]:
    """Sample few-shot examples stratified by relation class.

    Args:
        records: Pool of labeled records to sample from.
        n_per_class: Number of examples per relation class (total = n_per_class * 3).
        seed: Random seed for reproducibility.
        exclude_cve_id: CVE ID to exclude (leave-one-out for evaluation).
        protocol: Protocol of the target CVE (used with example_source).
        example_source: "any" (no filter), "same" (same protocol only),
                        or "diff" (different protocol only).

    Returns:
        List of sampled CVERecords, up to n_per_class per relation class.
    """
    candidates = [r for r in records if r.cve_id != exclude_cve_id]
    if n_per_class <= 0 or not candidates:
        return []

    # Filter by protocol match/mismatch (normalized for variants)
    if example_source == "same" and protocol:
        norm = normalize_protocol(protocol)
        candidates = [r for r in candidates if normalize_protocol(r.protocol) == norm]
    elif example_source == "diff" and protocol:
        norm = normalize_protocol(protocol)
        candidates = [r for r in candidates if normalize_protocol(r.protocol) != norm]

    if not candidates:
        return []

    rng = random.Random(seed)

    # Group by relation class and sample n_per_class from each
    selected: list[CVERecord] = []
    for rel_class in RELATION_CLASSES:
        group = [r for r in candidates if r.relation == rel_class]
        rng.shuffle(group)
        selected.extend(group[:n_per_class])

    return selected


# ---------------------------------------------------------------------------
# JSON few-shot example loading
# ---------------------------------------------------------------------------

# Maps JSON file keys to normalized relation labels
_RELATION_KEY_MAP = {
    "Related": "Directly Related",
    "Directly Related": "Directly Related",
    "Dependent": "Dependent",
    "Unrelated": "Unrelated",
}


def _detect_protocol_from_filename(path: Path) -> str:
    """Extract protocol name from filename like 'dns_examples.json' -> 'DNS'."""
    stem = path.stem.replace("_examples", "")
    return stem.upper()


def _parse_example_entry(
    entry: dict,
    protocol: str,
    relation: str,
) -> CVERecord:
    """Parse a single JSON example entry into a CVERecord with reasoning."""
    # Origin field may be absent (e.g., DNS examples don't have it)
    origin = entry.get("Origin", "Unknown").strip()
    if origin not in ORIGIN_CLASSES:
        origin = "Unknown"

    return CVERecord(
        cve_id=entry["CVE_ID"],
        description=entry["Description"],
        protocol=protocol,
        origin=origin,
        relation=relation,
        is_protocol=True,
        cwe_id="",
        severity="",
        raw_origin=origin,
        raw_relation=relation,
        reasoning=entry.get("Explanation", ""),
    )


def load_few_shot_pool(
    examples_dir: Path = EXAMPLES_DIR,
) -> list[CVERecord]:
    """Load curated few-shot examples from JSON files in the prompts directory.

    Each JSON file contains examples grouped by relation class (Related,
    Dependent, Unrelated) with hand-written reasoning in the Explanation field.

    Returns:
        List of CVERecords with the reasoning field populated.
    """
    pool: list[CVERecord] = []

    for json_path in sorted(examples_dir.glob("*_examples.json")):
        protocol = _detect_protocol_from_filename(json_path)
        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)

        for key, norm_relation in _RELATION_KEY_MAP.items():
            entries = data.get(key, [])
            for entry in entries:
                pool.append(_parse_example_entry(entry, protocol, norm_relation))

    return pool


def get_few_shot_cve_ids(
    examples_dir: Path = EXAMPLES_DIR,
) -> set[str]:
    """Return the set of CVE IDs present in the JSON few-shot example files.

    Used to exclude these from the evaluation set.
    """
    pool = load_few_shot_pool(examples_dir)
    return {r.cve_id for r in pool}
