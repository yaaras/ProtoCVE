"""
Shared utilities for ProtoCVE pipeline.
"""

import json
import csv
import os
from pathlib import Path
from datetime import datetime
from typing import Iterator


def load_checkpoint(checkpoint_path: Path) -> set[str]:
    """Load set of already-processed CVE IDs from checkpoint file."""
    if not checkpoint_path.exists():
        return set()

    processed = set()
    with open(checkpoint_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            processed.add(row.get("cve_id", ""))
    return processed


def append_to_csv(filepath: Path, row: dict, fieldnames: list[str]) -> None:
    """Append a single row to CSV, creating file with header if needed."""
    file_exists = filepath.exists()

    with open(filepath, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)


def iter_cve_files(cve_dir: Path, limit: int | None = None) -> Iterator[Path]:
    """Iterate over CVE JSON files in the cvelistV5 directory."""
    count = 0
    for json_file in sorted(cve_dir.rglob("*.json")):
        if limit and count >= limit:
            break
        yield json_file
        count += 1


def parse_cve_json(json_path: Path) -> dict | None:
    """Parse a CVE JSON file and extract relevant fields."""
    try:
        with open(json_path) as f:
            data = json.load(f)

        if not isinstance(data, dict):
            return None

        cve_id = data.get("cveMetadata", {}).get("cveId", "")
        if not cve_id:
            return None

        cna = data.get("containers", {}).get("cna", {})
        if not cna:
            return None

        # Extract description
        descriptions = cna.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang", "").startswith("en"):
                description = desc.get("value", "")
                break
        if not description and descriptions:
            description = descriptions[0].get("value", "")

        if not description:
            return None

        # Extract vendor/product
        affected = cna.get("affected", [])
        vendor = ""
        product = ""
        if affected:
            vendor = affected[0].get("vendor", "")
            product = affected[0].get("product", "")

        return {
            "cve_id": cve_id,
            "description": description,
            "vendor": vendor,
            "product": product,
        }

    except (json.JSONDecodeError, KeyError, AttributeError):
        return None


def get_timestamp() -> str:
    """Get current timestamp for logging."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(message: str) -> None:
    """Print timestamped log message."""
    print(f"[{get_timestamp()}] {message}")
