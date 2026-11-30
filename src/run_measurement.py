#!/usr/bin/env python3
"""
Run the full ProtoCVE pipeline.

This script orchestrates:
1. Pass 1: Protocol Detection
2. Pass 2: Classification
3. Analysis and statistics

Usage:
    python run_measurement.py [--limit N] [--model MODEL] [--skip-pass1] [--skip-pass2]
"""

import argparse
import subprocess
import sys
from pathlib import Path


SCRIPTS_DIR = Path(__file__).parent
PROTOCVE_DIR = SCRIPTS_DIR.parent


def run_command(cmd: list[str], description: str) -> bool:
    """Run a command and return success status."""
    print(f"\n{'=' * 60}")
    print(f"Running: {description}")
    print(f"Command: {' '.join(cmd)}")
    print("=" * 60 + "\n")

    result = subprocess.run(cmd, cwd=SCRIPTS_DIR)
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description="Run ProtoCVE pipeline")
    parser.add_argument("--limit", type=int, help="Limit CVEs to process")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model to use")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers")
    parser.add_argument("--skip-pass1", action="store_true", help="Skip Pass 1")
    parser.add_argument("--skip-pass2", action="store_true", help="Skip Pass 2")
    parser.add_argument("--analyze-only", action="store_true", help="Only run analysis")
    parser.add_argument(
        "--output-dir", default=str(PROTOCVE_DIR / "output"), help="Output directory"
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    base_args = [
        "--model",
        args.model,
        "--workers",
        str(args.workers),
        "--output-dir",
        str(output_dir),
    ]
    if args.limit:
        base_args.extend(["--limit", str(args.limit)])

    analyze_script = str(PROTOCVE_DIR / "evaluation" / "analyze_results.py")
    if args.analyze_only:
        run_command(
            [sys.executable, analyze_script, "--output-dir", str(output_dir)],
            "Analysis",
        )
        return

    # Pass 1: Protocol Detection
    if not args.skip_pass1:
        success = run_command(
            [sys.executable, "pass1_detect.py"] + base_args,
            "Pass 1: Protocol Detection",
        )
        if not success:
            print("Pass 1 failed!")
            sys.exit(1)

    # Pass 2: Classification
    if not args.skip_pass2:
        success = run_command(
            [sys.executable, "pass2_classify.py"] + base_args,
            "Pass 2: Protocol Classification",
        )
        if not success:
            print("Pass 2 failed!")
            sys.exit(1)

    # Analysis
    run_command(
        [sys.executable, analyze_script, "--output-dir", str(output_dir)], "Analysis"
    )

    print("\n" + "=" * 60)
    print("PROTOCVE PIPELINE COMPLETE")
    print("=" * 60)
    print(f"\nOutput files in {output_dir}/:")
    print("  pass1_discovery.csv      - Protocol detection results")
    print("  pass2_classification.csv - Classification results")
    print("  protocol_vectors.csv     - Protocol vectors per CVE")
    print("  measurement_stats.json   - Summary statistics")


if __name__ == "__main__":
    main()
