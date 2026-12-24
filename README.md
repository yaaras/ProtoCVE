# ProtoCVE

**Protocol CVE enrichment for network reachability-based prioritization.**

## What is ProtoCVE?

CVE records lack structured protocol metadata: they don't specify which network protocols an exploit requires or whether the vulnerability stems from a protocol design flaw or an implementation bug. ProtoCVE addresses this gap by automatically extracting protocol context from CVE descriptions using LLM-based inference.

### Why does this matter?

- **Network-based prioritization**: If a vulnerability requires HTTP/2 but your firewall blocks it, the practical risk is reduced. ProtoCVE enables filtering CVEs by protocol exposure.
- **Distinguish protocol vs. application flaws**: A vulnerability that is *Directly-Related* to DNS (e.g., parser bug) differs from one that merely *uses* DNS as transport (e.g., C2 channel). ProtoCVE classifies this relationship.
- **Identify specification-level flaws**: Logic flaws in the protocol specification affect *all* compliant implementations, not just one vendor. ProtoCVE distinguishes these from implementation bugs.

### Protocol Vector

ProtoCVE outputs a compact **Protocol Vector** for each CVE, inspired by CVSS notation:

```
PV:1.0/DNS:DR.LG      # DNS, Directly-Related, Logic flaw
PV:1.0/HTTP:DP.IM     # HTTP, Dependent-Related, Implementation flaw
```

## Pipeline Overview

**Pass 1: Protocol Detection**
- Identifies network protocols relevant to each CVE
- Zero-shot LLM prompting — no target protocol required
- Output: List of detected protocols per CVE

**Pass 2: Classification**  
- Classifies each (CVE, protocol) pair
- Relationship: Directly-Related, Dependent-Related, or Unrelated
- Origin: Implementation or Logic flaw

**Protocol Vector Output**
- Compact format: `PV:1.0/HTTP:DR.IM/TLS:DP.IM`
- Human-readable: `HTTP (Implementation, Directly-Related) | TLS (Implementation, Dependent-Related)`

## Quick Start

```bash
# Clone and install
git clone https://github.com/yaaras/ProtoCVE.git
cd ProtoCVE
uv sync

# Set API key
export OPENAI_API_KEY="your-key-here"

# Classify a single CVE
uv run run.py classify --cve "CVE-2023-44487" \
    --description "The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly"

# Evaluate on annotated dataset using paper's best configuration
uv run run.py evaluate --best-config

# List available configurations
uv run run.py list-configs
```

## Data

### Annotated Dataset

`data/cve_protocol_dataset_paper.csv` contains 373 expert-labeled CVEs across 11 protocols:

| Column | Description |
|--------|-------------|
| cve_id | CVE identifier |
| description | CVE description |
| vendor | Affected vendor (from CPE) |
| product | Affected product (from CPE) |
| protocol | Ground-truth protocol |
| relationship | Directly-Related / Dependent-Related / Unrelated |
| origin | Implementation / Logic |

### Full CVE Corpus

To run on the complete CVE corpus, download CVEList v5 from GitHub:

```bash
git clone https://github.com/CVEProject/cvelistV5.git
```

The corpus contains ~328K CVE records in JSON format.

## Installation

```bash
cd ProtoCVE

# Install core dependencies
uv sync

# Include baseline methods (for comparison experiments)
uv sync --extra baselines

# Include figure generation
uv sync --extra figures

# Install everything
uv sync --extra all
```

Set `OPENAI_API_KEY` environment variable before running.

## Usage

### CLI Interface (run.py)

The main entry point for ProtoCVE. Uses the paper's best configuration (3-shot CoT with CPE, seed=42) by default.

```bash
# Classify a single CVE
uv run run.py classify --cve "CVE-2023-44487" --description "HTTP/2 Rapid Reset attack"

# Use paper's best configuration explicitly
uv run run.py classify --best-config --cve "CVE-2023-44487" --description "..."

# Include vendor/product from CPE
uv run run.py classify --cve "CVE-2023-44487" --description "..." --vendor "Apache" --product "httpd"

# Evaluate on annotated dataset with paper's best config
uv run run.py evaluate --best-config

# Evaluate with a specific configuration
uv run run.py evaluate --config 3-shot-cot-cpe-diff

# List all available configurations
uv run run.py list-configs
```

### Evaluation Scripts

```bash
# Full evaluation with Pass 1 (protocol detection) + Pass 2 (classification)
uv run evaluation/eval_annotated.py --model gpt-4o-mini

# Run all configurations (vary shots, CoT, cross-protocol)
uv run evaluation/run_all_configs.py

# Leave-one-protocol-out evaluation (generalization test)
uv run evaluation/eval_leave_one_out.py

# 4-protocol generalization test
uv run evaluation/eval_4proto_generalization.py
```

Scripts behind the numbers in the NOMS 2027 version of the paper (255-CVE eval set = 373 labeled minus the few-shot pool):

```bash
uv run evaluation/phase1_model_comparison.py   # Phase 1 P/R/F1 per model
uv run evaluation/phase1_lopo.py               # held-out-protocol recall
uv run evaluation/phase2_all_configs.py        # all 34 Phase-2 configurations (resumable)
uv run evaluation/phase2_paper_rederive.py     # per-class, n=373, GPT-4o, one-phase vs two-phase
uv run evaluation/cross_family_comparison.py   # Claude and Gemini via Vertex AI (needs ANTHROPIC_VERTEX_PROJECT_ID + gcloud ADC)
uv run analysis/eval_famous_2025_2026.py       # post-cutoff 2025/2026 CVEs (data/famous_2025_2026_cves.csv)
```

### Shodan Reachability Experiment

See [`shodan/README.md`](shodan/README.md).

### Dashboard

Live at https://yaaras.github.io/ProtoCVE/ (GitHub Pages, `docs/`): CVE Explorer, Statistics (with filters), Protocols
(index and one page per protocol), and Exposure (Shodan).
Rebuild the data after a corpus run:

```bash
python scripts/filter_pass2_for_dashboard.py --run output/nvd20261121 --out /tmp/pass2_dashboard.csv
python scripts/generate_dashboard_json.py --pass1 output/nvd20261121/pass1/pass1_results.csv \
    --pass2 /tmp/pass2_dashboard.csv --input output/input_nvd20261121/all_cves.csv \
    --output /tmp/classifications.json --yearly --docs-dir docs --split-reasoning
python scripts/build_dashboard_shodan.py      # docs/shodan.json from shodan/
python scripts/build_dashboard_protocols.py   # docs/protocols.json (protocol pages; run after the two steps above)
```

Protocol names on the dashboard follow the paper's normalisation (SSL/TLS counted as TLS, version suffixes and aliases folded,
one entry per CVE and protocol), except that HTTP/2 and HTTP/3 stay separate from HTTP.

Explorer and Statistics filters are kept in the URL (e.g. `index.html?proto=DNS&data=shodan&sort=shodan_v:desc`,
`stats.html?proto=DNS&orig=LG`, `protocol.html?p=DNS`), so filtered views can be shared.

### Run on Full Corpus

The corpus pipeline uses `3-shot-cot-cpe-diff` (cross-protocol examples) for better generalization across diverse protocols.

```bash
cd ProtoCVE

# Run full corpus (requires cvelistV5 clone)
PYTHONPATH=src:. python corpus/run_full_corpus.py

# With worker parallelism
PYTHONPATH=src:. python corpus/run_full_corpus.py --workers 10

# Limit for testing
PYTHONPATH=src:. python corpus/run_full_corpus.py --limit 1000
```

Output is saved to `output/` with checkpointing for resume capability.

### Run Individual Passes

```bash
# Pass 1: Protocol Detection only
uv run src/pass1_detect.py --input data/cve_protocol_dataset_paper.csv --model gpt-4o-mini

# Pass 2: Classification only (requires Pass 1 output)
uv run src/pass2_classify.py --input output/pass1/pass1_results.csv --model gpt-4o-mini
```

## Output Format

### Protocol Detection (Pass 1)
| Column | Description |
|--------|-------------|
| cve_id | CVE identifier |
| protocols | JSON array of detected protocols |
| model | Model used |

### Classification (Pass 2)
| Column | Description |
|--------|-------------|
| cve_id | CVE identifier |
| protocol | Protocol being classified |
| relationship | Directly-Related / Dependent-Related / Unrelated |
| origin | Implementation / Logic |

### Protocol Vector
| Column | Description |
|--------|-------------|
| cve_id | CVE identifier |
| protocol_vector | Compact: `PV:1.0/DNS:DR.LG` |
| protocol_vector_human | Human-readable format |

## Protocol Vector Codes

| Code | Meaning |
|------|---------|
| DR | Directly-Related |
| DP | Dependent-Related |
| IM | Implementation flaw |
| LG | Logic (specification) flaw |

## Baselines

The `baselines/` directory contains keyword-based methods for comparison:

| Method | File | Description |
|--------|------|-------------|
| TF-IDF | `tfidf.py` | Term frequency on Wikipedia protocol articles |
| TextRank | `textrank.py` | Graph-based keyword ranking |
| RAKE | `rake_method.py` | Rapid Automatic Keyword Extraction |
| KeyBERT | `keybert_method.py` | Embedding-based keyword selection |
| LLM-KW | `llm.py` | GPT-4o-generated keywords |

Run baseline comparison:
```bash
uv run --extra baselines figures/compare_keyword_methods.py
```

## Cost Estimation

Using GPT-4o-mini at ~$0.0002 per CVE:
- Annotated dataset (373 CVEs): ~$0.07
- Full corpus (~328K CVEs): ~$65
