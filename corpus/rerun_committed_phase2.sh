#!/usr/bin/env bash
# Sequential re-run of everything that used the KEYTEST Phase-2 prompt (findings.md S40/S41).
# All steps resume from checkpoints, so the script can be re-run after an interruption.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
E=output/v3/evals
echo "== $(date -Is) phase2 evals (34 configs)"
$PY evaluation/phase2_all_configs.py --workers 8 >> $E/phase2_all_committed.log 2>&1
$PY evaluation/phase2_all_configs.py --workers 4 >> $E/phase2_all_committed.log 2>&1   # retry invalid outputs
echo "== $(date -Is) famous 2025/2026"
$PY analysis/eval_famous_2025_2026.py --repeats 3 > $E/famous_committed.log 2>&1
echo "== $(date -Is) academic"
$PY analysis/eval_academic_cves.py > $E/eval_academic_cves.log 2>&1
echo "== $(date -Is) v3 corpus phase 2"
$PY -u corpus/run_full_corpus.py --out-subdir v3 --pass2-only --workers 24 --save-interval 2000 >> output/v3/run_pass2_committed.log 2>&1
echo "== $(date -Is) nvd corpus: seed from v3, phase 2"
$PY corpus/seed_pass2_from_run.py --src-run output/v3 --src-input output/input/all_cves.csv \
    --dst-run output/nvd20261121 --dst-input output/input_nvd20261121/all_cves.csv
$PY -u corpus/run_full_corpus.py --input output/input_nvd20261121/all_cves.csv --out-subdir nvd20261121 \
    --pass2-only --workers 24 --save-interval 2000 >> output/nvd20261121/run_pass2_committed.log 2>&1
echo "== $(date -Is) corpus stats"
$PY corpus/corpus_stats.py --run output/v3 > output/v3/corpus_stats.log 2>&1
$PY corpus/corpus_stats.py --run output/nvd20261121 --input output/input_nvd20261121/all_cves.csv \
    --nvd-index output/input_nvd20261121/nvd_index.csv > output/nvd20261121/corpus_stats.log 2>&1
echo "== $(date -Is) done"
