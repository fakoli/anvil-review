---
name: anvil-review-model-comparison
description: Run repeatable multi-model code-review bakeoffs and deterministic validation gates with anvil-review compare and validate. Use when comparing models, serving endpoints, harnesses, or reasoning efforts for code review quality, precision, recall, latency, or timeout reliability.
---

# Anvil Review Model Comparison & Validation

Use this workflow to compare candidate models/harnesses against an established baseline and validate `anvil-review` corpora, receipts, comparisons, and Case Files deterministically.

## 1. Pre-Flight Check

1. Inspect installed CLIs and confinement modes:
   ```bash
   PYTHONPATH=src python3 -m anvil_review harnesses --json
   ```
2. Validate the frozen corpus (if evaluating a corpus) and current baseline receipt before spending tokens:
   ```bash
   PYTHONPATH=src python3 -m anvil_review validate --manifest benchmarks/corpus.json --check-repos --json
   ```
3. Never leave model selection implicit: every non-`mock` candidate must pin an explicit model (`model=...` or `stage_model=...`).

## 2. Choose Comparison Mode

- **Single-diff smoke comparison (`--repo` + `--base`):** Fast reality check on one concrete PR before running a full corpus. Surfaces timeout/degradation rates, parse modes (`json` vs `fenced_json`), per-stage wall latency, and location-clustered finding overlap.
- **Frozen corpus bakeoff (`--manifest` + `--matrix`):** Required before promoting a challenger model over a baseline. Measures `precision_pct`, `strict_precision_pct`, `recall_pct`, `f1_pct`, `clean_pr_fpr_pct`, `p50_latency_s`, `p95_latency_s`, and degraded/failed counts against balanced defect + clean controls.

## 3. Configure Candidates Safely

- **Cloud baselines / challengers:** Parallel Stage 2 execution (`max_workers=4`, `timeout=600`) keeps `standard` runs under target latency.
- **Local inference endpoints (for example `pi` / `anvil/llm.primary`):** Confirm the target model's intended reasoning effort (for example `effort=max` when evaluating maximum reasoning quality on local `deepseek-4.1` routes) and **always serialize Stage 2 workers (`max_workers=1`, `timeout=900`–`1200`)** so 3 parallel streams do not exhaust local GPU KV cache and trigger `exit_code=124` timeouts (`degraded` rounds).
- **Cross-family adjudication:** When passing `--adjudicate`, `--judge-harness` and `--judge-model` must come from a different provider family than **every** evaluated candidate (`codex` cannot adjudicate a matrix that also evaluates a `codex` candidate unless overridden per run).

## 4. Execute the Comparison

Single-diff example:
```bash
PYTHONPATH=src python3 -m anvil_review compare \
  --repo /path/to/repo \
  --base main \
  --head HEAD \
  --candidate name=baseline-cloud,harness=claude,model=claude-opus-5-5,effort=medium \
  --candidate name=challenger-local,harness=pi,model=anvil/llm.primary,effort=high,max_workers=1,timeout=900 \
  --baseline baseline-cloud \
  --out-dir ./compare-diff-out \
  --json
```

Frozen Opus 5.5 baseline matrix example (avoids re-running Claude Opus 5.5):
```bash
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --matrix benchmarks/opus-baseline-matrix.example.toml \
  --out-dir ./compare-vs-opus \
  --strict \
  --json
```

Direct CLI single-challenger vs frozen Opus 5.5 receipt:
```bash
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --baseline-receipt benchmarks/v1-ablation-receipt.json \
  --baseline claude-opus-5-5-medium \
  --candidate name=pi-local,harness=pi,model=anvil/llm.primary,effort=max,max_workers=1,timeout=1200 \
  --out-dir ./compare-vs-opus \
  --strict \
  --json
```

Full live multi-candidate corpus matrix example:
```bash
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --matrix benchmarks/model-matrix.example.toml \
  --baseline claude-opus-medium \
  --out-dir ./compare-corpus-out \
  --strict \
  --json
```

## 5. Validate & Decide deterministically

Run the zero-LLM validator on outputs before accepting any promotion:
```bash
PYTHONPATH=src python3 -m anvil_review validate \
  --manifest benchmarks/corpus.json \
  --comparison-receipt ./compare-corpus-out/comparison.json \
  --require-winner \
  --json
```

Decision criteria:
- Do not promote any candidate with `degraded_cases > 0`, `failed_cases > 0`, or `clean_pr_fpr_pct > 10`.
- Require `precision_pct >= 75`, `recall_pct >= 50`, and `p50_latency_s <= 360` (`standard`) / `<= 180` (`light`).
- Retain `decision.status == "tie"` in favor of the incumbent baseline unless the challenger shows clear `f1_pct` or latency improvement.
- Ensure rendered comparison reports and Case Files stay redacted (`redaction_clean: true` from `validate --case-dir`).
