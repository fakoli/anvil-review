# Model Comparison & Deterministic Validation Suite

`anvil-review` includes a repeatable, scriptable comparison and validation suite (`anvil-review compare` and `anvil-review validate`) so new models, serving endpoints, reasoning efforts, or pipeline profiles can be evaluated consistently without ad-hoc chat loops. Every flag is listed in the [CLI Reference](cli.md#anvil-review-compare).

---

## 1. Two Comparison Workflows

### A. Single-Diff Bakeoff (`--repo` + `--base` + `--head`)
Use a single-diff comparison for rapid smoke diagnostics on a representative real PR (latency, timeout/degradation behavior, parse mode, finding overlap, and optional cross-family adjudication):

```bash
PYTHONPATH=src python3 -m anvil_review compare \
  --repo /path/to/repo \
  --base main \
  --head HEAD \
  --candidate name=claude-opus,harness=claude,model=claude-opus-5-5,effort=medium \
  --candidate name=pi-local,harness=pi,model=anvil/llm.primary,effort=high,max_workers=1,timeout=900 \
  --baseline claude-opus \
  --out-dir ./compare-diff-out \
  --json
```

What it produces:

- `comparison.json` (`kind = "diff_comparison"`): candidate round status (`completed` vs `degraded`), recommendation, `counts` (`blockers`, `should_fix`, `subtract`, `nits`, `dropped`), `wall_time_s`, per-stage durations and exit codes, location-clustered finding overlap matrix, and pairwise Jaccard / actionable-overlap / speedup vs baseline.
- `comparison.md` and `comparison.html`: human-readable redacted summary reports.
- `candidates/<name>/`: full Case File per candidate so you can inspect raw stage transcripts side-by-side.

### B. Frozen Corpus Matrix (`--manifest` + `--matrix`)
Use a frozen balanced PR corpus (`>= 15` defect PRs and `>= 5` clean zero-defect controls) before deciding whether to promote a challenger model over the current baseline:

```bash
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --matrix benchmarks/model-matrix.example.toml \
  --baseline claude-opus-medium \
  --out-dir ./compare-corpus-out \
  --strict \
  --json
```

Promotion decision rules (`select_comparison_winner`):

1. Every candidate must clear all `thresholds` (`precision_pct >= 75`, `recall_pct >= 50`, `clean_pr_fpr_pct <= 10`, `p50_latency_s <= 360`, `failed_cases <= 0`, zero degraded cases, zero adjudication errors).
2. Among passing candidates, the winner maximizes: `f1_pct` -> `precision_pct` -> lowest `clean_pr_fpr_pct` -> `recall_pct` -> lowest `p50_latency_s`.
3. On an exact tie, the baseline retains incumbency (`status = "tie"`).
4. If no candidate clears every gate, `decision.status = "no_passing_candidate"` and `--strict` exits `1`.

### C. Comparing New Models Against the Frozen Claude Opus 5.5 Baseline (`--baseline-receipt`)
Instead of re-running `claude-opus-5-5` (`medium`, `no_explorer_ablation`) on every challenger evaluation, anchor comparisons directly to our measured `v2.1` receipt at [benchmarks/v1-ablation-receipt.json](../benchmarks/v1-ablation-receipt.json) (`P=96%`, `R=61%`, `F1=74%`, `Clean FPR=0%`, `p50=130s`):

```bash
# Option 1: Explicit CLI baseline receipt + challenger candidate
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --baseline-receipt benchmarks/v1-ablation-receipt.json \
  --baseline claude-opus-5-5-medium \
  --candidate name=pi-local,harness=pi,model=anvil/llm.primary,effort=high,max_workers=1,timeout=900 \
  --out-dir ./compare-vs-opus \
  --strict \
  --json

# Option 2: Checked-in Opus baseline matrix template
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --matrix benchmarks/opus-baseline-matrix.example.toml \
  --out-dir ./compare-vs-opus \
  --strict \
  --json
```

`load_baseline_receipt_row` verifies `schema_version == "1.0"` and fail-closes if `corpus.digest` in the baseline receipt differs from `--manifest`. See [contracts.md](contracts.md) and [research-and-references.md](research-and-references.md) for the underlying contracts and academic benchmarks.

---

## 2. Declarative Matrix File (`model-matrix.toml`)

See [benchmarks/model-matrix.example.toml](../benchmarks/model-matrix.example.toml) and [benchmarks/opus-baseline-matrix.example.toml](../benchmarks/opus-baseline-matrix.example.toml) for checked-in TOML templates (`.toml` and `.json` supported).

Key fields:

- `title`, `baseline` (candidate `name` to compute deltas against)
- Optional `baseline_receipt` and `baseline_profile` (to load an immutable measured receipt as `baseline` instead of re-running it)
- `[thresholds]`: `min_precision_pct`, `min_recall_pct`, `max_clean_fpr_pct`, `max_p50_latency_s`, `max_failed_cases`, `require_no_degraded`
- `[judge]`: optional `adjudicate`, `harness`, `model`, `effort` (enforces non-self judging against every evaluated candidate)
- `[[candidates]]`: `name`, `harness`, `model`, `effort`, `tier` (diff mode), `profile` (corpus mode), `max_workers`, `concurrency_preset` (`"auto"`, `"local-serialized"`, `"parallel"`), `timeout_s`, `sandbox_backend`, optional `stage_harnesses`, `stage_models`, `stage_efforts`, `notes`

---

## 3. Local-Serving & Cross-Family Best Practices

- **Explicit model pinning:** Every non-`mock` candidate must pin an explicit model via `model=...`, `harness_models`, or `stage_models` (fail-closed unless `allow_default_model=true`).
- **Serialize local GPUs (`max_workers = 1`):** `standard` runs 3 Stage 2 specialists concurrently. For local serving endpoints (e.g., `pi` with `anvil/llm.primary`), `max_workers = 4` plus high thinking effort can cause 600s queue/KV-cache contention timeouts; set `max_workers = 1` and `timeout_s = 900` on local candidates while keeping cloud candidates parallel (`max_workers = 4`) if comparing end-to-end wall latency fairly.
- **Cross-family judging:** Pass `--judge-harness` and `--judge-model` from a distinct provider family from all evaluated candidates, or validate candidates separately when comparing same-family harnesses.
- **Inspect degradation separately from finding quality:** A model with `0` verified findings because two Stage 2 specialists exited `124` (`timed_out`) is a timeout/concurrency failure (`degraded = true`), not a clean bill of health. Never treat a `degraded` round as a passing baseline.

---

## 4. Deterministic Validation Gates (`anvil-review validate`)

`anvil-review validate` executes zero-LLM checks with machine-readable JSON output (`exit 0` pass, `exit 1` fail):

```bash
# Validate a frozen corpus (including optional local git cleanroom ref & fix_sha leak checks)
PYTHONPATH=src python3 -m anvil_review validate \
  --manifest benchmarks/corpus.json \
  --check-repos \
  --json

# Validate a corpus, eval receipt, comparison receipt, and Case File together
PYTHONPATH=src python3 -m anvil_review validate \
  --manifest benchmarks/corpus.json \
  --eval-receipt benchmarks/v1-ablation-receipt.json \
  --comparison-receipt ./compare-corpus-out/comparison.json \
  --case-dir ./case-out \
  --json
```

Checks enforced per target:

- **Corpus manifest (`--manifest`):** JSON schema + computed `corpus_digest`, `defect_pr_count >= 15`, `clean_control_count >= 5`, zero defect/clean overlap; with `--check-repos`, resolves `base_ref`/`head_ref` and verifies zero `fix_sha` ancestry or branch/tag leakage.
- **Eval receipt (`--eval-receipt`):** `schema_version == "1.0"`, `status == "measured"` (unless `--allow-simulated`), `independent_judge == true`, digest parity with `--manifest`, failed cases & adjudication errors within limits, and metric/latency thresholds on `--profile` or `selected_profile`.
- **Comparison receipt (`--comparison-receipt`):** `schema_version == "1.0"`, `kind` validity, `>= 2` distinct candidates, valid baseline, shared diff/corpus target identity, zero degraded runs (unless `--allow-degraded`), optional winner requirement (`--require-winner`), and per-target metric thresholds.
- **Case File (`--case-dir`):** Required rendered artifacts (`case.json`, `case.html`, `case.md`, `pr-comment.md`, `assets/style.css`), `custody_verified == true` and `round_status == "completed"` on the latest round, and zero unredacted secret patterns across rendered outputs.
