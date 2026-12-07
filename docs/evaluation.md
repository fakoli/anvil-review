# Empirical Corpus Evaluation & Stage Ablation Guide

`anvil-review eval` measures adversarial review precision, recall, F1, clean-control false-positive rate (FPR), latency (`p50`/`p95`), and LLM call overhead against a frozen PR corpus, and runs multi-profile stage-count ablations to select the simplest topology that clears v1 acceptance targets.

> For head-to-head model bakeoffs and automated promotion gates built on top of `eval`, see [Model Comparison & Deterministic Validation Suite](model-comparison.md) and the [CLI & Python API Reference](api-reference.md).

---

## 1. v1 Acceptance Targets

`anvil_review.eval_harness` evaluates profiles against these baseline targets (`_meets_v1_targets`):

| Metric | Target | Notes |
| --- | --- | --- |
| **Precision (`precision_pct`)** | `>= 75%` | Over scored severities (`blocker`, `should_fix`) |
| **Clean-control FPR (`clean_pr_fpr_pct`)** | `<= 10%` | Fraction of `is_clean_control=true` PRs receiving any scored finding |
| **Recall (`recall_pct`)** | `>= 50%` | Matched ground-truth defects out of total `expected_defects` |
| **Light / Single-pass `p50` latency** | `<= 180s` | Applies to `single_pass` and `light_2spec` |
| **Standard / Deep `p50` latency** | `<= 360s` | Applies to `standard_3spec`, `deep_4spec`, and `no_explorer_ablation` |

---

## 2. Corpus Manifest JSON Schema

The corpus loader (`load_corpus_manifest` / `CorpusManifest.from_dict`) parses a frozen JSON manifest combining defect-bearing PRs and zero-defect clean-control PRs.

### Recommended Corpus Balance

- Include both **real defect-bearing PRs** (`is_clean_control: false`) and **clean zero-defect control PRs** (`is_clean_control: true`).
- A practical minimum baseline is **3:1 defect-to-clean** (e.g., at least 15 defect PRs and at least 5 clean-control PRs, or 25%+ clean controls) so `clean_pr_fpr_pct <= 10%` can be measured with meaningful resolution.

### Top-Level `CorpusManifest` Fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | `string` | No (default `"1.0"`) | Manifest schema version |
| `corpus_id` | `string` | **Yes** | Non-empty corpus identifier |
| `version` | `string` | No (default `"1.0"`) | Corpus version string |
| `corpus_digest` | `string` | No (auto-computed) | Deterministic SHA-256 hex digest over `corpus_id`, `version`, and normalized `cases`. Verified on load if provided; computed automatically if omitted |
| `description` | `string` | No | Human-readable corpus summary |
| `metadata` | `object` | No | Arbitrary corpus-level metadata |
| `cases` | `array<EvalCase>` | **Yes** | Non-empty list of evaluation cases with unique `case_id` values |

### `EvalCase` Fields (Per-PR Entry)

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `case_id` | `string` | **Yes** | Unique safe single-segment identifier (`id` alias also accepted on load; no `/`, `\`, `..`, `:`, or leading `.`) |
| `is_clean_control` | `boolean` | **Yes** | `true` for zero-defect clean controls (`expected_defects` must be `[]`); `false` for defect PRs (`expected_defects` must be non-empty) |
| `expected_defects` | `array<ExpectedDefect>` | **Yes** (may be `[]` only when `is_clean_control` is `true`) | Ground-truth defects for this PR |
| `source` | `string` | No (default `"local"`) | Provenance tag: `"swr_bench"`, `"aacr_bench"`, `"martian"`, or `"local"` |
| `repo_path` | `string \| null` | No | Local git repository path (relative paths resolve from manifest parent dir) |
| `base_ref` | `string` | No (default `"main"`) | Base git ref |
| `head_ref` | `string` | No (default `"HEAD"`) | Head git ref |
| `base_sha` | `string \| null` | No | Explicit base commit SHA |
| `head_sha` | `string \| null` | No | Explicit head commit SHA |
| `diff_text` | `string \| null` | No | Unified diff materialized into an ephemeral git repo when `repo_path` is omitted |
| `fixtures` | `object` | No | Optional `{"base_files": {...}, "head_files": {...}}` (or `"files"`) materialized into an ephemeral git repo when `repo_path` is omitted |
| `mock_responses` | `object` | No | Optional stage/profile response map used only by `--harness mock` |
| `title` | `string` | No | Optional PR title |
| `ground_truth_command` | `string \| array<string> \| null` | No | Optional verification command metadata |
| `language` | `string \| null` | No | Primary language hint |
| `metadata` | `object` | No | Arbitrary case-level metadata |

### `ExpectedDefect` Fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | `string` | **Yes** | Unique defect ID within the case (`defect_id` alias also accepted on load) |
| `path` | `string` | **Yes** | Safe relative file path (no leading `/`, `\`, `..`, or `.git`) |
| `line_start` | `integer` | **Yes** | Start line (`>= 1`) |
| `line_end` | `integer` | **Yes** | End line (`>= line_start`) |
| `severity` | `string` | No (default `"should_fix"`) | One of `"blocker"`, `"should_fix"`, `"subtract"`, `"nit"` |
| `description` | `string` | No (default `""`) | Ground-truth defect summary |
| `keywords` | `array<string>` | No (default `[]`) | Non-empty keyword hints used to break ties in bipartite matching |
| `side` | `string` | No (default `"RIGHT"`) | Diff side: `"RIGHT"` or `"LEFT"` |
| `category` | `string \| null` | No | Optional defect category tag |
| `extra_spans` | `array<object>` | No (default `[]`) | Optional alternate `{path, line_start, line_end, side}` spans when a single fix touches multiple sites (callee + caller hunks) |

> **Scored severities:** By default (`DEFAULT_SCORED_SEVERITIES`), `eval` scores only verified `blocker` and `should_fix` findings against `expected_defects` and clean-control FPR. `subtract` and `nit` findings are tracked in Case Files without penalizing precision or clean-control FPR.

### Example Corpus Manifest (`benchmarks/corpus.json`)

```json
{
  "schema_version": "1.0",
  "corpus_id": "v1-benchmark",
  "version": "1.0",
  "description": "Balanced corpus of defect-bearing PRs and clean controls",
  "cases": [
    {
      "case_id": "pr-auth-bypass-01",
      "is_clean_control": false,
      "source": "swr_bench",
      "language": "python",
      "repo_path": "repos/sample-auth",
      "base_sha": "1111111111111111111111111111111111111111",
      "head_sha": "2222222222222222222222222222222222222222",
      "title": "Validate session token signature",
      "expected_defects": [
        {
          "id": "D1",
          "path": "src/auth.py",
          "line_start": 42,
          "line_end": 46,
          "severity": "blocker",
          "side": "RIGHT",
          "description": "Accepts unsigned tokens when header prefix is lowercase",
          "keywords": ["signature", "bypass", "lowercase"]
        }
      ]
    },
    {
      "case_id": "pr-clean-refactor-01",
      "is_clean_control": true,
      "source": "local",
      "language": "python",
      "repo_path": "repos/sample-auth",
      "base_sha": "2222222222222222222222222222222222222222",
      "head_sha": "3333333333333333333333333333333333333333",
      "title": "Extract helper for header normalization",
      "expected_defects": []
    }
  ]
}
```

---

## 3. Built-In Evaluation & Ablation Profiles (`EVAL_PROFILES`)

All five profiles run Stage 3 (`verifier_judge`) and Stage 4 deterministic line/hunk verification:

| Profile | `pipeline_tier` | Stage 1 Explorer | Stage 2 Specialists | Expected LLM Calls / PR | `p50` Target |
| --- | --- | --- | --- | --- | --- |
| `single_pass` | `light` | No | `()` (none) | `1` | `180s` |
| `light_2spec` | `light` | No | `correctness_invariants`, `contracts_simplicity` | `3` | `180s` |
| `no_explorer_ablation` | `standard` | No | `correctness_invariants`, `contracts_hygiene`, `simplicity_scope` | `4` | `360s` |
| `standard_3spec` | `standard` | Yes | `correctness_invariants`, `contracts_hygiene`, `simplicity_scope` | `5` | `360s` |
| `deep_4spec` | `deep` | Yes | `value_charter`, `subtraction`, `contracts_hygiene`, `correctness_invariants` | `6` | `360s` |

### Ablation Selection Rule

When `--ablation` (or `--profiles`) runs without `--select-profile`, `run_ablation` inspects profiles in `DEFAULT_SELECTION_ORDER`:

```
single_pass -> light_2spec -> no_explorer_ablation -> standard_3spec -> deep_4spec
```

It selects the **first (simplest) topology** meeting all v1 targets (`precision_pct >= 75`, `clean_pr_fpr_pct <= 10`, `recall_pct >= 50`, `p50_latency_s <= p50_target_s`). If no profile clears all targets, it selects the highest-F1 profile (breaking ties by lower `clean_pr_fpr_pct`, then simplicity).

---

## 4. `anvil-review eval` CLI Reference

```bash
anvil-review eval --manifest <PATH> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--manifest` | *(required)* | Path to corpus manifest JSON |
| `--out` | `None` | Write atomic evaluation or ablation receipt JSON to this path |
| `--markdown-out` | `None` | Write Markdown ablation comparison table (requires `--ablation` or `--profiles`) |
| `--ablation` | `false` | Run multi-profile stage-count ablation across `EVAL_PROFILES` |
| `--profile` | `standard_3spec` | Single evaluation profile (`single_pass`, `light_2spec`, `standard_3spec`, `deep_4spec`, `no_explorer_ablation`) |
| `--profiles` | `None` | Comma-separated subset of ablation profiles (implies ablation mode) |
| `--select-profile` | `None` | Explicitly choose the winning profile from evaluated ablation profiles (requires `--ablation` or `--profiles`) |
| `--harness` | `claude` | Default review CLI harness (`claude`, `codex`, `agy`, `pi`, `mock`) |
| `--model` | `None` | Explicit review model for default harness (or `ANVIL_REVIEW_MODEL`) |
| `--effort` | `None` | Optional reasoning/effort override |
| `--harness-model` | `[]` | Repeatable `HARNESS=MODEL` pin (or `ANVIL_REVIEW_MODEL_<HARNESS>`) |
| `--stage-model` | `[]` | Repeatable `STAGE=MODEL` pin (e.g., separate Stage 3 judge model) |
| `--stage-effort` | `[]` | Repeatable `STAGE=EFFORT` override |
| `--allow-default-model` | `false` | Allow non-`mock` harnesses to fall back to CLI default models when unpinned |
| `--stage-harness` | `[]` | Repeatable `STAGE=HARNESS` override |
| `--judge-harness` | `None` | Optional evaluation judge harness |
| `--judge-model` | `None` | Optional evaluation judge model |
| `--judge-effort` | `None` | Optional evaluation judge reasoning/effort level |
| `--adjudicate-unmatched` | `false` | Use an independent cross-family judge harness to adjudicate unmatched defect-PR findings |
| `--no-independent-judge` | `false` | Disable independent-judge enforcement (recorded in receipt) |
| `--sandbox-backend` | `local` | Execution isolation backend (`local` or `openshell`) |
| `--timeout` | `300` | Per-stage timeout in seconds |
| `--max-workers` | `4` | Max parallel Stage 2 specialists |
| `--out-dir` | `None` | Optional directory to retain per-profile/per-case Case Files |
| `--json` | `false` | Emit full receipt JSON to stdout |

---

## 5. Matching, Metrics & Receipt Structure

### Deterministic 1-to-1 Matching (`match_case_findings`)

- Filters `verification_report.verified_findings` (or `findings`) to `DEFAULT_SCORED_SEVERITIES` (`blocker`, `should_fix`).
- Builds candidate edges between predicted findings and `expected_defects` matching on exact normalized `path`, matching `side`, and line-interval distance `<= 3` (`DEFAULT_LINE_TOLERANCE`).
- Solves maximum-cardinality 1-to-1 bipartite matching (Kuhn's algorithm), prioritizing minimal line distance and highest keyword-hit count.

### Metrics Emitted in `selected_profile` / `comparison`

- `harness`, `model`, `harness_models`, `stage_harnesses`, `stage_models`, `stage_efforts`, `resolved_stage_models`, `allow_default_model`
- `judge_harness`, `judge_model`, `judge_effort`, `adjudicate_unmatched`, `resolved_judge_model`, `adjudication_calls`, `adjudication_errors`
- `precision_pct`, `strict_precision_pct`, `recall_pct`, `f1_pct` (plus `tp`, `adjudicated_valid_extra`, `raw_fp`, `fp`, `fn`; when `--adjudicate-unmatched` is set, clean zero-defect controls are never adjudicated, `recall_pct` stays strictly anchored to pre-annotated `expected_defects`, and any adjudicator error or omitted/duplicate index fails closed to `false_positive`)
- `clean_pr_fpr_pct`, `clean_control_false_positive_prs`, `clean_control_false_positive_findings`
- `p50_latency_s`, `p95_latency_s` (nearest-rank quantiles across case latencies)
- `stage_call_count`, `avg_stage_calls_per_case`
- `failed_cases`, `skipped_cases`
- `dropped_by_stage`: `dropped_judge`, `dropped_deterministic`, `dropped_deterministic_by_reason`, `suppressed`, `total_dropped`

### Receipt JSON Top-Level Keys & `status` Values

```json
{
  "schema_version": "1.0",
  "created_at": "2026-12-05T00:00:00Z",
  "status": "measured",
  "independent_judge": true,
  "harness_versions": {},
  "corpus": {
    "corpus_id": "v1-benchmark",
    "version": "1.0",
    "digest": "<sha256>",
    "total_cases": 20,
    "defect_pr_count": 15,
    "clean_control_count": 5,
    "total_expected_defects": 15
  },
  "selected_profile": { "...": "..." },
  "cases": [ "..." ]
}
```

Ablation runs replace top-level `"cases"` with `"profiles"` (a map of profile name to single-profile receipt, each containing its own `"cases"` list) and also include `"selection_reason"`, `"comparison"`, and `"markdown_table"`.

Receipt `status` values produced by `eval_harness.py`:

- `"measured"`: live non-mock harness execution with at least one non-failed case.
- `"mock"`: offline `mock` harness or `review_runner` execution (`eval_harness.py` rejects `status="measured"` whenever a mock harness is present).
- `"failed"`: live `"measured"` run where every evaluated case failed (CLI exits `1`).

> **Pre-corpus holdout:** Before a genuine non-synthetic corpus is supplied, benchmark artifacts remain held out in a pre-corpus state (`pending_corpus` checklist status, not an `eval_harness.py` JSON `status` value); never commit fabricated `"measured"` receipts.

---

## 6. Non-Self Evaluation Discipline & Benchmark Holdout

1. **Independent Judge Enforcement (`validate_judge_independence`):**
   - When `independent_judge=True` (default) and an evaluation LLM scorer is configured (`--judge-harness`, `--judge-model`, or `uses_llm_judge=True`), `anvil-review eval` rejects any configuration where `judge_harness` equals `--harness`, any `--stage-harness` entry (including Stage 3 `verifier_judge`), or any loaded harness instance name, or where `--judge-model` equals `--model`, any `--harness-model`, or any resolved stage model in `--stage-model` (following strict precedence `stage_models` -> `harness_models` -> `model` only when stage harness equals `--harness`).
   - Passing `--judge-model` without `--judge-harness` is rejected (`EvalConfigError`, exit `2`).
   - Using `--no-independent-judge` is permitted only for explicit debugging and records `"independent_judge": false` in the receipt.
   - **Fail-closed explicit model pinning:** Non-`mock` `eval` runs fail fast with `EvalConfigError` (exit `2`) unless every active stage resolves an explicit model (via `--model`, `--harness-model`, `--stage-model`, or `ANVIL_REVIEW_MODEL*`) or `--allow-default-model` is passed. Runtime-reported models (for example from Claude JSON `modelUsage`, Codex `model:` headers, or Agy NDJSON events) are captured in `selected_profile.resolved_stage_models` and per-round `stage_models`.
2. **Never Fabricate or Leak Benchmark Data:**
   - Do not invent placeholder precision/recall/latency numbers or run live evaluations against private operator repositories and commit those details publicly.
   - Hold out benchmark receipt files until a genuine non-synthetic PR corpus is supplied at `benchmarks/corpus.json`, then run:

```bash
anvil-review eval \
  --manifest benchmarks/corpus.json \
  --harness claude \
  --model claude-review-example \
  --judge-harness codex \
  --judge-model gpt-judge-example \
  --ablation \
  --out benchmarks/v1-ablation-receipt.json \
  --markdown-out benchmarks/v1-ablation.md \
  --json
```

For single-profile verification against the same corpus:

```bash
anvil-review eval \
  --manifest benchmarks/corpus.json \
  --profile standard_3spec \
  --harness claude \
  --model claude-review-example \
  --judge-harness codex \
  --judge-model gpt-judge-example \
  --out benchmarks/v1-standard-receipt.json \
  --json
```
