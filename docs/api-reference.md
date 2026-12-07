# Anvil Review — CLI & Python API Reference

This document specifies the stable CLI surface, public Python APIs, and versioned artifact schemas for both pillars of `anvil-review` (see [contracts.md](contracts.md) for invariants and [research-and-references.md](research-and-references.md) for research citations):

1. **Adversarial Review Engine & GitHub Publisher** (`harnesses`, `run`, `render`, `webhook-check`, `serve`)
2. **Evaluation, Model Comparison & Validation Suite** (`eval`, `compare`, `validate`)

Zero third-party runtime dependencies are required for any command below except `RS256` GitHub App JWT signing (`cryptography>=42` under the `[github]` extra).

---

## 1. CLI Subcommands

### `anvil-review harnesses`
Probe installed local CLIs (`claude`, `codex`, `agy`, `pi`, `mock`) and report versions, JSON-schema support, effort/model capability flags, and confinement modes.

- Key flags: `--json`

### `anvil-review run`
Execute a single-diff adversarial review round and render a redacted Case File bundle.

- Required flags: `--repo`, `--base`, `--out`
- Key options: `--head` (default `HEAD`), `--harness` (default `claude`), `--model`, `--effort`, `--harness-model`, `--stage-harness`, `--stage-model`, `--stage-effort`, `--allow-default-model`, `--tier` (`auto|skip|light|standard|deep`), `--stages`, `--timeout` (default `300`), `--max-workers` (default `4`), `--sandbox-backend` (`local|openshell`), `--openshell-*`, `--public-base-url`, `--no-language-hints`, `--strict-specialists`, `--title`, `--json`
- Exit codes: `0` when `round_status != "failed"`, `1` on execution failure or strict-specialist failure, `2` on invalid arguments/config.

### `anvil-review render`
Re-render static `case.html`, `case.md`, `pr-comment.md`, `assets/style.css`, and stage reports from an existing Case File directory.

- Required flags: `--case-dir`
- Key options: `--public-base-url`, `--json`

### `anvil-review webhook-check`
Dry-run GitHub `X-Hub-Signature-256` HMAC verification and `pull_request` / `issue_comment` routing against a local JSON payload.

- Required flags: `--event`, `--payload`
- Key options: `--signature`, `--secret-env`, `--bot-mention`, `--opt-out-tag`, `--json`

### `anvil-review serve`
Run the loopback (`127.0.0.1`) webhook server, optional split-port static Case File server, SQLite WAL job coordinator, and GitHub publisher.

- Key options: `--bind-host` (default `127.0.0.1`), `--bind-port`, `--cases-bind-port`, `--allow-non-loopback`, `--allow-unsandboxed-forks`, `--check-config`, `--json` (plus review/GitHub App flags).

### `anvil-review eval`
Evaluate one profile or run multi-profile stage-count ablation against a frozen PR corpus manifest.

- Required flags: `--manifest`
- Key options: `--ablation`, `--profile`, `--profiles`, `--select-profile`, `--harness`, `--model`, `--effort`, `--harness-model`, `--stage-harness`, `--stage-model`, `--stage-effort`, `--allow-default-model`, `--judge-harness`, `--judge-model`, `--judge-effort`, `--adjudicate-unmatched`, `--no-independent-judge`, `--sandbox-backend`, `--timeout`, `--max-workers`, `--out`, `--markdown-out`, `--out-dir`, `--json`

### `anvil-review compare`
Run side-by-side model/harness comparisons on either a single PR diff (`--repo` + `--base`) or a frozen corpus (`--manifest`), emitting `comparison.json`, `comparison.md`, and `comparison.html`.

- Target (choose one): `--repo` + `--base` (+ optional `--head`) OR `--manifest`
- Candidates: `--matrix <.toml|.json>` and/or repeatable `--candidate name=...,harness=...,model=...,effort=...,max_workers=...,timeout=...`
- Baseline & judging: `--baseline`, `--baseline-receipt`, `--baseline-profile`, `--adjudicate`, `--judge-harness`, `--judge-model`, `--judge-effort`, `--allow-default-model`, `--no-independent-judge`, `--line-tolerance`
- Outputs & gates: `--out-dir`, `--out`, `--markdown-out`, `--html-out`, `--min-precision` (`75`), `--min-recall` (`50`), `--max-clean-fpr` (`10`), `--max-p50-latency` (`360`), `--max-failed-cases` (`0`), `--allow-degraded`, `--strict`, `--json`
- Exit codes: `0` when no candidate failed completely (and gate passed if `--strict`), `1` if overall status is `"failed"` or `--strict` gate failed, `2` on invalid flags/matrix config.

### `anvil-review validate`
Zero-LLM deterministic validation gate returning exit `0` when all checks pass and exit `1` when any check fails.

- Targets (one or more): `--manifest`, `--eval-receipt`, `--comparison-receipt`, `--case-dir`
- Corpus options: `--check-repos`, `--min-defect-prs` (`15`), `--min-clean-prs` (`5`)
- Metric options: `--profile`, `--candidate`, `--min-precision` (`75`), `--min-recall` (`50`), `--max-clean-fpr` (`10`), `--max-p50-latency` (`360`), `--max-failed-cases` (`0`), `--max-adjudication-errors` (`0`)
- Policy toggles: `--allow-simulated`, `--allow-non-independent`, `--allow-degraded`, `--require-winner`, `--skip-redaction-check`, `--out`, `--json`

---

## 2. Public Python API (`anvil_review`)

### Pillar 1 — Review Engine
- `anvil_review.pipeline.run_review_pipeline(*, repo, base_ref, head_ref="HEAD", out_dir, harness_name="claude", model=None, effort=None, harness_models=None, stage_harnesses=None, stage_models=None, stage_efforts=None, allow_default_model=False, tier="auto", specialists=None, run_explorer=None, timeout_s=300, max_workers=4, sandbox_backend="local", ...) -> dict[str, object]`
- `anvil_review.verify.verify_judge_verdict(...) -> tuple[VerificationReport, list[Finding]]`
- `anvil_review.render.render_case_bundle(case_dir, case, *, public_base_url=None) -> dict[str, str]`
- `anvil_review.harnesses.probe_harnesses() -> dict[str, dict[str, Any]]`

### Pillar 2 — Evaluation, Comparison & Validation (`import anvil_review`)
- `run_evaluation(manifest, *, profile="standard_3spec", review_harness="claude", review_model=None, effort=None, adjudicate_unmatched=False, judge_harness=None, judge_model=None, judge_effort=None, ...) -> dict[str, Any]` (`anvil_review.eval_harness`)
- `run_ablation(manifest, *, profiles=..., ...) -> dict[str, Any]` (`anvil_review.eval_harness`)
- `parse_candidate_spec(raw: str) -> CandidateSpec` (`anvil_review.compare`)
- `load_candidate_matrix(path: str | Path) -> tuple[list[CandidateSpec], str | None, dict[str, Any]]` (`anvil_review.compare`)
- `load_baseline_receipt_row(receipt_path, *, manifest, thresholds, baseline_name=None, baseline_profile=None)` (`anvil_review.compare`)
- `run_diff_comparison(*, repo, base_ref, head_ref="HEAD", candidates, baseline=None, adjudicate=False, judge_harness=None, judge_model=None, ...) -> dict[str, Any]` (`anvil_review.compare`)
- `run_corpus_comparison(manifest, *, candidates, baseline=None, baseline_receipt=None, baseline_profile=None, thresholds=None, adjudicate_unmatched=False, judge_harness=None, judge_model=None, ...) -> dict[str, Any]` (`anvil_review.compare`)
- `build_finding_overlap_matrix(candidate_findings, *, baseline, line_tolerance=5) -> dict[str, Any]` (`anvil_review.compare`)
- `select_comparison_winner(rows, *, baseline, thresholds) -> dict[str, Any]` (`anvil_review.compare`)
- `render_comparison_markdown(receipt) -> str` / `render_comparison_html(receipt) -> str` / `write_comparison_bundle(...) -> dict[str, str]` (`anvil_review.compare`)
- `validate_corpus_manifest(...) -> dict[str, Any]`, `validate_eval_receipt(...) -> dict[str, Any]`, `validate_comparison_receipt(...) -> dict[str, Any]`, `validate_case_dir(...) -> dict[str, Any]`, `combine_validation_reports(reports) -> dict[str, Any]` (`anvil_review.validate`)

---

## 3. Core Artifact Schemas (`schema_version = "1.0"`)

### `comparison.json` (`kind = "diff_comparison"` | `"corpus_comparison"`)
- Common fields: `schema_version`, `kind`, `created_at`, `status` (`"measured" | "mock" | "failed"`), `title`, `baseline`, `candidates` (array of per-candidate metrics & baseline deltas/overlap), `decision` (`status`, `gate_passed`, `recommended_candidate` or `clean_candidates`/`degraded_candidates`).
- `diff_comparison`: also includes `target` (`repo_name`, `base_sha`, `head_sha`, `merge_base_sha`, `changed_files`), `adjudication`, and `finding_overlap` (`clusters`, `pairwise_vs_baseline`).
- `corpus_comparison`: also includes `independent_judge`, `harness_versions`, `corpus`, `thresholds`, and `candidate_details`.

### Validation Scorecard JSON
```json
{
  "schema_version": "1.0",
  "ok": true,
  "target_kind": "eval_receipt",
  "target_path": "v1-ablation-receipt.json",
  "passed_count": 11,
  "failed_count": 0,
  "checks": [
    {"id": "precision_pct", "name": "precision_pct >= 75", "passed": true, "detail": "observed=96%"}
  ],
  "metadata": {}
}
```
Multi-target validations wrap child reports under `"reports"` via `combine_validation_reports()`.
