# Python API & Artifact Schema Reference

This document specifies the public Python APIs and versioned artifact schemas of `anvil-review`. Command-line usage is documented separately in the [CLI Reference](cli.md); see [contracts.md](contracts.md) for invariants and [research-and-references.md](research-and-references.md) for research citations.

The package has two pillars:

1. **Adversarial Review Engine & GitHub Publisher** (`harnesses`, `run`, `render`, `webhook-check`, `serve`)
2. **Evaluation, Model Comparison & Validation Suite** (`eval`, `compare`, `validate`)

Zero third-party runtime dependencies are required for any API below except `RS256` GitHub App JWT signing (`cryptography>=42` under the `[github]` extra).

---

## 1. Public Python API (`anvil_review`)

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

## 2. Core Artifact Schemas (`schema_version = "1.0"`)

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
