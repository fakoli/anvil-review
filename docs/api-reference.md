# Python API & Artifact Schema Reference

This document specifies the public Python APIs and versioned artifact schemas of `anvil-review`. Command-line usage is documented separately in the [CLI Reference](cli.md); see [contracts.md](contracts.md) for invariants and [research-and-references.md](research-and-references.md) for research citations.

The package has two pillars:

1. **Adversarial Review Engine & GitHub Publisher** (`harnesses`, `run`, `render`, `webhook-check`, `serve`)
2. **Evaluation, Model Comparison, Profiling & Validation Suite** (`eval`, `compare`, `validate`, `profile`)

Zero third-party runtime dependencies are required for any API below except `RS256` GitHub App JWT signing (`cryptography>=42` under the `[github]` extra).

---

## 1. Public Python API (`anvil_review`)

### Pillar 1 — Review Engine
- `anvil_review.pipeline.run_review_pipeline(*, repo, base_ref, head_ref="HEAD", out_dir, harness_name="claude", model=None, effort=None, harness_models=None, stage_harnesses=None, stage_models=None, stage_efforts=None, allow_default_model=False, tier="auto", specialists=None, run_explorer=None, timeout_s=300, max_workers=4, sandbox_backend="local", ...) -> dict[str, object]` (records `StageTelemetry` per stage plus `"timings"` / `RoundRecord` Stage 0/4 fields `diff_collect_s`, `policy_load_s`, `context_pack_s` [reserved optional for Stage 0 context packing], `verify_s`, `render_s`; token/turn/TTFT fields populate only when a stage runs in structured JSON/stream mode such as `claude` schema'd stages, `agy` `stream-json`, or `codex` when `--json` is enabled, while plain-text stages — including default `codex` runs — record duration, prompt/output chars, and sandbox timings without trusting plain-text stdout as telemetry)
- `anvil_review.models.StageTelemetry(prompt_chars=0, output_chars=0, ttft_s=None, turn_count=None, tool_call_count=None, input_tokens=None, cached_input_tokens=None, output_tokens=None, sandbox_setup_s=None, sandbox_teardown_s=None)` (`to_dict()`, `from_dict()`)
- `anvil_review.profile`: `profile_case_dir(case_dir, *, round_number=None) -> dict[str, Any]`, `profile_eval_receipt(receipt_path, *, profile_name=None, top_n=5) -> dict[str, Any]`, `format_profile_text(report) -> str`
- `anvil_review.verify.verify_judge_verdict(...) -> tuple[VerificationReport, list[Finding]]`
- `anvil_review.render.render_case_bundle(case_dir, case, *, public_base_url=None) -> dict[str, str]`
- `anvil_review.harnesses.probe_harnesses() -> dict[str, dict[str, Any]]`
- `anvil_review.harnesses.HOST_HARNESS_RUN_ONLY_ERROR` & `reject_host_harness(*harness_names, stage_harnesses=None, harness_models=None, exc_type=ValueError) -> None`
- `anvil_review.sandbox.SandboxConfig(backend="local", openshell_binary="openshell", gateway=None, template=None, from_image=None, policy_path=None, providers=(), protected_sandboxes=(...), cpu=None, memory=None, workspace_dir="/sandbox/workspace")` & `OpenShellExecutor(config=None, *, sandbox_name=None, ..., teardown_max_polls=11, teardown_poll_interval_s=0.25)`
- `anvil_review.queue_store.QueueStore`: `fail_interrupted_jobs() -> list[ReviewJob]`, `list_pending_interrupted_cleanups(*, limit=100) -> list[ReviewJob]`, `record_interrupted_cleanup_attempt(job_id, *, max_attempts=3) -> tuple[int, bool]`, `clear_interrupted_cleanup_pending(job_id) -> bool`, `set_job_check_run_id(job_id, check_run_id) -> bool`, `get_job_check_run_id(job_id) -> int | None` (`MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3`)
- `anvil_review.coordinator.CoordinatorConfig(..., allow_unsandboxed_reviews=False, ...)` & `CoordinatorStats(..., rejected_unsandboxed=0, ...)`
- `anvil_review.coordinator.ReviewCoordinator.recover_interrupted(*, max_cleanup_attempts=3, should_stop=None) -> list[ReviewJob]`
- `anvil_review.coordinator.ReviewPublisher.on_interrupted(job) -> dict[str, Any] | None` / `anvil_review.github_publisher.GitHubReviewPublisher.on_interrupted(job) -> dict[str, Any]` (`VALID_CHECK_CONCLUSIONS` includes `"cancelled"`)
- `anvil_review.github_client.GitHubAppClient.list_check_runs(installation_id, repo_full_name, head_sha, *, check_name=None, app_id=None, filter_mode="all", per_page=100, max_pages=10) -> list[dict[str, Any]]`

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
