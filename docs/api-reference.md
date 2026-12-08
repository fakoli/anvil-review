# Python API & Artifact Schema Reference

This document specifies the public Python APIs and versioned artifact schemas of `anvil-review`. Command-line usage is documented separately in the [CLI Reference](cli.md); see [contracts.md](contracts.md) for invariants and [research-and-references.md](research-and-references.md) for research citations.

The package has two pillars:

1. **Adversarial Review Engine & GitHub Publisher** (`harnesses`, `run`, `render`, `webhook-check`, `serve`)
2. **Evaluation, Model Comparison, Profiling & Validation Suite** (`eval`, `compare`, `validate`, `profile`)

Zero third-party runtime dependencies are required for any API below except `RS256` GitHub App JWT signing (`cryptography>=42` under the `[github]` extra).

---

## 1. Public Python API (`anvil_review`)

### Pillar 1 — Review Engine
- `anvil_review.pipeline`: `run_review_pipeline(*, repo, base_ref, head_ref="HEAD", out_dir, harness_name="claude", model=None, effort=None, harness_models=None, stage_harnesses=None, stage_models=None, stage_efforts=None, allow_default_model=False, tier="auto", specialists=None, run_explorer=None, timeout_s=300, max_workers=4, concurrency_preset="auto", sandbox_backend="local", host_dir=None, trust="trusted", ...) -> dict[str, object]`, `StageSpec`, `StageGroupResult`, `run_stage_group(...) -> StageGroupResult`, `CONCURRENCY_PRESETS`, `resolve_concurrency_settings(...) -> tuple[int, str, str | None]` (`run_review_pipeline` records `StageTelemetry`, `StageArtifact.prompt_sha256`, `RoundRecord.execution_mode` [`"cli" | "host" | "mixed"`], `"prefilter_report"`, `"clean_pr_fast_path"`, and `"timings"` / `RoundRecord` Stage 0/4 fields `diff_collect_s`, `policy_load_s`, `context_pack_s` [measured Stage 0 `build_context_pack` duration on active tiers, `None` on `skip`], `verify_s`, `render_s`; structured token/turn/TTFT stats populate on JSON/stream stages — specifically `claude` schema'd stages such as `verifier_judge`, `codex exec --json`, and `agy stream-json` — while plain-text and host stages record duration, prompt/output chars, and sandbox timings without parsing stdout as telemetry)
- `anvil_review.host_harness`: `HostProtocolError`, `StageKey`, `HostSessionBinding`, `HostPendingTask`, `HostStageResolution`, `HostSession`, `HostHarness` (excluded from `harnesses._REGISTRY`), `resolve_host_dir(*, repo, out_dir, host_dir=None) -> Path`, `cleanup_host_dir(host_dir, *, repo, out_dir) -> bool`, `tree_snapshot(repo) -> str`, `format_host_task_markdown(*, system_prompt, user_prompt, json_schema=None) -> str`, `compute_prompt_sha256(task_markdown) -> str`
- `anvil_review.context_pack`: `FileSnapshot`, `CallerMatch`, `ContextPack`, `build_context_pack(repo, diff_ctx, *, active_files=None, repo_policy=None, high_risk_files=None, max_snapshot_lines=250, max_file_bytes=24_576, max_function_context_bytes=16_384, max_grep_matches=20, max_grep_bytes=12_288, max_symbols=16) -> ContextPack`, `extract_modified_symbols(..., high_risk_files=None, max_symbols=16) -> list[str]`, `format_context_pack_markdown(pack) -> str`, `markdown_code_fence(text) -> str`
- `anvil_review.prompts`: `CHARTER_GATE_SCHEMA`, `JUDGE_VERDICT_SCHEMA` (with `contract_ref: {"type": ["string", "null"]}` required in strict schema objects), `THREAD_REPLY_SCHEMA`, `build_blind_shared_prefix(diff_ctx, *, round_number=1, repo_policy=None, include_language_hints=True, context_pack=None, prior_head_sha=None, prior_findings=None, prior_resolved=None, prior_suppressed=None) -> str`, `build_stage_prompt(stage, diff_ctx, ..., prefilter_summary=None, clean_pr_fast_path=False) -> tuple[str, str]`, `build_thread_reply_prompt(*, finding, reply_body, head_sha, repo_name="", context_excerpt="") -> tuple[str, str]`, `serialize_json_schema(schema) -> str`
- `anvil_review.policy`: `MAX_POLICY_FILE_BYTES`, `MAX_POLICY_TOTAL_BYTES`, `MAX_CONTRACT_FILE_BYTES`, `MAX_CONTRACT_TOTAL_BYTES`, `PolicyDocsConfig`, `ContractDocRule`, `CharterGateConfig`, `RepoPolicy`, `load_repo_policy(..., active_files=None) -> RepoPolicy`, `load_trusted_base_policy`, `resolve_contract_docs(repo, policy, active_files, *, max_contract_total_bytes=MAX_CONTRACT_TOTAL_BYTES, max_charter_bytes=MAX_POLICY_FILE_BYTES) -> RepoPolicy`
- `anvil_review.git_context`: `collect_function_context_diff(repo, base_ref, head_ref="HEAD", *, paths=None, max_bytes=16_384) -> str`, `is_safe_repo_relpath(path) -> bool`
- `anvil_review.models`: `STAGE_ORDER` (`("charter_gate", "explorer", ..., "verifier_judge")`), `Finding(..., contract_ref: str | None = None)`, `RoundRecord(..., status_reason: str = "")`, `StageTelemetry(prompt_chars=0, output_chars=0, ttft_s=None, turn_count=None, tool_call_count=None, input_tokens=None, cached_input_tokens=None, output_tokens=None, sandbox_setup_s=None, sandbox_teardown_s=None)` (`to_dict()`, `from_dict()`; pre-M1 artifacts without `telemetry` deserialize as `None` and contribute `0` to character totals in `profile_case_dir`)
- `anvil_review.profile`: `profile_case_dir(case_dir, *, round_number=None) -> dict[str, Any]`, `profile_eval_receipt(receipt_path, *, profile_name=None, top_n=5) -> dict[str, Any]`, `format_profile_text(report) -> str`
  - Case profile keys (`target_kind="case_dir"`): `waterfall` (`diff_collect_s`, `policy_load_s`, `context_pack_s`, `stage_0_total_s`, `stage_0_5_s` [optional `charter_gate` duration when run], `stage_1_s`, `stage_2_durations`, `stage_2_max_s` [max across all persisted Stage 2 specialists excluding `charter_gate`/`explorer`/`verifier_judge`, including failed/timed-out barriers, feeding `critical_path_s`], `stage_2_min_s` [completed `exit_code == 0` with non-empty output specialists only], `stage_2_straggler` [slowest completed specialist], `stage_2_barrier_skew_s` [skew across completed specialists], `stage_2_failed` [specialists with non-zero `exit_code` or empty output `telemetry.output_chars == 0`], `stage_3_s`, `verify_s`, `render_s`, `stage_4_total_s`, `critical_path_s`, `sum_stage_durations_s`), `tokens` (`total_prompt_chars`, `total_output_chars`, `total_input_tokens`, `total_cached_input_tokens`, `total_output_tokens`, `cache_hit_rate_pct`, `total_turns`, `total_tool_calls`, `total_sandbox_setup_s`, `total_sandbox_teardown_s`), `judge_efficiency` (`verified`, `dropped_judge`, `dropped_deterministic`, `suppressed`, `total_dropped`, `judge_drop_ratio`, `judge_drop_pct`), and `stages`. Multi-target CLI output wraps child reports under `{"schema_version": "1.0", "ok": true, "reports": [...]}`.
- `anvil_review.verify`: `CandidateClaim`, `PreFilterResult`, `PriorRoundContext`, `ThreadReplyVerdict`, `parse_candidate_claims(raw_output, *, stage_name="") -> tuple[str, list[CandidateClaim], list[DroppedFinding], list[str]]`, `prefilter_candidate_claims(specialist_outputs, *, repo, diff_ctx, repo_policy=None, expected_specialists=None, line_tolerance=3) -> PreFilterResult`, `format_prefilter_summary_markdown(result, *, clean_pr_fast_path=False) -> str`, `build_prior_round_context(verification_reports, *, latest_findings=None, extra_dropped=None) -> PriorRoundContext`, `compute_dropped_fingerprint(dropped) -> str`, `verify_judge_verdict(..., prior_dropped_findings=None) -> VerificationReport`, `verify_thread_reply_verdict(raw_output, *, repo, head_sha, finding=None) -> ThreadReplyVerdict`
- `anvil_review.render.render_case_bundle(case_dir, case, *, public_base_url=None) -> dict[str, str]`
- `anvil_review.harnesses.probe_harnesses() -> dict[str, dict[str, Any]]`
- `anvil_review.harnesses.HOST_HARNESS_RUN_ONLY_ERROR` & `reject_host_harness(*harness_names, stage_harnesses=None, harness_models=None, exc_type=ValueError) -> None`
- `anvil_review.sandbox.SandboxConfig(backend="local", openshell_binary="openshell", gateway=None, template=None, from_image=None, policy_path=None, providers=(), protected_sandboxes=(...), cpu=None, memory=None, workspace_dir="/sandbox/workspace")` & `OpenShellExecutor(config=None, *, sandbox_name=None, ..., teardown_max_polls=11, teardown_poll_interval_s=0.25)`
- `anvil_review.queue_store`: `REPLY_FINDING_REASON`, `DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR = 5`, `ReplyConcurrencyLimitError`, `is_reply_finding_reason(action_reason) -> bool`; `QueueStore`: `release_delivery(delivery_id) -> None`, `enqueue_job(..., allow_concurrent=False, max_concurrent_replies=5)`, `fail_interrupted_jobs() -> list[ReviewJob]`, `list_pending_interrupted_cleanups(*, limit=100) -> list[ReviewJob]`, `record_interrupted_cleanup_attempt(job_id, *, max_attempts=3) -> tuple[int, bool]`, `clear_interrupted_cleanup_pending(job_id) -> bool`, `set_job_check_run_id(job_id, check_run_id) -> bool`, `get_job_check_run_id(job_id) -> int | None` (`MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3`)
- `anvil_review.github_app`: `WebhookReviewCommentMetadata`, `extract_finding_fingerprint(text) -> str | None`, `is_trusted_bot_comment_author(comment_obj, *, bot_mention="@anvil-review") -> bool`, `extract_review_comment_metadata(payload, *, bot_mention="@anvil-review") -> WebhookReviewCommentMetadata`
- `anvil_review.coordinator`: `CoordinatorConfig(..., allow_unsandboxed_reviews=False, bot_mention="@anvil-review", ...)`, `CoordinatorStats(..., rejected_unsandboxed=0, ...)`, `is_reply_finding_job(job) -> bool`, `run_thread_reply_check(*, repo, head_sha, finding, reply_body, ...) -> dict[str, Any]`, `ReviewCoordinator.recover_interrupted(*, max_cleanup_attempts=3, should_stop=None) -> list[ReviewJob]`
- `anvil_review.github_publisher.GitHubReviewPublisher`: `on_interrupted(job) -> dict[str, Any]` (`VALID_CHECK_CONCLUSIONS` includes `"cancelled"`), `get_pull_request_review_comment(job, *, comment_id) -> dict[str, Any] | None`, `publish_review_comment_reply(job, *, comment_id, body) -> dict[str, Any]`
- `anvil_review.github_client.GitHubAppClient`: `list_check_runs(installation_id, repo_full_name, head_sha, *, check_name=None, app_id=None, filter_mode="all", per_page=100, max_pages=10) -> list[dict[str, Any]]`, `get_pull_request_review_comment(installation_id, repo_full_name, comment_id) -> dict[str, Any]`, `create_pull_request_review_comment_reply(installation_id, repo_full_name, pr_number, comment_id, *, body) -> dict[str, Any]`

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
- `validate_corpus_manifest(...) -> dict[str, Any]`, `validate_eval_receipt(...) -> dict[str, Any]`, `validate_comparison_receipt(...) -> dict[str, Any]`, `validate_case_dir(..., allow_host_delegated=False) -> dict[str, Any]`, `combine_validation_reports(reports) -> dict[str, Any]` (`anvil_review.validate`)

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
