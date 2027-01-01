# Python API and artifact schemas

Use these Python APIs when embedding `anvil-review` into custom tooling, CI runners, or evaluation harnesses. All core modules run on Python 3.12+ with zero third-party runtime dependencies. Installing the `[github]` extra (`cryptography>=42`) is required only for `RS256` GitHub App JWT signing.

For command-line flags, see the [CLI Reference](cli.md). For fail-closed security invariants, see [System Contracts](contracts.md).

## Quick start in Python

Most integrations call `run_review_pipeline`, validate the output directory with `validate_case_dir`, and summarize stage timings with `profile_case_dir`:

```python
from anvil_review.pipeline import run_review_pipeline
from anvil_review.profile import profile_case_dir
from anvil_review.validate import validate_case_dir

result = run_review_pipeline(
    repo=".",
    base_ref="origin/main",
    head_ref="HEAD",
    out_dir="../anvil-case",
    harness_name="claude",
    model="claude-opus-5-5",
    effort="medium",
)

validation = validate_case_dir("../anvil-case")
timings = profile_case_dir("../anvil-case")

print(
    result["summary"]["recommendation"],
    validation["ok"],
    timings["waterfall"]["critical_path_s"],
)
```

---

## Primary review entrypoint

`anvil_review.pipeline.run_review_pipeline` orchestrates all stages from git context collection (Stage 0) through deterministic verification and Case File persistence (Stage 4):

```python
from anvil_review.pipeline import run_review_pipeline

summary: dict[str, object] = run_review_pipeline(
    *,
    repo: str | Path,
    base_ref: str,
    head_ref: str = "HEAD",
    out_dir: str | Path,
    harness_name: str = "claude",
    model: str | None = None,
    effort: str | None = None,
    fallback_harness: str | None = None,
    fallback_model: str | None = None,
    fallback_effort: str | None = None,
    adjudicator_fallback_harness: str | None = None,
    adjudicator_fallback_model: str | None = None,
    adjudicator_fallback_effort: str | None = None,
    max_cost_usd: float | None = None,
    harness_models: dict[str, str] | None = None,
    stage_harnesses: dict[str, str] | None = None,
    stage_models: dict[str, str] | None = None,
    stage_efforts: dict[str, str] | None = None,
    allow_default_model: bool = False,
    tier: str = "auto",
    specialists: tuple[str, ...] | None = None,
    run_explorer: bool | None = None,
    run_evidence_provenance: bool = False,
    escalation_stage_model: str | None = None,
    generate_verification_plan: bool = False,
    repo_activity: str | None = None,
    timeout_s: int = 300,
    max_workers: int = 4,
    concurrency_preset: str = "auto",
    sandbox_backend: str = "local",
    no_tools: bool = False,
    pi_answer_reserve: int = 0,
    host_dir: str | Path | None = None,
    trust: str = "trusted",
)
```

The returned dictionary includes `summary` (`recommendation`, `blockers`, `should_fix`, `subtract`, `nits`, `dropped`), `verification_report` (`verified_findings`, `inline_findings`, `dropped_deterministic`, `dropped_judge`, and optional `verification_plan`), `status`, `status_reason`, `execution_mode` (`"cli"`, `"host"`, or `"mixed"`), `fallback_activated`, `diff_summary` (`risk_level`, `risk_reasons`, `labels`, `security_audit`, `fallback_activated`), `prefilter_report`, `clean_pr_fast_path`, and `timings`.

For local Pi reviews on `anvil/llm.primary`, pass `pi_answer_reserve=4096` to match the [CLI default](cli.md#pi-answer-limits-and-failures).
If you supply a Pi instance in `harness_instances`, set `PiHarness(answer_reserve=4096)` on that instance instead.
Check `diff_summary.stage_failures` for failed attempts, including those recovered by fallback.
An attempt with `error_code="output_budget_exhausted"` hit the provider's output limit.
An internal adapter exception sets `diff_summary.error_code="internal_error"` and fails the round.

---

## Core modules by subsystem

### Pipeline orchestration and setup

| Symbol | Module | Role |
| --- | --- | --- |
| `run_review_pipeline(...)` | `anvil_review.pipeline` | End-to-end multi-stage review execution and Case File output. |
| `classify_round_risk(diff_summary, *, prefilter_blockers=0)` | `anvil_review.pipeline` | Computes deterministic `"low"` or `"medium_high"` risk tier and reasons. |
| `resolve_concurrency_settings(...)` | `anvil_review.pipeline` | Resolves `max_workers`, preset, and local-endpoint warnings (`CONCURRENCY_PRESETS`). |
| `run_stage_group(...)` | `anvil_review.pipeline` | Executes a group of `StageSpec` items concurrently under sandbox custody and returns `StageGroupResult`. |
| `run_interactive_init(...)` | `anvil_review.init_wizard` | Interactive six-step TUI wizard backing `anvil-review init`. |
| `build_init_plan(config, ...)` / `apply_init_plan(plan, ...)` | `anvil_review.init_wizard` | Generates and atomically writes `.anvil-review.toml`, skills, and agent definitions. |
| `render_policy_toml(config)` | `anvil_review.init_wizard` | Renders and self-validates `.anvil-review.toml` content before writing. |

### Harnesses, sandboxing, and host delegation

| Symbol | Module | Role |
| --- | --- | --- |
| `probe_harnesses()` | `anvil_review.harnesses` | Detects local CLIs (`claude`, `codex`, `agy`, `pi`, `mock`) and capabilities. |
| `run_harness_doctor(...)` / `format_doctor_text(report)` | `anvil_review.doctor` | Runs zero-LLM headless MCP handshake probes, cold-launcher lint, routing/independence checks, pricing coverage audit, and opt-in `--canary`. |
| `reject_host_harness(*harness_names, ...)` | `anvil_review.harnesses` | Rejects `host` harness usage outside `run` with `HOST_HARNESS_RUN_ONLY_ERROR`. |
| `SandboxConfig(...)` / `OpenShellExecutor(...)` | `anvil_review.sandbox` | Configures fail-closed OpenShell `git archive` staging and teardown custody. |
| `HostSession` / `HostHarness` | `anvil_review.host_harness` | Manages pre-persistence exit-3 pause/resume work orders for `--harness host`. |
| `resolve_host_dir(...)` / `cleanup_host_dir(...)` | `anvil_review.host_harness` | Enforces disjoint out-of-repo `.host` directories and safe cleanup. |
| `tree_snapshot(repo)` | `anvil_review.host_harness` | Hashes tracked index, diffs, and untracked file bytes to detect mid-run mutations. |

### Git context, trusted-base policy, and prompts

| Symbol | Module | Role |
| --- | --- | --- |
| `collect_function_context_diff(repo, base_ref, head_ref="HEAD", ...)` | `anvil_review.git_context` | Collects bounded `git diff -W` function context (`max_bytes=16_384`). |
| `is_safe_repo_relpath(path)` | `anvil_review.git_context` | Rejects unsafe paths (`/`, `\`, `..`, NUL, control chars, `.git` segments). |
| `build_context_pack(repo, diff_ctx, ...)` | `anvil_review.context_pack` | Pre-stages file snapshots (`<= 400` lines), Diff-Rooted Impact Map, symbol `git grep` callers, and sibling tests. |
| `load_repo_policy(repo, base_ref, *, active_files=None)` | `anvil_review.policy` | Loads `.anvil-review.toml` (including `[defaults]` / `[defaults.tiers.*]`), `[policy_docs]`, and workflow names strictly from `base_sha`. |
| `parse_repo_review_defaults(raw, warnings)` / `resolve_merged_defaults_for_tier(user_cfg, repo_cfg, tier)` | `anvil_review.user_config` | Parses repository `[defaults]` with operator-only guardrails and merges global + repo + tier overrides without cross-harness leakage. |
| `resolve_contract_docs(repo, policy, active_files, ...)` | `anvil_review.policy` | Resolves `always_include` and matching `[[contract_docs]]` blobs at `base_sha`. |
| `classify_labels(policy, active_files)` | `anvil_review.policy` | Matches `active_files` against `[labels]` glob rules. |
| `RepoIndex(store)` / `build_repo_activity_summary(...)` | `anvil_review.repo_index` | Builds bounded (`4 KB`, `MAX_REPO_ACTIVITY_BYTES`) SQLite + optional FTS5 `<untrusted_repo_activity>` summaries. |
| `build_blind_shared_prefix(...)` / `build_stage_prompt(...)` | `anvil_review.prompts` | Assembles shared KV-cache prefixes while stripping `pr_body` from all blind stages. |

### Verification, schemas, rendering, and profiling

| Symbol | Module | Role |
| --- | --- | --- |
| `parse_candidate_claims(raw_output, ...)` | `anvil_review.verify` | Extracts structured `CANDIDATE_CLAIMS_JSON` arrays from Stage 2 Markdown outputs. |
| `prefilter_candidate_claims(specialist_outputs, ...)` | `anvil_review.verify` | Stage 2.5 zero-LLM grounding, suppression, `±3`-line dedup, and clean-PR routing (`PreFilterResult`). |
| `verify_judge_verdict(..., prior_dropped_findings=None)` | `anvil_review.verify` | Stage 4 deterministic path/blob/line/hunk/suppression/fingerprint gate returning `VerificationReport`. |
| `build_prior_round_context(...)` | `anvil_review.verify` | Collects open, resolved, suppressed, and dropped claims across rounds (`PriorRoundContext`). |
| `verify_thread_reply_verdict(raw_output, *, repo, head_sha, ...)` | `anvil_review.verify` | Enforces anti-sycophancy `file:line` unreachability linkage before withdrawing a finding. |
| `render_case_bundle(case_dir, case, *, public_base_url=None)` | `anvil_review.render` | Renders static `case.html`, `case.md`, `pr-comment.md`, and per-stage `reports/`. |
| `profile_case_dir(case_dir, *, round_number=None)` | `anvil_review.profile` | Computes critical-path waterfall, straggler skew, tokens, judge drop ratios, and `regressions` offline. |
| `detect_case_regressions(rnd)` | `anvil_review.profile` | Detects pre-turn CLI/MCP startup stalls, stage timeouts/fallbacks, parallel cold-cache stampedes, and unpriced cloud stages. |
| `profile_eval_receipt(receipt_path, *, profile_name=None, top_n=5)` | `anvil_review.profile` | Summarizes offline stage latencies, slowest cases, and latency/failure regressions across evaluation receipts. |

Core prompt schemas and data models in `anvil_review.prompts` and `anvil_review.models`:

- **Prompt schemas:** `CHARTER_GATE_SCHEMA`, `JUDGE_VERDICT_SCHEMA` (requires `contract_ref: string | null`), `THREAD_REPLY_SCHEMA`, `VERIFICATION_PLAN_SCHEMA`, serialized deterministically with `serialize_json_schema(schema)`.
- **Data models and findings:** `STAGE_ORDER`, `ReviewSummary`, `RoundRecord`, `StageArtifact`, and `StageTelemetry` in `anvil_review.models` (with `to_dict()` / `from_dict()`, defaulting pre-M1 absent telemetry to `None`), plus `Finding` (`contract_ref`), `DroppedFinding`, and `VerificationReport` in `anvil_review.verify`.

### GitHub App server and publisher

| Symbol | Module | Role |
| --- | --- | --- |
| `extract_review_comment_metadata(payload, ...)` | `anvil_review.github_app` | Extracts `pull_request_review_comment` reply context and finding markers. |
| `is_trusted_bot_comment_author(comment_obj, ...)` | `anvil_review.github_app` | Verifies trusted App bot authorship (`<slug>[bot]`) on finding parent comments. |
| `QueueStore` | `anvil_review.queue_store` | SQLite WAL queue for delivery idempotency, debouncing, concurrent reply cap (`5`), and crash recovery. |
| `ReviewCoordinator` | `anvil_review.coordinator` | Manages ephemeral checkouts, superseding in-flight cancellations, `reply_finding` jobs, and OpenShell guards. |
| `GitHubReviewPublisher` | `anvil_review.github_publisher` | Updates Check Runs, posts capped inline comments + thread replies, and applies `[labels]`. |
| `GitHubAppClient` | `anvil_review.github_client` | Redirect-safe GitHub REST client with lazy `RS256` JWT signing (`[github]` extra). |

### Top-level evaluation, comparison, and validation (`import anvil_review`)

These functions are re-exported directly from the top-level `anvil_review` package:

```python
import anvil_review
```

| Symbol | Underlying module | Purpose |
| --- | --- | --- |
| `run_evaluation(...)` / `run_ablation(...)` | `anvil_review.eval_harness` | Scores single profiles or multi-profile stage ablations against a corpus manifest. |
| `parse_candidate_spec(...)` / `load_candidate_matrix(...)` | `anvil_review.compare` | Parses CLI `KEY=VALUE` candidate specs or TOML/JSON comparison matrices. |
| `load_baseline_receipt_row(...)` | `anvil_review.compare` | Imports a frozen baseline row from a prior verified evaluation receipt. |
| `run_diff_comparison(...)` / `run_corpus_comparison(...)` | `anvil_review.compare` | Runs multi-candidate bakeoffs on one git diff or a frozen corpus. |
| `build_finding_overlap_matrix(...)` / `select_comparison_winner(...)` | `anvil_review.compare` | Clusters overlapping findings and chooses winners via configured thresholds. |
| `render_comparison_markdown(...)` / `render_comparison_html(...)` / `write_comparison_bundle(...)` | `anvil_review.compare` | Formats and writes `comparison.json`, `comparison.md`, and `comparison.html`. |
| `validate_corpus_manifest(...)` / `validate_eval_receipt(...)` / `validate_comparison_receipt(...)` / `validate_case_dir(...)` | `anvil_review.validate` | Zero-LLM validation gates returning scored pass/fail JSON reports. |
| `combine_validation_reports(reports)` | `anvil_review.validate` | Bundles multiple validation reports under `"reports"`. |
| `run_harness_doctor(...)` / `format_doctor_text(report)` | `anvil_review.doctor` | Audits local harnesses, headless MCP handshakes, launcher anti-patterns, and pricing coverage. |
| `detect_case_regressions(rnd)` / `profile_case_dir(...)` / `profile_eval_receipt(...)` | `anvil_review.profile` | Profiles Case Files and receipts offline and detects execution regressions. |

---

## Versioned artifact schemas (`schema_version = "1.0"`)

All persisted JSON receipts carry `"schema_version": "1.0"` and pass through linear-time secret redaction (`redact_data`).

### Case File layout (`case.json` and `rounds/round-NN/round.json`)

Each Case File stores case metadata in `case.json` and per-push rounds in `rounds/round-NN/round.json`:

```json
{
  "schema_version": "1.0",
  "case_id": "owner-repo-pr-12",
  "title": "Pull request #12",
  "rounds": [
    {
      "round_number": 1,
      "status": "completed",
      "status_reason": "",
      "execution_mode": "cli",
      "tier": "standard",
      "summary": {
        "recommendation": "Changes Requested",
        "blockers": 0,
        "should_fix": 0,
        "subtract": 0,
        "nits": 0,
        "dropped": 0
      },
      "verification_report": {
        "verified_findings": [],
        "dropped_deterministic": [],
        "dropped_judge": []
      }
    }
  ]
}
```

Round records also store Stage 0–4 timings, `StageTelemetry` token/TTFT counters (`telemetry` inside each `StageArtifact`), `security_audit` checks, and `SandboxReceipt` teardown custody fields.

### Model comparison receipt (`comparison.json`)

Comparison runs emit `comparison.json` with `"kind"` set to either `"diff_comparison"` or `"corpus_comparison"`:

- **Common fields:** `schema_version`, `kind`, `created_at`, `status` (`"measured"`, `"mock"`, or `"failed"`), `title`, `baseline`, `candidates`, and `decision` (`status`, `gate_passed`, `recommended_candidate`, `clean_candidates`, `degraded_candidates`).
- **Single-diff comparisons (`"diff_comparison"`):** Add `target` (`repo_name`, `base_sha`, `head_sha`, `merge_base_sha`, `changed_files`), `adjudication`, and `finding_overlap` (`clusters`, `pairwise_vs_baseline`).
- **Corpus comparisons (`"corpus_comparison"`):** Add `independent_judge`, `harness_versions`, `corpus`, `thresholds`, and `candidate_details`.

### Validation scorecard JSON

Every `validate_*` function returns one scorecard dictionary (multiple targets combine under a top-level `"reports"` array via `combine_validation_reports`):

```json
{
  "schema_version": "1.0",
  "ok": true,
  "target_kind": "eval_receipt",
  "target_path": "v1-ablation-receipt.json",
  "passed_count": 11,
  "failed_count": 0,
  "checks": [
    {
      "id": "precision_pct",
      "name": "precision_pct >= 75",
      "passed": true,
      "detail": "observed=96%"
    }
  ],
  "metadata": {}
}
```

### Offline profiler output (`profile_case_dir`)

Calling `profile_case_dir` returns `status_reason`, `stage_failures`, `waterfall`, `tokens`, `cost`, `judge_efficiency`, `regressions`, and `stages`.

| Waterfall key | Meaning |
| --- | --- |
| `stage_0_total_s` | Sum of `diff_collect_s`, `policy_load_s`, and `context_pack_s`. |
| `stage_0_5_s` | Optional Stage 0.5 `charter_gate` duration when enabled. |
| `stage_1_s` | Stage 1 `explorer` duration (`deep` or opt-in runs). |
| `stage_2_max_s` / `stage_2_min_s` | Slowest all-specialist barrier (including failed stages) vs. fastest completed specialist. |
| `stage_2_straggler` / `stage_2_barrier_skew_s` | Name and delay skew (`max - min`) of the slowest completed specialist. |
| `stage_2_provenance_s` | Optional isolated `evidence_provenance` duration. |
| `stage_3_s` | Stage 3 `verifier_judge` duration. |
| `stage_4_total_s` | Sum of `verify_s` and `render_s`. |
| `critical_path_s` / `sum_stage_durations_s` | End-to-end barrier latency vs. total CPU/wall time across all stages. |
