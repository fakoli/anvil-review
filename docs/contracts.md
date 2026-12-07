# Anvil Review — System Contracts & Invariants

This document specifies the formal engineering, security, verification, serving, and benchmarking contracts enforced by `anvil-review`. Unless marked optional, every contract below fails closed and is covered by automated offline unit tests in `tests/`.

---

## 1. Runtime, Packaging & Dependency Boundary Contract

- **Files:** [`pyproject.toml`](../pyproject.toml), [`src/anvil_review/cli.py`](../src/anvil_review/cli.py), [`src/anvil_review/github_client.py`](../src/anvil_review/github_client.py)
- **Stdlib-only core (`dependencies = []`):** All local review, Case File rendering, webhook signature checking, loopback HTTP serving, SQLite WAL queueing, corpus evaluation, multi-model comparison, and deterministic validation commands MUST execute on Python `>= 3.12` with zero third-party runtime packages installed.
- **Optional `[github]` extra boundary:** `cryptography>=42` is declared solely under `[project.optional-dependencies] github` and imported lazily inside `_sign_rs256` in `github_client.py` only when signing GitHub App `RS256` JWTs.
- **Return-value purity:** Library modules return structured dicts/dataclasses and never rely on stdout printing side effects; `cli.py` owns stdout/stderr formatting and process exit codes (`0` = success, `1` = execution/gate failure, `2` = invalid arguments, schema, or model-pinning violation).

---

## 2. CLI Harness Confinement & OpenShell Custody Contract

- **Files:** [`src/anvil_review/harnesses.py`](../src/anvil_review/harnesses.py), [`src/anvil_review/sandbox.py`](../src/anvil_review/sandbox.py), [`src/anvil_review/pipeline.py`](../src/anvil_review/pipeline.py)
- **Strict stdin-only prompts:** Prompts are delivered exclusively via `stdin` (NDJSON envelope for `agy`, formatted prompt text for `claude`, `codex`, `pi`) so large diffs cannot exhaust OS `ARG_MAX` or leak into `ps` process listings.
- **Allowlisted subprocess environments:** `build_sanitized_env` forwards only explicit per-harness runtime variables (`_SAFE_ENV_KEYS` plus `LC_*`), stripping ambient repository/cloud tokens such as `GITHUB_TOKEN`, webhook secrets, and API credentials unless explicitly bound.
- **Read-only harness flags:** Each CLI adapter runs with write/mutation/extension features disabled (`claude --permission-mode plan --tools Read,Glob,Grep --strict-mcp-config --restricted/--setting-sources user`, `codex exec --sandbox read-only --ephemeral --color never --json --ignore-rules -c features.hooks=false -c features.plugins=false` plus `--skip-git-repo-check -C <workspace_dir>` when running inside OpenShell's `.git`-free staged containers, `agy --mode plan --sandbox`, `pi -p --no-session --tools read,grep,find,ls --no-extensions --no-skills --no-approve`).
- **Process-group isolation (`LocalExecutor`):** Each local stage runs in its own session/process group (`start_new_session=True`), cancels via `SIGTERM` then `SIGKILL` on timeout or superseding cancellation, and records `SandboxReceipt`.
- **Fail-closed OpenShell execution (`OpenShellExecutor`):**
  - Verifies `openshell` binary, policy file existence, and `openshell status -o json` (`status == "connected"`) upfront; **never** silently falls back to `local`.
  - Sanitizes `SandboxConfig` CLI option tokens (`gateway`, `template`, `from_image`, `cpu`, `memory`, `providers`, `policy_path`), forbids combining `template` with `from_image` or `cpu`/`memory`, and normalizes `workspace_dir` (default `/sandbox/workspace`, requiring a leading `/` and rejecting root `/`, `..`, `\`, `.git`, and control characters).
  - Rejects `WORKTREE` mode, packages `<ref>^{tree}` strictly via `git archive --format=tar`, records `staged_archive_sha256`, extracts with `filter="data"` under `staged/<workspace_name>`, verifies `.git` is absent, and uploads to the parent of `workspace_dir` (`/sandbox`).
  - Enforces OpenShell's 19-character sandbox name limit (`anvil-rev-<8hex>`) and blocks protected sandbox names (`DEFAULT_PROTECTED_SANDBOXES`: `default`, `main`, `prod`, `production`, `durable`, `shared`, and tokens `primary`, `live`).
  - Rejects secret-looking stage env keys (`AUTHORIZATION` exact case-insensitive, or containing `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIAL`); narrows stage env to `LANG`, `LC_ALL`, `LC_CTYPE`, `PI_OFFLINE` while routing credentials through `--openshell-provider`.
  - Enforces `stop` + `delete` + `get -o json` verification on teardown (with bounded polling across transient `terminating`, `deleting`, and `stopping` phases); incomplete custody sets `custody_verified = False` and forces round `status = "degraded"` (automatically downgrading `"Approve"` to `"Comment"`).
- **Structural `host` harness confinement:** `host` stays outside `_REGISTRY`; `reject_host_harness` fails fast with exit code `2` (`HOST_HARNESS_RUN_ONLY_ERROR`) across `serve`, `eval`, `compare`, and `run` in this release.
- **Cooperative `run` interrupt teardown:** Main-thread `SIGINT`/`SIGTERM` handlers forward a threading `cancel_event` to `run_review_pipeline` so active local subprocess groups and OpenShell sandboxes tear down cleanly; the first `SIGINT` or `SIGTERM` restores its prior handler (a second Ctrl-C unwinds via `KeyboardInterrupt` preserving `finally` cleanup, while a second `SIGTERM` with the default handler terminates immediately if OpenShell teardown hangs).
- **Gateway-owned OpenShell templates (`examples/openshell/`):** Default-deny `review-policy.yaml` (`include_workdir: false`, `network_policies: {}`) pairs with L7 provider profiles enforcing `allow_uninspected_credentials: false` and `enforcement: enforce`.

---

## 3. Blind Separation-of-Duties & Trusted-Base Policy Contract

- **Files:** [`src/anvil_review/git_context.py`](../src/anvil_review/git_context.py), [`src/anvil_review/context_pack.py`](../src/anvil_review/context_pack.py), [`src/anvil_review/policy.py`](../src/anvil_review/policy.py), [`src/anvil_review/prompts.py`](../src/anvil_review/prompts.py)
- **Merge-base diffing & Round 2+ delta fallback:**
  - Always diffs `merge_base(base, head)...head` (read-only) so unrelated `base` advances never pollute the PR diff, keeping `collect_diff_context` `-U3` hunk boundaries exact for Stage 4 `inline_eligible` verification while `collect_function_context_diff` (`-W`, `MAX_FUNCTION_CONTEXT_BYTES = 16_384`, 15s per-git-call timeout, with `-M` rename-preserving pathspec resolution) serves Stage 0 large-file context independently via UTF-8 byte budgeting (`_budget_diff_bytes`: whole hunks only, non-doc code prioritized ahead of docs, manifest footer counted within `max_bytes`, returning `""` when no whole hunk fits in which case Stage 0 explicitly lists `skipped_large_files`).
  - Enforces `MAX_DIFF_CHARS = 120_000` along hunk boundaries without cutting mid-hunk, prioritizing source files ahead of lockfiles and generated outputs and surfacing skipped paths in a `Diff Budget Notice`.
  - On Round 2+, checks `merge-base --is-ancestor prior_head head`; on rebases/amendments/force-pushes, falls back to `rebased_fallback` with `git range-diff` instead of crashing.
- **Bounded Stage 0 Context Pack (`context_pack.py`):**
  - Pre-stages modified small files (`MAX_SNAPSHOT_LINES = 250`, `MAX_SNAPSHOT_TOTAL_BYTES = 24_576`, prioritizing non-doc source files ahead of `.md`/`.rst`/`.txt`/`.adoc`), `git diff -W` large-file context (`MAX_FUNCTION_CONTEXT_BYTES = 16_384`), stdlib `ast`/regex modified-symbol `git grep` callers (`MAX_GREP_MATCHES = 20`, `MAX_GREP_BYTES = 12_288`, `MAX_SYMBOLS = 16`), and sibling test files with `--literal-pathspecs`, `ls-tree` path verification, symlink/traversal rejection (`is_safe_repo_relpath`), blob size caps (`> 256 KB`), binary skipping, and graceful degradation on synthetic non-git repos or Stage 0 parser/runtime failures.
  - Stage 0 uses the router's true `active_files` (never falling back to all `changed_files` on explicit non-`auto` tiers), enforces `is_generated_or_lockfile`, and applies `RepoPolicy.is_ignored` to every non-high-risk path (exempting router-classified `high_risk_files` only from `ignore_paths`).
  - Neutralizes breakout tags (`<untrusted_repo_context>`, `<untrusted_repo_policy>`) and control characters, fences snippets dynamically (`max(3, max_backticks + 1)`), and wraps the pack inside `<untrusted_repo_context source="stage0" head="...">...</untrusted_repo_context>`.
- **Trusted `base_sha`-only policy reads:** `load_trusted_base_policy` reads `.anvil-review.toml`, `.github/workflows/*.{yml,yaml}`, `AGENTS.md`, and `CONTRIBUTING.md` **exclusively from `base_sha`** via `git ls-tree` and `git show`, skipping symlinks and non-regular blobs and capping prose excerpts (`MAX_POLICY_FILE_BYTES = 8192`, `MAX_POLICY_TOTAL_BYTES = 16384`). Untrusted PR head commits cannot inject ignore rules, suppressions, or review instructions.
- **Delimited untrusted data:** Repo policy prose and workflow filenames are stripped of control characters/tag injections and wrapped inside `<untrusted_repo_policy source="base_sha" sha="...">...</untrusted_repo_policy>`, with sorted `policy_excerpts` keys.
- **Blind critic, canonical prefix & deterministic serialization:** Stage 2 specialists and Stage 3 `verifier_judge` share an identical leading `build_blind_shared_prefix` block placed ahead of any `explorer_dossier`, canonically `sorted(...)` `specialist_reports`, and per-stage `## System Role` instructions in `_format_role_and_prompt` stdin payloads (trading role-first framing for cross-stage prompt/KV-prefix cache reuse across `claude`, `codex`, `agy`, `pi`, and `mock` transports, mitigated by single-line `_sanitize_policy_inline` sanitization on header scalars—`changed_files`, diff-budget paths, refs, and Explorer `title`—and dynamic backtick fencing `markdown_code_fence` across Stage 0 Context Pack blocks, `## Diff Stat`, `## Commits`, `## Incremental Delta`, and `## Full Diff Against Base`, while Stage 1/2 dossiers and specialist reports are injected as structured Markdown for Stage 3 synthesis), `serialize_json_schema` produces `sort_keys=True` compact JSON schemas, and both stages receive zero PR prose (`pr_body` is ignored by `build_stage_prompt`) and zero PR title / commit-log rationale, defending against framing-bias injection ([arXiv:2603.18740](research-and-references.md)).

---

## 4. Explicit Operator-Only Model Pinning & Telemetry Contract

- **Files:** [`src/anvil_review/harnesses.py`](../src/anvil_review/harnesses.py), [`src/anvil_review/pipeline.py`](../src/anvil_review/pipeline.py), [`src/anvil_review/compare.py`](../src/anvil_review/compare.py)
- **Operator-only source:** Model, harness, and reasoning-effort bindings originate strictly from operator CLI flags or operator environment variables (`ANVIL_REVIEW_MODEL`, `ANVIL_REVIEW_MODEL_<HARNESS>`) — never from `.anvil-review.toml` or repository files.
- **Deterministic precedence per `(stage, resolved_harness)`:**
  1. `--stage-model STAGE=MODEL`
  2. `--harness-model HARNESS=MODEL` / `ANVIL_REVIEW_MODEL_<HARNESS>`
  3. `--model MODEL` / `ANVIL_REVIEW_MODEL` (scoped strictly to the default `--harness` so mixed-harness overrides never inherit an incompatible model string).
- **Fail-closed unpinned guard:** Non-`mock` LLM stages reject execution with exit code `2` unless every active stage resolves an explicit model or `--allow-default-model` is set (`skip` tier makes zero LLM calls and does not trigger this check).
- **Token hygiene & telemetry trust boundary:** `validate_model_name` / `validate_effort_name` reject empty values, leading `-` flags, whitespace, and control characters. Runtime-reported `resolved_model` metadata is recorded in `round.json`, eval receipts, and Case File reports. Structured `StageTelemetry` extraction is gated by `_uses_json_output` on `ClaudeHarness` (`--output-format json`, used on schema'd stages such as `verifier_judge`), `CodexHarness` (`exec --json` JSONL events), and `AgyHarness` (`--output-format stream-json`); plain-text harnesses and stages (`claude --output-format text`, `pi`) record only duration, character counts, and sandbox timings without parsing stdout as CLI telemetry, preventing untrusted diff prose from spoofing usage counters. (When `CodexHarness` or `AgyHarness` streams line-delimited JSON objects, structured telemetry extraction trusts recognized CLI event types and counts wrapped event fields.)

---

## 5. Stage 3 Verdict JSON Schema & Stage 4 Deterministic Gate Contract

- **Files:** [`src/anvil_review/prompts.py`](../src/anvil_review/prompts.py), [`src/anvil_review/verify.py`](../src/anvil_review/verify.py)
- **Typed Stage 3 output:** `verifier_judge` must emit a single JSON object matching `JUDGE_VERDICT_SCHEMA` (`schema_version = "1.0"`, `recommendation` in `{"Approve", "Changes Requested", "Comment"}`, `summary_markdown`, `findings`, `dropped_findings`).
- **Deterministic verification (`verify_judge_verdict`):**
  1. Parses direct/fenced/extracted JSON up to `_MAX_JUDGE_OUTPUT_CHARS = 2_000_000`; invalid individual findings are demoted to `dropped_deterministic` without discarding valid siblings.
  2. Normalizes paths via `_normalize_finding_path` (rejecting `/`, `\`, NUL, `..`, `.git`, Windows drive letters).
  3. Verifies actual git blob existence (`head_sha` for `RIGHT`, `merge_base_sha` / `base_sha` with rename support for `LEFT`), regular non-symlink status, non-binary/non-empty content, and `1 <= line_start <= line_end <= line_count`.
  4. Marks `inline_eligible` only when lines map inside parsed unified diff hunks (preventing GitHub Review API HTTP `422` failures).
  5. Computes shift-resilient `SHA-256[:32]` fingerprints, deduplicates overlapping findings (`(-SEVERITY_RANK, orig_idx)`), applies ReDoS-guarded `.anvil-review.toml` `[[suppressions]]`, computes cross-round status (`new`, `persisting`, `resolved`), caps inline PR comments at `max_inline_comments` (default `5`), and enforces recommendation safety (`blockers > 0` upgrades to `"Changes Requested"`; `"Changes Requested"` with zero active blockers/should_fix and dropped/suppressed claims downgrades to `"Comment"`).

---

## 6. Case File Durability, Secret Redaction & Static Serving Contract

- **Files:** [`src/anvil_review/case_store.py`](../src/anvil_review/case_store.py), [`src/anvil_review/redact.py`](../src/anvil_review/redact.py), [`src/anvil_review/render.py`](../src/anvil_review/render.py), [`src/anvil_review/github_app.py`](../src/anvil_review/github_app.py)
- **Concurrency & atomicity:** Case mutations acquire an advisory `.case.lock` (`fcntl.flock` / `msvcrt.locking`) and write via temp file + `fsync` + `os.replace`. Read-only offline inspection (`case_store.read_case` / `anvil-review profile`) reads `case.json` without creating `.case.lock`, relying on atomic `os.replace` writes so read-only bundles are never mutated.
- **Mandatory linear-time redaction:** Persisted `case.json`, `round.json`, Markdown/HTML reports, comparison bundles, and CLI error envelopes pass through `redact_data` / `redact_text` (PEM keys, Bearer/Authorization headers, URL userinfo, GitHub/AWS/OpenAI/Anthropic/Gemini tokens, JWTs, sensitive mapping keys).
- **Hardened loopback HTTP server (`anvil-review serve`):**
  - Binds `127.0.0.1` by default (non-loopback requires explicit `--allow-non-loopback`).
  - Optional split-port `--cases-bind-port` serves only read-only `/cases/...` and `/healthz` (enabling Cloudflare Access protection cleanly separated from `/webhook`).
  - Blocks path traversal, encoded slashes/NULs, dotfiles, and symlink escapes; sets `Content-Security-Policy` (zero-JS), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`, and `X-Frame-Options: DENY`.

---

## 7. GitHub App Webhook, WAL Coordinator & Publisher Contract

- **Files:** [`src/anvil_review/github_app.py`](../src/anvil_review/github_app.py), [`src/anvil_review/queue_store.py`](../src/anvil_review/queue_store.py), [`src/anvil_review/coordinator.py`](../src/anvil_review/coordinator.py), [`src/anvil_review/github_client.py`](../src/anvil_review/github_client.py), [`src/anvil_review/github_publisher.py`](../src/anvil_review/github_publisher.py)
- **Webhook intake:** Enforces `DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576`, constant-time `X-Hub-Signature-256` HMAC-SHA256 verification, `X-GitHub-Delivery` idempotency, draft/bot filtering, `@anvil-review` mention triggers, and `#anvil-review:ignore` opt-out suppression. Returns `202 Accepted` immediately while processing asynchronously. Pre-body rejections (`413`, framing `400`, unknown paths) use a bounded lingering close (16 MiB / 2 s discard after half-close) so clients read the status instead of a TCP reset.
- **SQLite WAL queue & supersede-in-flight:** `QueueStore` tracks per-PR debounce and cancels older in-flight subprocess groups / OpenShell sandboxes (`supersede_in_flight`) whenever a newer `synchronize` head SHA arrives. Deployment assumes one `anvil-review serve` instance per `--db-path`.
- **Crash-resilient startup recovery & durable Check Run IDs:** Before launching worker threads, `serve` calls `ReviewCoordinator.recover_interrupted()` (`QueueStore.fail_interrupted_jobs()` + `QueueStore.list_pending_interrupted_cleanups()`), marking leftover `running` rows `failed` (`"interrupted: server restarted"`, never auto-requeueing) and invoking `ReviewPublisher.on_interrupted(job)` (with up to `MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3` persisted retry attempts via `record_interrupted_cleanup_attempt` across restarts) to close orphaned Check Runs with conclusion `"cancelled"` via `review_jobs.check_run_id` (falling back to `GitHubAppClient.list_check_runs` filtered to incomplete runs matching `check_name`, own numeric `app.id`, and matching `external_id == job.job_id` or absent `external_id`, or strictly `external_id == job.job_id` when `app_id` is non-numeric). Recovery errors are caught and logged redacted so transient GitHub API failures never crash-loop startup. If `serve` terminated abruptly via `SIGKILL`, inspect `openshell sandbox list` and delete orphaned `anvil-rev-*` sandboxes manually.
- **Isolated checkouts & all-PR OpenShell fail-closed guard:** `DefaultGitCheckoutManager` stages ephemeral `git clone --no-checkout` + detached `HEAD` checkouts (never mutating shared `git worktree` state). All non-mock `serve` PR reviews require `--sandbox-backend openshell` unless `--allow-unsandboxed-reviews` is explicitly set (only all-`mock` stage configurations are exempt); `build_serve_runtime` (`serve` and `--check-config`) exits `2`, and `ReviewCoordinator._execute_job` enforces defense-in-depth `external_review_requires_openshell` (`CoordinatorStats.rejected_unsandboxed`).
- **Redirect-safe REST client & compact PR output:** `GitHubAppClient` rejects HTTP redirects carrying `Authorization` headers and enforces HTTPS (or loopback HTTP for tests). `GitHubReviewPublisher` updates Check Runs (`queued` -> `in_progress` -> `completed`), posts up to `max_inline_comments` verified `COMMENT` inline items (cleanly falling back to summary-only on HTTP `422`), and maintains one compact living summary comment keyed by `<!-- anvil-review:case=<case_id> -->`.

---

## 8. Evaluation, Model Comparison & Deterministic Validation Contract

- **Files:** [`src/anvil_review/eval_harness.py`](../src/anvil_review/eval_harness.py), [`src/anvil_review/compare.py`](../src/anvil_review/compare.py), [`src/anvil_review/validate.py`](../src/anvil_review/validate.py), [`benchmarks/corpus.json`](../benchmarks/corpus.json), [`benchmarks/v1-ablation-receipt.json`](../benchmarks/v1-ablation-receipt.json)
- **Balanced cleanroom corpus:** Default quality gates require `>= 15` defect PRs, `>= 5` clean zero-defect controls, disjoint defect/clean targets, SHA-256 `corpus_digest` verification, and zero `fix_sha` leakage into reviewed refs/branches (`--check-repos`).
- **Scoring integrity & independent judging:** `recall_pct` measures strictly pre-annotated ground-truth `expected_defects`; clean controls are never adjudicated (`clean_pr_fpr_pct` stays raw). Cross-family adjudication (`--adjudicate-unmatched` / `--adjudicate`) enforces `validate_judge_independence` so no model family grades its own outputs.
- **Frozen baseline parity (`--baseline-receipt`):** Comparing challenger models against the checked-in `claude-opus-5-5` `v2.1` receipt (`benchmarks/v1-ablation-receipt.json`: `P=96%`, `R=61%`, `F1=74%`, `FPR=0%`, `p50=130s`) requires exact `corpus.digest == manifest.corpus_digest` matching and preserves `"mock"` status tagging whenever any mock candidate is included.
- **Deterministic winner selection & validation gates:** `select_comparison_winner` filters to gate-passing candidates (`precision_pct >= 75`, `recall_pct >= 50`, `clean_pr_fpr_pct <= 10`, `p50_latency_s <= 360`, `failed_cases <= 0`, zero degraded cases/adjudication errors), ranks by `(f1_pct, precision_pct, -clean_pr_fpr_pct, recall_pct, -p50_latency_s)`, and retains the incumbent baseline on ties. `anvil-review validate` re-verifies receipts, Case File custody, and secret redaction offline with zero LLM calls.
