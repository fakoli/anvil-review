# Anvil Review — System Contracts & Invariants

This document specifies the formal engineering, security, verification, serving, and benchmarking contracts enforced by `anvil-review`. Unless marked optional, every contract below fails closed and is covered by automated offline unit tests in `tests/`.

---

## 1. Runtime, Packaging & Dependency Boundary Contract

- **Files:** [`pyproject.toml`](../pyproject.toml), [`src/anvil_review/cli.py`](../src/anvil_review/cli.py), [`src/anvil_review/github_client.py`](../src/anvil_review/github_client.py)
- **Stdlib-only core (`dependencies = []`):** All local review, interactive `init` setup, Case File rendering, webhook signature checking, loopback HTTP serving, SQLite WAL queueing, corpus evaluation, multi-model comparison, and deterministic validation commands MUST execute on Python `>= 3.12` with zero third-party runtime packages installed.
- **Safe `init` template deployment (`init_wizard.py`):** Generated `.anvil-review.toml` files self-validate through `_parse_policy_toml` with zero warnings before touching disk; `apply_init_plan` writes atomically, skips differing existing files unless `--force` is passed, and unlinks symlinks rather than writing through to symlink targets.
- **Optional `[github]` extra boundary:** `cryptography>=42` is declared solely under `[project.optional-dependencies] github` and imported lazily inside `_sign_rs256` in `github_client.py` only when signing GitHub App `RS256` JWTs.
- **Return-value purity:** Library modules return structured dicts/dataclasses and never rely on stdout printing side effects; `cli.py` owns stdout/stderr formatting and process exit codes (`0` = success, `1` = execution/gate failure, `2` = invalid arguments, schema, `HostProtocolError`, or model-pinning violation, `3` = `run` paused `awaiting_host` with pending/stale work orders).

---

## 2. CLI Harness Confinement & OpenShell Custody Contract

- **Files:** [`src/anvil_review/harnesses.py`](../src/anvil_review/harnesses.py), [`src/anvil_review/sandbox.py`](../src/anvil_review/sandbox.py), [`src/anvil_review/pipeline.py`](../src/anvil_review/pipeline.py)
- **Strict stdin-only prompts:** Prompts are delivered exclusively via `stdin` (NDJSON envelope for `agy`, formatted prompt text for `claude`, `codex`, `pi`) so large diffs cannot exhaust OS `ARG_MAX` or leak into `ps` process listings.
- **Allowlisted subprocess environments:** `build_sanitized_env` forwards only explicit per-harness runtime variables (`_SAFE_ENV_KEYS` plus `LC_*`), stripping ambient repository/cloud tokens such as `GITHUB_TOKEN`, webhook secrets, and API credentials unless explicitly bound.
- **Read-only harness flags:** Each CLI adapter runs with write/mutation/extension features disabled (`claude --permission-mode plan --tools Read,Glob,Grep --strict-mcp-config --restricted/--setting-sources user`, `codex exec --sandbox read-only --ephemeral --color never --json --ignore-rules -c features.hooks=false -c features.plugins=false -c features.memories=false -c mcp_servers={}` plus `--skip-git-repo-check -C <workspace_dir>` when running inside OpenShell's `.git`-free staged containers, `agy --mode plan --sandbox`, `pi -p --no-session --mode json --tools read,grep,ls --no-extensions --no-skills --no-approve`).
- **Process-group isolation & detached local worktree (`LocalExecutor`):** Each local stage runs in its own session/process group (`start_new_session=True`), cancels via `SIGTERM` then `SIGKILL` on timeout or superseding cancellation, and records `SandboxReceipt`. When reviewing a non-`WORKTREE` commit that differs from the repository's checked-out `HEAD`, `LocalExecutor.prepare()` stages a temporary detached git worktree (`git worktree add --detach`) for `head_sha` and removes it cleanly in `finally` custody teardown (`diff_summary.local_worktree_staged = True`).
- **Fail-closed OpenShell execution (`OpenShellExecutor`):**
  - Verifies `openshell` binary, policy file existence, and `openshell status -o json` (`status == "connected"`) upfront; **never** silently falls back to `local`.
  - Sanitizes `SandboxConfig` CLI option tokens (`gateway`, `template`, `from_image`, `cpu`, `memory`, `providers`, `policy_path`), forbids combining `template` with `from_image` or `cpu`/`memory`, and normalizes `workspace_dir` (default `/sandbox/workspace`, requiring a leading `/` and rejecting root `/`, `..`, `\`, `.git`, and control characters).
  - Rejects `WORKTREE` mode, packages `<ref>^{tree}` strictly via `git archive --format=tar`, records `staged_archive_sha256`, extracts with `filter="data"` under `staged/<workspace_name>`, verifies `.git` is absent, and uploads to the parent of `workspace_dir` (`/sandbox`).
  - Enforces OpenShell's 19-character sandbox name limit (`anvil-rev-<8hex>`) and blocks protected sandbox names (`DEFAULT_PROTECTED_SANDBOXES`: `default`, `main`, `prod`, `production`, `durable`, `shared`, and tokens `primary`, `live`).
  - Rejects secret-looking stage env keys (`AUTHORIZATION` exact case-insensitive, or containing `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIAL`); narrows stage env to `LANG`, `LC_ALL`, `LC_CTYPE`, `PI_OFFLINE` while routing credentials through `--openshell-provider`.
  - Enforces `stop` + `delete` + `get -o json` verification on teardown (with bounded polling across transient `terminating`, `deleting`, and `stopping` phases); incomplete custody sets `custody_verified = False` and forces round `status = "degraded"` (automatically downgrading `"Approve"` to `"Comment"`).
- **Shared per-round OpenShell sandbox & stage-group barrier:** During `run_review_pipeline`, `OpenShellExecutor.prepare(...)` creates and uploads the `.git`-stripped `git archive <head_sha>` snapshot once per round (rejecting mid-round `head_sha` or `cwd` changes):
    - Stage 1, parallel Stage 2 (`max_workers > 1`), and Stage 3 share `/sandbox/workspace` across `sandbox exec` calls under each CLI harness's read-only flags, trading per-stage container startup for single-round upload and teardown latency.
    - Non-duplicated `sandbox_setup_s`/`sandbox_teardown_s` telemetry and `shared_sandbox` metadata attach to `sandbox_receipt` when a sandbox was created.
    - `cleanup()` runs one `stop` + `delete` + `get -o json` custody teardown at round end or immediately on `cancel_event`. Standalone `OpenShellExecutor.execute(...)` keeps single-shot create/upload/exec/teardown behavior.
- **Structural `host` harness confinement & pause/resume protocol ([`host_harness.py`](../src/anvil_review/host_harness.py)):**
  - `host` stays outside `_REGISTRY`; `reject_host_harness` fails fast with exit code `2` (`HOST_HARNESS_RUN_ONLY_ERROR`) across `serve`, `eval`, and `compare`. Only `anvil-review run` permits `host`.
  - **Operator-trusted inputs & disjoint paths only:** `host` rejects `--trust untrusted` and `--sandbox-backend openshell` (exit `2`), and `resolve_host_dir` rejects in-repo `--out`, regular-file `--host-dir`, and any `--host-dir` inside, equal to, or enclosing `--repo` or `--out` (exit `2`). Interactive host runtimes may auto-load working-tree agent/skill config from `HEAD` rather than `base_sha`.
  - **Pre-persistence exit `3` & strict protocol validation:** Missing or stale host answers emit `status="awaiting_host"` JSON (exit `3`) with work orders (`tasks/<stage>.{md,json}`, role & canonical `JUDGE_VERDICT_SCHEMA` before the diff) **before** creating/mutating `case.json` or `round.json` or running `--public-base-url` rendering. `HostProtocolError` (disjoint from `ValueError`/`RuntimeError`/`OSError`/`HarnessError`, mapped to exit `2`) wraps IO/JSON failures, unsafe stage names, symlink escapes (`_resolve_safe_host_file`), mismatched `prompt_sha256`/required `model`/required `effort`, empty answer bodies, `resolve_stage` plan mismatches (`planned_stages`, `stage_harnesses`, `stage_models`, `stage_efforts`), and `session.json` schema/binding mismatches on resume.
  - **Content-verified tree guard & safe cleanup:** `tree_snapshot()` strips `GIT_*` env vars, passes `--no-optional-locks`, and hashes `HEAD`, `git status -z`, `git ls-files -s`, `git diff --binary`, and untracked file bytes; any working-tree mutation aborts the round (`status="failed"`, `"working tree changed during host-delegated review"`). Host work orders preserve `<host-dir>` across `awaiting_host`, `HostProtocolError`, and unexpected pre-persistence exceptions; post-persistence `cleanup_host_dir` / `HostSession.cleanup()` checks symlink target stability (returning `False` idempotently when already removed), refuses unowned files or populated directories without an owned `session.json` (`schema_version` + resolved `binding.repo`/`binding.out_dir`), removes only owned artifacts before `rmdir`/unlinking, and records post-persistence cleanup warnings without corrupting custody.
  - **Honest attestation, mixed cache replay & validation gate:** `HostSession` caches both CLI and host outputs plus CLI `sandbox_receipt`s on `(stage, harness, model, effort, prompt_sha256)`. Rounds record `RoundRecord.execution_mode` (`"cli" | "host" | "mixed"`), `StageArtifact.prompt_sha256`, and `resolved_model="host-attested:<model>"`. Active host/mixed rounds set `custody_verified=False` (`teardown_status="host_attested"` on all-host without downgrading to `degraded`), while `skip`-tier `--harness host` rounds execute zero host stages (`execution_mode="cli"`, `custody_verified=True`). `validate --case-dir` rejects host/mixed rounds unless `--allow-host-delegated` is explicitly passed and enforces strict custody matching per `execution_mode`.
- **Cooperative `run` interrupt teardown:** Main-thread `SIGINT`/`SIGTERM` handlers forward a threading `cancel_event` to `run_review_pipeline` so active local subprocess groups and OpenShell sandboxes tear down cleanly; the first `SIGINT` or `SIGTERM` restores its prior handler (a second Ctrl-C unwinds via `KeyboardInterrupt` preserving `finally` cleanup, while a second `SIGTERM` with the default handler terminates immediately if OpenShell teardown hangs).
- **Gateway-owned OpenShell templates (`examples/openshell/`):** Default-deny `review-policy.yaml` (`include_workdir: false`, `network_policies: {}`) pairs with L7 provider profiles enforcing `allow_uninspected_credentials: false` and `enforcement: enforce`.

---

## 3. Blind Separation-of-Duties & Trusted-Base Policy Contract

- **Files:** [`src/anvil_review/git_context.py`](../src/anvil_review/git_context.py), [`src/anvil_review/context_pack.py`](../src/anvil_review/context_pack.py), [`src/anvil_review/policy.py`](../src/anvil_review/policy.py), [`src/anvil_review/prompts.py`](../src/anvil_review/prompts.py)
- **Merge-base diffing and Round 2+ delta fallback:**
  - Diffs `merge_base(base, head)...head` (read-only) so unrelated `base` advances never pollute the PR diff, keeping `collect_diff_context` `-U3` hunk boundaries exact for Stage 4 `inline_eligible` checks.
  - Large skipped files get `collect_function_context_diff` (`git diff -W`, `MAX_FUNCTION_CONTEXT_BYTES = 16_384`, 15 s timeout, `-M` rename resolution) budgeted on whole hunks.
  - Enforces `MAX_DIFF_CHARS = 120_000` along hunk boundaries, prioritizing source files ahead of lockfiles and generated outputs with a `Diff Budget Notice` for skipped paths.
  - On Round 2+, `delta_mode = "direct"` passes `prior_head_sha..head_sha` to Stage 1 Explorer and blind Stage 2/3 stages. On rebases or force-pushes (`rebased_fallback`), `git range-diff` goes only to Stage 1 Explorer.
- **Bounded Stage 0 Context Pack (`context_pack.py`):**
  - Pre-stages modified small files (`MAX_SNAPSHOT_LINES = 400`, `MAX_SNAPSHOT_TOTAL_BYTES = 40_960`), `git diff -W` hunks (`16_384` bytes), a Diff-Rooted Impact Map (`MAX_IMPACT_FILES = 16`, `MAX_IMPORTER_EDGES = 20`, `MAX_IMPACT_MAP_BYTES = 8192` covering `ast`/regex changed-symbol hierarchy, signatures, imports, outgoing calls, and 1-hop `git grep` module importers), `ast`/regex `git grep` callers (`MAX_GREP_MATCHES = 30`, `16_384` bytes, `20` symbols), and sibling test files.
  - Uses Stage 0 router `active_files` after applying `is_generated_or_lockfile` and `RepoPolicy.is_ignored` (keeping router-classified `high_risk_files` exempt from `ignore_paths`).
  - Rejects symlinks, unsafe paths (`is_safe_repo_relpath`), binary files, and blobs `> 256 KB`, wrapping output in dynamically fenced `<untrusted_repo_context source="stage0" head="...">`.
- **Trusted `base_sha`-only policy and contract docs:**
  - `load_repo_policy` and `resolve_contract_docs` read `.anvil-review.toml`, `.github/workflows/*.{yml,yaml}`, `AGENTS.md`, `CONTRIBUTING.md`, `[policy_docs]`, and active `[[contract_docs]]` strictly from `base_sha` via `git ls-tree` and `git show`.
  - Symlinks, non-regular blobs, and unsafe paths are skipped with non-fatal warnings; caps enforce `MAX_POLICY_FILE_BYTES = 8192` (`16384` total) and `MAX_CONTRACT_FILE_BYTES = 8192` (`24_576` total).
- **Delimited untrusted data and Stage 0 activity:**
  - Policy excerpts, contract docs, `charter_excerpt`, and workflow names are stripped of control characters and wrapped in `<untrusted_repo_policy source="base_sha" sha="...">`.
  - Bounded repository activity (`repo_index.py`, `MAX_REPO_ACTIVITY_BYTES = 4096`, fenced inside `<untrusted_repo_activity>`) reaches only Stage 1 `explorer` unless `--no-repo-activity` is passed.
- **Blind separation (`pr_body` isolation & shared prefix):**
  - All blind stages (`charter_gate`, Stage 2 code specialists, `verifier_judge`, `thread_reply`, and Stage 3.5 `verification_plan`) exclude `pr_body`, PR `title`, and commit-log rationale (`build_stage_prompt` ignores `pr_body` unless `stage == "evidence_provenance"`). Stage 1 `explorer` still receives PR `title` and `commit_log` when run.
  - Opt-in `evidence_provenance` (`--evidence-provenance`) isolates `<untrusted_pr_body>` into a dedicated governance lane that never enters `build_blind_shared_prefix` and has zero authority to waive, downgrade, or suppress code findings (enforced in Stage 4 `verify_judge_verdict`).
  - Canonical shared prefix (`build_blind_shared_prefix`) places code, diff, Context Pack, policy, and prior findings ahead of stage-specific directives (`## System Role` and `serialize_json_schema(..., sort_keys=True)`) for KV-prefix cache reuse across transports, with header scalars sanitized via `_sanitize_policy_inline` and dynamic backtick fences via `markdown_code_fence`.
  - Round 2+ Stage 3 prompts include a bounded `Convergence Guard` built across prior completed/degraded rounds (`build_prior_round_context`, excluding `charter_gate_stopped` rounds and mechanical `dropped_deterministic` drops) to prevent re-raising disproved claims.
- **Opt-in Stage 0.5 Charter Gate (`[charter_gate]`):**
  - Runs blind (`pr_body`, title, and commit log excluded) using `CHARTER_GATE_SCHEMA` before Stage 1/2/3 only when `[charter_gate].enabled` is `true` and the resolved tier is in `charter_gate.tiers` (and `!= "skip"`).
  - Verifies any `contract_refs` strictly as regular non-symlink blobs at `base_sha` via `_ls_tree_entry` (no `#fragment` syntax).
  - An explicit `action = "stop"` short-circuits Stage 1/2/3 with `status = "completed"`, `status_reason = "charter_gate_stopped"`, and `recommendation = "Comment"`. Any non-sandbox/non-cancellation stage error or malformed JSON fails open into normal Stage 1/2/3 review with a recorded note.

---

## 4. Explicit Operator-Only Model Pinning & Telemetry Contract

- **Files:** [`src/anvil_review/harnesses.py`](../src/anvil_review/harnesses.py), [`src/anvil_review/pipeline.py`](../src/anvil_review/pipeline.py), [`src/anvil_review/compare.py`](../src/anvil_review/compare.py)
- **Operator-only source:** Model, harness, and effort settings come solely from CLI flags or environment variables (`ANVIL_REVIEW_MODEL`, `ANVIL_REVIEW_MODEL_<HARNESS>`), never from `.anvil-review.toml`.
- **Deterministic precedence per `(stage, resolved_harness)`:**
  1. `--stage-model STAGE=MODEL`
  2. `--harness-model HARNESS=MODEL` / `ANVIL_REVIEW_MODEL_<HARNESS>`
  3. `--model MODEL` / `ANVIL_REVIEW_MODEL` (scoped strictly to the default `--harness` so mixed-harness overrides never inherit an incompatible model string).
- **Fail-closed unpinned guard:** Non-`mock` stages fail with exit `2` unless every active stage resolves an explicit model or `--allow-default-model` is passed (`skip` tier makes zero LLM calls). `CandidateSpec` enforces the same pinning rule at load time.
- **Local-endpoint concurrency presets:** `resolve_concurrency_settings` enforces `max_workers = 1` for `"local-serialized"`, defaults matrix local-endpoint candidates (`anvil/`, `ollama/`, `127.0.0.1`, etc.) to `max_workers = 1`, and warns when local endpoints exceed `max_workers = 2`.
- **Token hygiene and telemetry trust boundary:**
  - `validate_model_name` and `validate_effort_name` reject empty values, leading `-` flags, whitespace, and control characters; `resolved_model` is saved in `round.json` and reports.
  - Structured token telemetry (`StageTelemetry`) is extracted only under `_uses_json_output` (`claude --output-format json`, `codex exec --json`, `agy --output-format stream-json`). Plain-text stages record duration and character counts only so diff text cannot spoof token counters.

---

## 5. Stage 2.5 Pre-Filter, Stage 3 Verdict JSON Schema & Stage 4 Deterministic Gate Contract

- **Files:** [`src/anvil_review/prompts.py`](../src/anvil_review/prompts.py), [`src/anvil_review/verify.py`](../src/anvil_review/verify.py), [`src/anvil_review/pipeline.py`](../src/anvil_review/pipeline.py)
- **Stage 2.5 deterministic pre-filter & clean-PR fast path (`prefilter_candidate_claims`):**
  1. Stage 2 specialists emit an optional trailing `CANDIDATE_CLAIMS_JSON` array (`path`, `side`, `line_start`, `line_end`, `severity`, `category`, `title`). When absent or malformed, `parse_candidate_claims` records `"absent"` / `"malformed"` / `"parsed_partial"` and Stage 3 falls back to full Markdown specialist reports.
  2. `prefilter_candidate_claims` normalizes paths (`_normalize_finding_path`), validates git blob existence and line bounds (`_check_claim_repo_grounding`), applies trusted-base `.anvil-review.toml` `[[suppressions]]`, and collapses near-duplicate claims on `(path, side)` within `+/- 3` lines (`DEFAULT_PREFILTER_LINE_TOLERANCE = 3`, keeping highest severity and merging `source_stages` + `related_titles`).
  3. The compact clean-PR confirmation Stage 3 prompt (`_VERIFIER_JUDGE_CLEAN_PR_SYSTEM_PROMPT`, which omits `## Specialist Report:` Markdown blocks while retaining the Stage 2.5 pre-filter summary and any Round 2+ `Convergence Guard`) activates **only** when Stage 2 finishes with zero specialist failures, `len(spec_outputs) == len(active_specialists)`, every active specialist emitted a valid `CANDIDATE_CLAIMS_JSON` block (`all_structured_valid == True`), zero actionable (`blocker`/`should_fix`) candidate claims remain (`actionable_count == 0`), zero `blocker`/`should_fix` claims were dropped on grounding/schema grounds (`reason != "near_duplicate"`), and no open unfixed `prior_findings` remain from earlier rounds.
- **Typed Stage 3 output:** `verifier_judge` must emit a single JSON object matching `JUDGE_VERDICT_SCHEMA` (`schema_version = "1.0"`, `recommendation` in `{"Approve", "Changes Requested", "Comment"}`, `summary_markdown`, `findings`, `dropped_findings`). Each finding in `JUDGE_VERDICT_SCHEMA` requires `"contract_ref": {"type": ["string", "null"]}` (strict object schemas require every property in `required`), while `parse_judge_verdict` treats `contract_ref` as parser-optional (`None` when omitted or blank).
- **Deterministic verification (`verify_judge_verdict`):**
  1. Parses direct/fenced/extracted JSON up to `_MAX_JUDGE_OUTPUT_CHARS = 2_000_000`; invalid individual findings are demoted to `dropped_deterministic` without discarding valid siblings.
  2. Normalizes paths via `_normalize_finding_path` (rejecting `/`, `\`, NUL, `..`, `.git`, Windows drive letters).
  3. Verifies actual git blob existence (`head_sha` for `RIGHT`, `merge_base_sha` / `base_sha` with rename support for `LEFT`), regular non-symlink status, non-binary/non-empty content, and `1 <= line_start <= line_end <= line_count`.
  4. Validates optional `contract_ref` citations (`"<repo-relative-path>"` or `"<repo-relative-path>#<anchor>"` where `#<anchor>` matches `^[A-Za-z0-9._-]+$`) strictly as regular non-symlink blobs at `base_sha` (never `HEAD`); invalid, missing, symlink, or head-only `contract_ref` strings are stripped to `None` (`stripped_invalid_contract_ref` recorded in `notes`) without dropping otherwise valid code findings, and Case File/GitHub renderers escape/sanitize `contract_ref` before output.
  5. Marks `inline_eligible` only when lines map inside parsed unified diff hunks (preventing GitHub Review API HTTP `422` failures).
  6. Computes shift-resilient `SHA-256[:32]` fingerprints (`compute_finding_fingerprint` excluding `contract_ref`, and `compute_dropped_fingerprint`), deduplicates overlapping claims by `(-SEVERITY_RANK, orig_idx)`, and tracks `new`, `persisting`, and `resolved` status across rounds.
  7. Applies ReDoS-guarded `.anvil-review.toml` `[[suppressions]]`, emits convergence notices on reintroduced dropped claims, caps inline PR comments at `max_inline_comments` (default `5`), upgrades `"Approve"` to `"Changes Requested"` on blockers, and prevents `evidence_provenance` from waiving Stage 2/3 code findings.
- **Risk escalation, security audit, and post-`Approve` Verification Plan:**
  - **Deterministic round risk (`classify_round_risk`):** Marks rounds `"medium_high"` on `high_risk_files`, `>= 400` changed lines, `>= 10` active files, `>= 3` subsystems, or pre-filter blockers. With `--escalation-stage-model`, only Stage 3 `verifier_judge` overrides its model when using the default `--harness`.
  - **Audit screen line & adjudication telemetry (`security_audit`, `adjudicator_independent`, `convergence_guard_active`):** Verifies `base_sha` policy isolation, `pr_body` isolation across blind stages, `repo_activity` fencing, and neutralized delimiter counts (`neutralized_markers_count`) into `diff_summary["security_audit"]`, and records `adjudicator_independent` and `convergence_guard_active` in `diff_summary` and the `run` JSON output. Codex subprocess invocations disable host hooks, plugins, memories (`features.memories=false`), and ambient MCP servers (`mcp_servers={}`).
  - **Stage 3.5 Verification Plan (`verification_plan`):** Runs blind strictly after `verifier_judge` when `recommendation == "Approve"` and `blockers == 0` (via `--verification-plan` or `@anvil-review test-plan`), stripping non-existent `referenced_files` against `head_sha`.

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

With `--case-remote`, the operator selects a named rclone destination. The upload stages redacted round Markdown and rendered report assets in a fresh directory. Queue state, case JSON, and unrelated files stay local. The uploader transfers dependencies before replacing the Case File entry page. An upload error fails the review job before it posts a completed summary or findings. See [Case File hosting](github-app.md#choose-where-readers-open-reports).

## 7. GitHub App Webhook, WAL Coordinator & Publisher Contract

- **Files:** [`src/anvil_review/github_app.py`](../src/anvil_review/github_app.py), [`src/anvil_review/queue_store.py`](../src/anvil_review/queue_store.py), [`src/anvil_review/coordinator.py`](../src/anvil_review/coordinator.py), [`src/anvil_review/github_client.py`](../src/anvil_review/github_client.py), [`src/anvil_review/github_publisher.py`](../src/anvil_review/github_publisher.py)
- **Webhook intake:** Enforces `DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576`, constant-time `X-Hub-Signature-256` HMAC-SHA256 verification, `X-GitHub-Delivery` idempotency, draft/bot filtering, `@anvil-review` mention triggers, and `#anvil-review:ignore` opt-out suppression. Returns `202 Accepted` immediately while processing asynchronously. Pre-body rejections (`413`, framing `400`, unknown paths) use a bounded lingering close (16 MiB / 2 s discard after half-close) so clients read the status instead of a TCP reset.
- **SQLite WAL queue & supersede-in-flight:** `QueueStore` tracks per-PR debounce and cancels older in-flight subprocess groups / OpenShell sandboxes (`supersede_in_flight`) whenever a newer `synchronize` head SHA arrives. Deployment assumes one `anvil-review serve` instance per `--db-path`.
- **Crash-resilient startup recovery and Check Run cleanup:**
  - Before starting worker threads, `serve` calls `ReviewCoordinator.recover_interrupted()`, marking leftover `running` rows `failed` (`"interrupted: server restarted"`) without auto-requeueing them.
  - `ReviewPublisher.on_interrupted(job)` closes orphaned Check Runs with conclusion `"cancelled"` via `review_jobs.check_run_id` (falling back to filtered `list_check_runs`), retried up to `MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3` times across restarts. Recovery errors log redacted rather than crash-looping startup.
- **Isolated checkouts and all-PR OpenShell guard:**
  - `DefaultGitCheckoutManager` stages ephemeral `git clone --no-checkout` and detached `HEAD` checkouts without mutating shared worktrees.
  - Non-mock `serve` PR reviews require `--sandbox-backend openshell` unless `--allow-unsandboxed-reviews` is passed; `build_serve_runtime` exits `2` and `ReviewCoordinator._execute_job` enforces defense-in-depth `external_review_requires_openshell`.
- **Redirect-safe REST client and compact PR output:**
  - `GitHubAppClient` rejects HTTP redirects carrying `Authorization` headers and requires HTTPS or loopback HTTP.
  - `GitHubReviewPublisher` drives Check Runs (`queued` to `completed`), posts up to `max_inline_comments` inline findings (falling back to summary-only on HTTP `422`), maintains one living summary comment keyed by `<!-- anvil-review:case=<case_id> -->`, and applies `[labels]` rules non-fatally.
- **Evidence-gated anti-sycophancy review-thread replies:**
  - **Intake and throttling:** Non-bot `pull_request_review_comment` replies on trusted App parent comments or `@anvil-review` mentions route concurrently (`allow_concurrent=True`) to `reply_finding`, deduplicated per `(repo, pr, comment.id)` and capped at `DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR = 5` active jobs per PR.
  - **Fail-closed withdrawal gate:** `verify_thread_reply_verdict` evaluates cold against `head_sha` and downgrades `"withdrawn"` back to `"maintained"` (`anti_sycophancy_downgrade`) unless `unreachability_proof` is non-empty and `cited_path:cited_line` resolves to an existing in-bounds source blob linked to the finding. Reply publish errors stay silent on GitHub.

---

## 8. Evaluation, Model Comparison & Deterministic Validation Contract

- **Files:** [`src/anvil_review/eval_harness.py`](../src/anvil_review/eval_harness.py), [`src/anvil_review/compare.py`](../src/anvil_review/compare.py), [`src/anvil_review/validate.py`](../src/anvil_review/validate.py), [`benchmarks/corpus.json`](../benchmarks/corpus.json), [`benchmarks/v1-ablation-receipt.json`](../benchmarks/v1-ablation-receipt.json)
- **Balanced cleanroom corpus:** Default quality gates require `>= 15` defect PRs, `>= 5` clean zero-defect controls, disjoint defect/clean targets, SHA-256 `corpus_digest` verification, and zero `fix_sha` leakage into reviewed refs/branches (`--check-repos`).
- **Scoring integrity & independent judging:** `recall_pct` measures strictly pre-annotated ground-truth `expected_defects`; clean controls are never adjudicated (`clean_pr_fpr_pct` stays raw). Cross-family adjudication (`--adjudicate-unmatched` / `--adjudicate`) enforces `validate_judge_independence` so no model family grades its own outputs.
- **Frozen baseline parity (`--baseline-receipt`):** Comparing challenger models against the checked-in `claude-opus-5-5` `v2.1` receipt (`benchmarks/v1-ablation-receipt.json`: `P=96%`, `R=61%`, `F1=74%`, `FPR=0%`, `p50=130s`) requires exact `corpus.digest == manifest.corpus_digest` matching and preserves `"mock"` status tagging whenever any mock candidate is included.
- **Deterministic winner selection & validation gates:** `select_comparison_winner` filters to gate-passing candidates (`precision_pct >= 75`, `recall_pct >= 50`, `clean_pr_fpr_pct <= 10`, `p50_latency_s <= 360`, `failed_cases <= 0`, zero degraded cases/adjudication errors), ranks by `(f1_pct, precision_pct, -clean_pr_fpr_pct, recall_pct, -p50_latency_s)`, and retains the incumbent baseline on ties. `anvil-review validate` re-verifies receipts, Case File custody, and secret redaction offline with zero LLM calls.
