# Anvil Review v2 Engineering Roadmap & Wall-Clock Latency Plan

> **Baseline:** `v0.1.0` (`main` @ `73938c9`), measured `v2.1` corpus ablation receipt [`benchmarks/v1-ablation-receipt.json`](../benchmarks/v1-ablation-receipt.json) (`P=96%`, `strict=61%`, `R=61%`, `F1=74%`, `Clean FPR=0%`, `p50=130s`, `p95=277s` on `no_explorer_ablation`), Python `>=3.12` stdlib-only core (`dependencies = []`).

This roadmap defines the next engineering phases for `anvil-review` as a **self-contained reference across sessions**. It starts with a concrete diagnosis of where v1 spends wall-clock time, establishes immediate GitHub App hardening (`v0.2`), lays out a phased plan to cut median review latency and incremental re-review cost without giving up precision, adds operator-trusted in-session host-delegated execution (`--harness host`), and specifies how to add repo-native contract awareness, lightweight institutional memory, evidence-gated refinement, and verification planning while preserving every v1 security invariant.

---

## 1. Guiding Principles for v2

1. **Measure the critical path before changing prompts.** Track stage wall times, straggler skew, tool-call turn counts, token/cache hits, and deterministic overhead separately so optimizations target real bottlenecks.
2. **Pre-stage deterministic context in Stage 0 rather than letting LLMs wander.** Static AST extraction, enclosed function context (`git diff -W`), sibling test resolution, and path-scoped contract docs cost milliseconds in Python and save minutes of repeated `Read`/`Grep` round-trips across parallel specialists.
3. **Preserve blind separation of duties (`arXiv:2603.18740`) and Stage 4 verification.** Any new repository context (contracts, recent PR overlap, or PR-claim auditing) must keep Stage 2/3 code-correctness review strictly blind to PR descriptions (`pr_body`) and untrusted author framing; see [contracts.md](contracts.md) and [research-and-references.md](research-and-references.md).
4. **Stay stdlib-only and single-host simple.** New indexes and caching use Python's standard library (`sqlite3` with WAL/FTS5, `ast`, `subprocess`, `fcntl`). Zero external vector databases, graph stores, or async frameworks.
5. **Keep external untrusted App execution strictly isolated (`openshell`).** `anvil-review serve` remains the sole external PR path (no GitHub Actions workflow surface due to workflow-tampering / `pull_request` runner exposure) and requires OpenShell isolation for every external PR.
6. **Prove every change empirically against the frozen baseline.** Gate quality/latency regressions against the pinned Claude Opus 5.5 receipt (`benchmarks/v1-ablation-receipt.json`) using `anvil-review compare --baseline-receipt ...` and `anvil-review validate`.

---

## 2. Measured Wall-Clock Latency Diagnosis (v1 Baseline)

### 2.1 Aggregate Latency & Noise Profile (`benchmarks/v1-ablation-receipt.json`)

Measured across the frozen `anvil-family-public-v2.1` corpus (`15` defect PRs with `23` expected defects + `6` clean zero-defect controls, `claude-opus-5-5` `medium`, `max_workers=4`, `timeout=600`):

| Profile | Stage Calls | Precision / Recall / F1 | Clean FPR | Defect PR p50 / Max | Clean PR p50 | Overall p50 / p95 | Judge-Dropped Claims |
| --- | ---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `single_pass` (`light`, Judge only) | `21` (`1/PR`) | `100% / 26% / 41%` | `0%` (`0/6`) | `41.5s` / `116.0s` | `14.3s` | **`32s / 100s`** | `2` |
| `no_explorer_ablation` (`standard`, 3 specs + Judge) | `84` (`4/PR`) | `96% / 61% / 74%` | `0%` (`0/6`) | `180.4s` / `314.5s` | `81.1s` | **`130s / 277s`** | **`161`** (`~7.7/PR`) |

Three immediate structural signals stand out:

- **Cost of disproval overhead:** Moving from `single_pass` to `no_explorer_ablation` doubled recall (`26% -> 61%`), but Stage 2 specialists emitted **`161` speculative claims** across `21` PRs that Stage 3 had to inspect and reject — adding ~90s to median critical-path wall time.
- **No clean-PR fast path:** Zero-defect clean PRs take `14.3s` under `single_pass` vs `81.1s` under `no_explorer_ablation` (`5.7x` slower) because all 3 Stage 2 specialists and Stage 3 run full cold exploration before confirming the diff is clean.
- **Long tail on multi-hunk feature PRs:** Defect PRs range up to `243s–314.5s`, creating timeout pressure whenever models use deeper thinking budgets or run on shared local GPUs.

### 2.2 Representative Per-Stage Critical-Path Breakdown

Because Stage 2 runs specialists concurrently up to `max_workers`, round wall time equals `Stage 0 + max(Stage 2 specialists) + Stage 3 + Stage 4`:

- **Cloud Round 1 (`standard`, ~10 modified files, ~178s critical-path LLM time):**
  - `simplicity_scope`: `65.7s`
  - `contracts_hygiene`: `91.8s`
  - `correctness_invariants`: `112.6s` *(straggler = 63% of round time; 46.9s idle wait after `simplicity_scope`)*
  - `verifier_judge`: `65.4s` *(37% of round time; checked 14 candidate claims, verified 4, dropped 10)*
- **Cloud Round 2 small-fix follow-up (`standard`, small bugfix delta, ~158s critical-path LLM time):**
  - `contracts_hygiene`: `102.8s` *(new straggler)* · `correctness_invariants`: `79.8s` · `simplicity_scope`: `66.4s`
  - `verifier_judge`: `55.4s` *(re-checked full merge-base diff, verified 3 nits, dropped 9, marked 4 resolved)*
  - **Finding:** Round 2 saved almost zero time (`158s` vs `178s`) despite only a small fix commit, because `standard` disables `explorer` and never passes `delta_diff` to Stage 2/3.
- **Local GPU endpoint (`max` reasoning effort, parallel `max_workers=4`):**
  - `contracts_hygiene`: `601.0s` (`exit_code=124` timeout)
  - `correctness_invariants`: `601.0s` (`exit_code=124` timeout)
  - `simplicity_scope`: `593.4s` (`exit_code=0`)
  - `verifier_judge`: `415.3s` (`exit_code=0`) -> `~17 min` **`degraded`** round.
  - **Finding:** Parallel Stage 2 requests saturated a single local GPU's KV cache / prefill queue simultaneously, while each specialist ran multi-turn repo `read`/`grep` loops.

### 2.3 Six Concrete Code Bottlenecks in `src/anvil_review/`

| # | Current Code Location | Mechanism Causing Latency / Degradation |
| --- | --- | --- |
| **B1** | [`context_pack.py`](../src/anvil_review/context_pack.py), [`git_context.py`](../src/anvil_review/git_context.py) | Implemented in `M2` (eval measurement pending): `build_context_pack` pre-stages bounded snapshots, `git diff -W` large-file fallback, caller `git grep` hits, and sibling tests in Stage 0 while keeping `collect_diff_context` `-U3` inline hunk bounds exact. |
| **B2** | [`prompts.py`](../src/anvil_review/prompts.py) (`build_blind_shared_prefix`, `build_stage_prompt`), [`harnesses.py`](../src/anvil_review/harnesses.py) (`_format_role_and_prompt`) | Implemented in `M2` (eval measurement pending): `build_blind_shared_prefix` + sorted `specialist_reports` + `sort_keys=True` schemas + prompt-first `_format_role_and_prompt` align leading bytes across Stage 2 and Stage 3. |
| **B3** | [`prompts.py`](../src/anvil_review/prompts.py), [`verify.py`](../src/anvil_review/verify.py), [`pipeline.py`](../src/anvil_review/pipeline.py) | Implemented in `M3` (eval measurement pending): Stage 2 emits optional `CANDIDATE_CLAIMS_JSON`; Stage 2.5 `prefilter_candidate_claims` normalizes, grounds, suppresses, and deduplicates (`+/- 3` lines) claims before Stage 3, routing clean rounds through `_VERIFIER_JUDGE_CLEAN_PR_SYSTEM_PROMPT` when safe. |
| **B4** | [`pipeline.py`](../src/anvil_review/pipeline.py), [`prompts.py`](../src/anvil_review/prompts.py) (`build_blind_shared_prefix`, `build_stage_prompt`) | Implemented in `M4` (eval measurement pending): Stage 2/3 receive `direct` `delta_diff` (omitting `rebased_fallback` `range-diff` commit logs), `Prior Round Findings & Resolved Summary`, and `Convergence Guard` across `light`, `standard`, and `deep`. |
| **B5** | [`models.py`](../src/anvil_review/models.py) (`StageTelemetry`, `HarnessResult`, `StageArtifact`), [`profile.py`](../src/anvil_review/profile.py) | Implemented in `M1`: captures per-stage token/TTFT/turn/sandbox telemetry, Stage 0/4 timings, and offline `anvil-review profile` waterfall/skew/drop diagnostics. |
| **B6** | [`pipeline.py`](../src/anvil_review/pipeline.py) (`run_stage_group`), [`sandbox.py`](../src/anvil_review/sandbox.py) (`OpenShellExecutor`) | Implemented in `M5` (eval measurement pending): `OpenShellExecutor.prepare()`/`cleanup()` stages and uploads the `.git`-stripped archive once per round across Stage 1/2/3 `sandbox exec` calls with single `stop`/`delete`/`get` custody verification. |

---

## 3. Phase 0 (`v0.2`) — GitHub App Hardening & Interrupt Safety (`M0`)

Tracked in [GitHub Issue #5 (Part 1)](https://github.com/fakoli/anvil-review/issues/5). Small, self-contained security and reliability hardening landed ahead of `v2.0` feature work.

### M0 — App Sandbox Enforcement, Crash Recovery & Interrupt Teardown

- **Files:** `src/anvil_review/coordinator.py`, `src/anvil_review/queue_store.py`, `src/anvil_review/github_client.py`, `src/anvil_review/github_publisher.py`, `src/anvil_review/cli.py`, `src/anvil_review/compare.py`, plus [cli.md](cli.md), [contracts.md](contracts.md), [github-app.md](github-app.md), and [api-reference.md](api-reference.md).
- **Design:**
  - **`M0.1` — Require OpenShell for every PR:** Rename `--allow-unsandboxed-forks` / `allow_unsandboxed_forks` to `--allow-unsandboxed-reviews` / `allow_unsandboxed_reviews` without a silent alias, update `CoordinatorStats.rejected_unsandboxed`, and enforce OpenShell on **all** `serve` PRs (not only cross-repo forks) except when every resolved stage harness is `"mock"` (`harness_name == "mock"` and all `stage_harnesses` values == `"mock"`, safe under `tier="auto"`). Fail fast with exit `2` in both `build_serve_runtime` (`serve` + `--check-config`) and `_execute_job` defense-in-depth (`external_review_requires_openshell`).
  - **`M0.2` — Crash-resilient startup recovery & durable Check Run IDs:** Add nullable `check_run_id INTEGER` (plus `cleanup_pending`/`cleanup_attempts`) to `review_jobs` (with idempotent `ALTER TABLE` migration) and `ReviewCoordinator.recover_interrupted()` (`QueueStore.fail_interrupted_jobs()` + `list_pending_interrupted_cleanups()`, bounded by `MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3`) on startup before `coordinator.start()` to mark leftover `running` rows `failed` (`"interrupted: server restarted"`, never auto-requeueing). Add `"cancelled"` to `VALID_CHECK_CONCLUSIONS`, a typed `GitHubAppClient.list_check_runs(...)` helper (`urllib.parse.quote` on `check_name`), and `ReviewPublisher.on_interrupted(job)` (`NoOpPublisher` / `GitHubReviewPublisher`) that PATCHes the persisted `check_run_id` directly (or falls back to `list_check_runs` filtered to incomplete runs matching `check_name`, own numeric `app.id`, and matching or absent `external_id`, or `external_id == job.job_id` when `app_id` is non-numeric). Wrap each startup closure in `try/except` with redacted warning logging so GitHub API errors never crash-loop `serve` startup. Document one-`serve`-per-queue-DB and defer orphaned OpenShell sandbox sweeping to per-job sandbox ownership tracking.
  - **`M0.3` — Structural `host` refusal outside `run` & cooperative `run` interrupt teardown:** Keep `host` out of `_REGISTRY` and raise explicit exit `2` (`"host harness is reserved for 'anvil-review run' and is not available in this release"`) across `run`, `serve`, `eval`, and `compare` (`CandidateSpec.__post_init__` + `--judge-harness` / matrix `judge.harness`). In `_handle_run`, install main-thread-guarded `SIGINT`/`SIGTERM` handlers forwarding `cancel_event` to `run_review_pipeline`, restoring the prior `SIGINT` or `SIGTERM` handler on the first delivery (so a second Ctrl-C unwinds via `KeyboardInterrupt`, while a second default `SIGTERM` terminates immediately if OpenShell teardown hangs).

---

## 4. Phase 1 (`v2.0`) — Telemetry & Wall-Clock Latency Optimization *(M1–M5)*

Target outcome: cut median `standard` cloud wall-clock from **`130s` -> `<= 75–90s`**, cut Round 2+ incremental follow-up latency by **`>= 50%`** (`<= 60s`), eliminate local-endpoint `exit_code=124` timeouts, and maintain **`P >= 90%`, `R >= 61%`, `F1 >= 74%`, `Clean FPR <= 5%`**.

### M1 — Fine-Grained Stage Telemetry & `anvil-review profile`

- **Files:** `src/anvil_review/models.py`, `src/anvil_review/harnesses.py`, `src/anvil_review/pipeline.py`, new `src/anvil_review/profile.py`, `src/anvil_review/cli.py`, plus [cli.md](cli.md) and [api-reference.md](api-reference.md).
- **Design:**
  - Extend `HarnessResult` and `StageArtifact` (additive optional fields so `SCHEMA_VERSION = "1.0"` stays backward-compatible) with `telemetry: StageTelemetry | None`:

```python
@dataclass(slots=True)
class StageTelemetry:
    """Normalized execution and token-cache breakdown for one CLI stage."""

    prompt_chars: int = 0
    output_chars: int = 0
    ttft_s: float | None = None
    turn_count: int | None = None
    tool_call_count: int | None = None
    input_tokens: int | None = None
    cached_input_tokens: int | None = None
    output_tokens: int | None = None
    sandbox_setup_s: float | None = None
    sandbox_teardown_s: float | None = None
```

  - Parse stream/JSON stats emitted by `claude --output-format json`, `codex exec` JSON events, and `agy --output-format stream-json` without requiring extra subprocess calls.
  - Record Stage 0 (`diff_collect_s`, `policy_load_s`, `context_pack_s`) and Stage 4 (`verify_s`, `render_s`) timings on `RoundRecord`.
  - Add zero-LLM `anvil-review profile --case-dir <dir>` and `--eval-receipt <receipt.json>` to compute the critical-path waterfall (`stage_2_max_s` including timeouts/failures alongside completed-specialist `stage_2_straggler`, completed barrier skew `max - min`, and `stage_2_failed`, cache hit rate, judge drop ratio, and slowest PR breakdown).

### M2 — Stage 0 Deterministic Context Pre-Staging & Prompt Prefix Alignment

- **Files:** `src/anvil_review/git_context.py`, new `src/anvil_review/context_pack.py`, `src/anvil_review/prompts.py`, `src/anvil_review/pipeline.py`.
- **Two complementary speedups:**
  1. **Zero-LLM Context Pack (`context_pack.py`):** Pre-compute the exact context that specialists otherwise burn 2–4 tool calls hunting for:
     - Pass `function_context=True` (`git diff -W`) when diff size stays comfortably inside `MAX_DIFF_CHARS`, or fallback cleanly per-hunk when large.
     - For modified source files `<= 250` lines (within a strict `24 KB` total budget), snapshot full contents from `head_sha` (or regular worktree file when `HEAD=WORKTREE`) so models never need `Read` on small files.
     - Extract modified/defined symbol names (stdlib `ast` for `.py`, compact regex extractors for `.rs`/`.ts`/`.go`/`.js`) and run bounded `git grep -n -F` (`max_matches = 20`, max `12 KB`) to attach caller/reference sites and matching sibling test paths (`test_*.py`, `*_test.go`, `tests/*.rs`).
  2. **Shared Immutable Prefix Ordering & Deterministic Canonical Serialization (`prompts.py`):** Rearrange `build_stage_prompt` so every Stage 2 specialist and Stage 3 receives an **identical byte-for-byte shared user prompt prefix** (target metadata, diff stat, policy block, pre-staged context pack, merge-base diff), followed only at the tail by stage-specific additions (`explorer_dossier`, `specialist_reports` sorted canonically rather than `FIRST_COMPLETED` thread order, canonical `sort_keys=True` schema JSON, and a concise role directive):

```text
[Shared Prefix — identical across Stage 2 & Stage 3 -> maximizes prompt/KV cache]
  1. # Review Target (Blind Diff Context)
  2. ## Trusted-Base Repository Policy (<untrusted_repo_policy>)
  3. ## Pre-Staged Context Pack (functions, callers, small files, tests)
  4. ## Full Diff Against Base (merge-base three-dot diff)
[Variable Suffix — stage-specific tail]
  5. ## Stage 1 Explorer Dossier (only when enabled)
  6. ## Specialist Reports (Stage 3 only)
  7. ## Stage Directive / Structured Output Contract
```

- **Expected impact:** Eliminates `3x–4x` redundant read/grep tool turns and repeated prefill latency on both cloud prompt caches and local prefix-caching engines.

### M3 — Stage 2.5 Deterministic Pre-Filter & Clean-PR Fast Path

- **Files:** `src/anvil_review/prompts.py`, `src/anvil_review/verify.py`, `src/anvil_review/pipeline.py`.
- **Design:**
  - Instruct Stage 2 specialists to emit a compact machine-readable summary block (`CANDIDATE_CLAIMS_JSON` — optional with graceful fallback to full Markdown) listing `(path, side, line_start, line_end, severity, category, title)` alongside concise analysis.
  - Before launching Stage 3 `verifier_judge`:
    1. Run a **zero-LLM pre-filter** normalizing paths, dropping obviously non-existent files/out-of-bounds lines, applying `.anvil-review.toml` `[[suppressions]]`, and collapsing obvious duplicate claims across specialists (`same (path, line_range +/- 3)`), annotating the merged candidate list passed to Stage 3.
    2. **Clean-PR fast confirmation path:** When Stage 2 completes with zero failures and **zero actionable candidate claims** (`blocker`/`should_fix`), route Stage 3 through a compact confirmation prompt (re-checking only high-risk invariants rather than running exhaustive disproval tool loops over dozens of non-issues).
- **Expected impact:** Targets cutting the `161` judge-dropped verification loops across `21` PRs and pulling clean-PR latency down from `81.1s` toward `~35–45s` while keeping `0%` clean FPR.

### M4 — Round 2+ Incremental Delta-First Re-Review & Convergence Guard

- **Files:** `src/anvil_review/pipeline.py`, `src/anvil_review/prompts.py`, `src/anvil_review/verify.py`.
- **Design:**
  - `prompts.py` (`build_blind_shared_prefix`, `build_stage_prompt`) exposes Round 2+ `direct` incremental delta (`delta_diff`, `delta_stat`) and **Prior Round Findings & Resolved Summary** (`finding_id`, `fingerprint`, `path:lines`, `severity`, `status`, concise rationale — zero `pr_body` and zero `rebased_fallback` `range-diff` commit logs) directly to Stage 2 and Stage 3 across `light`, `standard`, and `deep`.
  - Stage 2 receives `## Stage 2 Incremental Focus` directing adversarial depth onto changed hunks and affected callers while preserving unresolved persisting findings; Stage 3 receives `## Convergence Guard` (`prior_dropped` from `dropped_judge` via `build_prior_round_context`, excluding `dropped_deterministic` and resolved/suppressed/active claim matches) plus Stage 4 convergence notices so subsequent rounds do not re-raise disproved claims or oscillate.
- **Expected impact:** Cuts Round 2+ follow-up wall time on small fix commits by `>= 50%` and stops cross-round thrashing (eval measurement pending).

### M5 — Asymmetric Model/Effort Profiles, Local Concurrency & Shared OpenShell Sandbox

- **Files:** `src/anvil_review/compare.py`, `src/anvil_review/sandbox.py`, `src/anvil_review/pipeline.py`, `src/anvil_review/cli.py`, `benchmarks/asymmetric-speed-matrix.example.toml`.
- **Design:**
  1. **Asymmetric Stage Routing:** Add [`benchmarks/asymmetric-speed-matrix.example.toml`](../benchmarks/asymmetric-speed-matrix.example.toml) pairing fast/medium Stage 2 specialist profiles with a frontier Stage 3 `verifier_judge` against `--baseline-receipt benchmarks/v1-ablation-receipt.json`.
  2. **Local Serving Concurrency Presets:** Add `--concurrency-preset {auto,local-serialized,parallel}` and local-endpoint warnings when `max_workers > 2` (auto-serializing omitted `max_workers` to `1` in matrix candidates targeting local endpoints so parallel specialists cannot thrash single-GPU KV caches into `600s` timeouts).
  3. **Shared Per-Round OpenShell Sandbox & Reusable Stage-Group Barrier:** `OpenShellExecutor.prepare()`/`cleanup()` in [`sandbox.py`](../src/anvil_review/sandbox.py) and `run_stage_group()` in [`pipeline.py`](../src/anvil_review/pipeline.py) create and upload the `.git`-stripped `git archive <head_sha>` snapshot **once** per round across Stage 1, parallel Stage 2 (`max_workers > 1`), and Stage 3 `sandbox exec` calls (relying on read-only CLI flags), then perform one `stop` + `delete` + `get -o json` `custody_verified` teardown in `cleanup()` at round end or on `cancel_event`.

> **v2.0.0 Implementation Status:** Milestones **M1–M5** are implemented and verified across the offline core and `[github]` unit suites, deterministic `validate` checks (`benchmarks/corpus.json` + `benchmarks/v1-ablation-receipt.json`), and incremental `anvil-review` dogfood reviews. Full 21-PR live corpus re-benchmarking (`compare --baseline-receipt benchmarks/v1-ablation-receipt.json`) remains pending operator execution against live model endpoints.

---

## 5. Phase 1B (`v2.1`) — In-Session Host-Delegated Reviews (`M5b`)

Tracked in [GitHub Issue #5 (Part 2)](https://github.com/fakoli/anvil-review/issues/5). Allows an active interactive coding session (Claude Code first; Codex and Gemini CLI as follow-ups) to execute model stages through its native fresh, read-only subagents while Anvil retains every deterministic contract.

### M5b — Work-Order Protocol (`--harness host`), Host Attestation & Skill Layer

- **Files:** new `src/anvil_review/host_harness.py`, `src/anvil_review/pipeline.py`, `src/anvil_review/prompts.py`, `src/anvil_review/models.py`, `src/anvil_review/validate.py`, `src/anvil_review/render.py`, `src/anvil_review/cli.py`, new `.agents/skills/anvil-review/SKILL.md`, new `.claude/agents/anvil-reviewer.md`, plus [cli.md](cli.md), [contracts.md](contracts.md), [configuration.md](configuration.md), [architecture.md](architecture.md), and [api-reference.md](api-reference.md).
- **Design:**
  - **Pause/resume work-order protocol & exit `3`:** `run --harness host` (or `--stage-harness STAGE=host`) manages `<host-dir>` (default `<out>/.host/`). Both `--host-dir` inside `--repo` **and** `--out` inside `--repo` are rejected (exit `2`), and `--harness host` cannot be combined with `--sandbox-backend openshell` (exit `2`). Missing host answers record pending stage work orders and exit `3` (`status = "awaiting_host"` JSON with absolute prompt/answer paths) **before** persisting `round.json` / `case.json` or running `--public-base-url` rendering.
  - **`Read`-truncation-safe tasks & canonical hashing:** Put role instructions and canonical `JUDGE_VERDICT_SCHEMA` JSON **before** the diff block (`prompt_lines`, `prompt_bytes` in `tasks/<stage>.json`), paired cleanly with `M2`'s shared context-pack structure and deterministic `specialist_reports` ordering in `prompts.py`.
  - **Session cache, mixed-mode receipts & strict protocol errors:** `HostSession` caches both CLI and host outputs plus CLI `sandbox_receipt` dicts by `(stage, harness, model, effort, prompt_sha256)`, restoring cached CLI receipts into `stage_receipts` on replay. `HostProtocolError` (not a `ValueError` subclass, mapped to exit `2`) wraps `json.JSONDecodeError`, `OSError`, model mismatches, empty answers, and binding mismatches so `_run_stage` never swallows malformed host answers. `<host-dir>` is deleted on both final completion and terminal failure.
  - **Content-verified working-tree guard (`--head WORKTREE` safe):** `tree_snapshot()` hashes `HEAD`, `git status --porcelain=v1 -z --untracked-files=all`, `git ls-files -s`, `git diff --binary --no-ext-diff`, and untracked file bytes so mid-review content edits (even in already-dirty tracked files) fail closed (`working tree changed during host-delegated review`).
  - **Honest attestation & validation gates:** Record `RoundRecord.execution_mode` (`"cli" | "host" | "mixed"`), `StageArtifact.prompt_sha256`, and `StageArtifact.resolved_model = "host-attested:<model>"`. On all-host rounds, set `sandbox_receipt["custody_verified"] = False`, `teardown_status = "host_attested"`, and `host_attested_stages = [...]` without falsely triggering `degraded` status; `validate --case-dir` rejects host/mixed rounds unless `--allow-host-delegated` is passed. Document in [contracts.md](contracts.md) that host runtimes may load working-tree agent config from `HEAD` rather than `base_sha`.
  - **Instruction layer:** Ship `.agents/skills/anvil-review/SKILL.md` and `.claude/agents/anvil-reviewer.md` (`Read, Grep, Glob` only, no forked/reused subagents, verbatim final outputs, paginated reads to EOF).

> **v2.1.0 Implementation Status:** Milestone **M5b** (host-delegated work-order protocol, pause/resume checkpoints, honest attestation & `validate --allow-host-delegated`, skill/agent layer) is implemented and verified across the offline core and `[github]` unit suites, deterministic `validate`, and incremental `anvil-review` dogfood reviews (with the skill frontmatter validated offline during release gating).

---

## 6. Phase 2 (`v2.2`) — Repo-Native Contract Awareness & Early-Stop Charter Gate (`M6–M8`)

Why reviewers feel like senior maintainers when they catch subtle boundary violations: **they read the repository's own normative architecture specs and enforce them directly at review time**, instead of guessing conventions from the diff alone.

### M6 — Path-Scoped `[[contract_docs]]` & `charter_docs` (`policy.py`)

- **Files:** `src/anvil_review/policy.py`, `src/anvil_review/prompts.py`, [configuration.md](configuration.md), [contracts.md](contracts.md).
- **Design:** Extend trusted `base_sha`-only reading in `policy.py` beyond root `AGENTS.md` / `CONTRIBUTING.md` (`MAX_POLICY_FILE_BYTES = 8192`) so maintainers can pin specific architecture/contract documents to changed path patterns:

```toml
# .anvil-review.toml (loaded strictly from base_sha, never from PR head)
[policy_docs]
# Always included (bounded summary/excerpts within MAX_POLICY_TOTAL_BYTES)
always_include = ["docs/contracts.md", "docs/core-principles.md"]
charter_doc = "AGENTS.md"

[[contract_docs]]
path_globs = ["src/anvil_review/router/**", "src/router/**"]
doc = "docs/contracts.md"
max_bytes = 8192

[[contract_docs]]
path_globs = [".github/workflows/**", "src/**/sandbox.py"]
doc = "docs/contracts.md"
```

- **Security invariants:**
  - Read **every** configured path strictly via `git ls-tree <base_sha>` + `git show <base_sha>:<path>` (rejecting symlinks, non-regular blobs, `..` traversal, and missing paths with a non-fatal warning).
  - Match `path_globs` against `active_files` deterministically in Stage 0, deduplicate matched files, cap total injected contract bytes (`MAX_CONTRACT_TOTAL_BYTES = 24_576`), sanitize control chars/XML tags, and wrap inside `<untrusted_repo_policy source="base_sha" ...>` just like `AGENTS.md`.

### M7 — Verifiable `contract_ref` Citations (`prompts.py`, `verify.py`)

- **Files:** `src/anvil_review/prompts.py`, `src/anvil_review/verify.py`, `src/anvil_review/render.py`, `src/anvil_review/github_publisher.py`, `src/anvil_review/models.py`, [api-reference.md](api-reference.md).
- **Design:**
  - Add `contract_ref: str | None = None` (e.g., `"docs/contracts.md#3-blind-separation-of-duties"`) to `Finding` and `"contract_ref": {"type": ["string", "null"]}` to `JUDGE_VERDICT_SCHEMA` (`required` + `properties` for strict OpenAI/Codex `--output-schema` parity, while `parse_judge_verdict` treats omitted/blank `contract_ref` as optional `None`).
  - In Stage 4 (`verify_judge_verdict`), deterministically check that any non-empty `contract_ref` path (with optional `^[A-Za-z0-9._-]+$` `#anchor`) exists as a regular non-symlink blob at `base_sha` (stripping invalid or head-only citations to `None` with a `stripped_invalid_contract_ref` note without dropping valid code findings, before escaping/sanitizing in Case Files and GitHub PR comments).

### M8 — Optional Stage 0.5 Charter & Scope Early-Stop Gate

- **Files:** `src/anvil_review/policy.py`, `src/anvil_review/prompts.py`, `src/anvil_review/pipeline.py`, `src/anvil_review/models.py`, `src/anvil_review/render.py`.
- **Design:**
  - Add opt-in `[charter_gate]` (`enabled = false` by default, configurable `tiers = ["light", "standard", "deep"]`, optional `max_subsystems`) running a single blind Stage 0.5 gate (`CHARTER_GATE_SCHEMA`, `charter_gate`) **before** Stage 1/2/3:
    - Evaluates **scope alignment** (against `base_sha` charter/contract docs), **bundling/separability**, and **surface cost** (`subsystems_touched`), verifying any emitted `contract_refs` strictly against `base_sha` regular blobs.
    - Can short-circuit the round cleanly (`status = "completed"`, `recommendation = "Comment"`, `status_reason = "charter_gate_stopped"`) with an actionable split recommendation and rendered `Charter & Scope Gate` banner *before* spending Stage 1/2/3 LLM calls, and **fails open** into normal Stage 1/2/3 review on non-sandbox/non-cancel stage errors or malformed output.

> **v2.2.0 Implementation Status:** Milestones **M6–M8** (base-SHA `[policy_docs]` / `[[contract_docs]]`, verifiable `contract_ref` citations, and opt-in blind Stage 0.5 `charter_gate` early-stop gate) are implemented and verified across the offline core and `[github]` unit suites, deterministic `validate`, and incremental `anvil-review` dogfood reviews.

---

## 7. Phase 3 (`v2.3`) — Stdlib Repo Memory & Isolated Provenance Lane (`M9–M10`)

### M9 — Lightweight SQLite + FTS5 Repo Activity Index (`queue_store.py` / `repo_index.py`)

- **Files:** `src/anvil_review/queue_store.py` (or new `src/anvil_review/repo_index.py`), `src/anvil_review/coordinator.py`, `src/anvil_review/git_context.py`.
- **Zero-dependency design:** Reuse `sqlite3` (bundled with FTS5 in standard Python 3.12+ builds) inside `QueueStore` to passively index open/recent PRs, file touch maps, and repository issues/ADRs from webhooks and `git log`:

```sql
CREATE TABLE IF NOT EXISTS pr_index (
    repo_full_name TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    state TEXT NOT NULL,           -- open | closed | merged
    title TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo_full_name, pr_number)
);

CREATE TABLE IF NOT EXISTS pr_files (
    repo_full_name TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (repo_full_name, pr_number, path)
);

CREATE TABLE IF NOT EXISTS issue_index (
    repo_full_name TEXT NOT NULL,
    item_number INTEGER NOT NULL,
    kind TEXT NOT NULL,            -- issue | pr | adr
    state TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo_full_name, kind, item_number)
);

CREATE VIRTUAL TABLE IF NOT EXISTS issue_fts USING fts5(
    repo_full_name UNINDEXED,
    kind UNINDEXED,
    item_number UNINDEXED,
    title,
    summary
);
```

- **What Stage 0 surfaces deterministically:**
  - **Open sibling PR overlap:** *"Open PR #N modifies overlapping files `[a.py, b.py]` (`merge-order coordination hazard`)."*
  - **Recent git history on touched files:** Top 5 recent commits touching `active_files` (from `git log -n 5 --oneline` at `base_sha`).
  - **Related closed/declined items:** FTS5 query matching changed module/feature terms, injected strictly inside `<untrusted_repo_activity>` delimiters (`max 4 KB`).
- **Trust invariant:** Activity summaries go to `explorer`, optional `charter_gate`, and Case File context — **never** allowing an external issue comment to suppress a Stage 2/3 correctness finding.

### M10 — Isolated Claim-vs-Evidence Provenance Auditor (`evidence_provenance`)

- **Files:** `src/anvil_review/prompts.py`, `src/anvil_review/pipeline.py`, [contracts.md](contracts.md).
- **Problem solved:** Checking whether PR claims match the head commit (e.g., whether cited test runs were run on an older commit or missing dependencies, whether benchmark claims compare against `main` vs an old tag, or whether newly added fields are omitted from the summary) requires reading `pr_body` — yet feeding `pr_body` into correctness reviewers opens the `32/33` bias-injection vector documented in [research-and-references.md](research-and-references.md) (`arXiv:2603.18740`).
- **Cleanroom resolution:** Keep `correctness_invariants`, `contracts_hygiene`, `simplicity_scope`, and code-defect `verifier_judge` **100% blind to `pr_body`**. Run `evidence_provenance` only as an **opt-in, strictly isolated Stage 2 governance pass** whose output:
  1. Checks `pr_body` claims strictly *against* `diff_ctx` (`diff_stat`, `head_sha`, changed APIs/docs) for **undisclosed limitations, stale-SHA evidence, or missing claim support**.
  2. **Can only add governance/evidence findings — it has zero authority to waive, downgrade, or dismiss any code defect** emitted by the blind code reviewers.

---

## 8. Phase 4 (`v2.3`–`v2.4`) — Interactive Refinement, Risk Escalation & Verification Plans (`M11–M12`)

### M11 — Evidence-Gated Review-Comment Thread Replies

- **Files:** `src/anvil_review/github_app.py`, `src/anvil_review/queue_store.py`, `src/anvil_review/coordinator.py`, `src/anvil_review/github_publisher.py`.
- **Design:**
  - Route `pull_request_review_comment` (`created`, non-bot) webhook events replying to an `anvil-review` inline finding (`<!-- anvil-review:finding=<fingerprint> -->`).
  - Pass the cited finding + author question + current `head_sha` repo access to a cold Stage 3 verification query configured to verify counter-arguments strictly against code (`anti-sycophancy rule`: withdraw a finding *only* with a concrete verified `file:line` call path proving unreachability; otherwise respond with the exact reproducing path).

### M12 — Risk-Based Stage 3 Escalation, Label Routing & Post-`Approve` Verification Plans

- **Risk-Based Judge Escalation (`pipeline.py`):** Automatically classify round risk (`low` / `medium_high`) from `diff_summary` (`high_risk_files`, changed lines, crate/subsystem spread, or initial blocker count) and optionally route Stage 3 `verifier_judge` to a configured `--escalation-stage-model` so cheap/fast judges handle trivial rounds while frontier judges gate complex diffs.
- **Malicious Audit Line & Label Classification (`github_publisher.py`, `policy.py`):** Surface an explicit prompt-injection / untrusted-content screen summary in the Case File header and support optional `[labels]` taxonomy mapping from `.anvil-review.toml`.
- **Post-`Approve` Verification Plan Generator (optional flag / `@anvil-review test-plan`):** For runtime, serving, or performance PRs that pass verification with zero blockers (`Approve`), synthesize a bounded post-review **Live/Hardware Verification Plan** naming concrete A/B configurations, existing observability metrics verified in the repo, and explicit *"do not run / stop when"* criteria so scarce hardware time is never wasted.

---

## 9. Implementation Sequencing, Release PRDs & Promotion Gates

| Order | Milestone | Release PRD | Primary Files | Latency / Value Target | Promotion Gate |
| :---: | --- | --- | --- | --- | --- |
| **0** | **M0** App hardening, crash recovery & interrupt safety | `v0.2-hardening` | `coordinator.py`, `queue_store.py`, `github_client.py`, `github_publisher.py`, `cli.py`, `compare.py` | OpenShell on all PRs; zero stuck jobs/Check Runs; safe Ctrl-C teardown | Offline coordinator/recovery/host-refusal suite green |
| **1** | **M1** Stage telemetry & `profile` CLI | `v2.0-latency` | `models.py`, `harnesses.py`, `profile.py`, `cli.py` | Full per-turn/token/cache visibility | Offline unit tests + `--no-project` CI green |
| **2** | **M2** Stage 0 context pack & prefix alignment | `v2.0-latency` | `context_pack.py`, `git_context.py`, `prompts.py` | Cut `standard` `p50` `130s -> <= 95s`; canonical judge ordering | `compare --baseline-receipt benchmarks/v1-ablation-receipt.json` (`F1 >= 74%`, `P >= 90%`) |
| **3** | **M3** Stage 2.5 pre-filter & clean fast-path | `v2.0-latency` | `verify.py`, `prompts.py`, `pipeline.py` | Halve judge drops (`161 -> <= 70`); clean `p50 <= 45s` | Clean-control FPR stays `<= 0–5%`; `R >= 61%` |
| **4** | **M4** Round 2+ delta-first & convergence | `v2.0-latency` | `pipeline.py`, `prompts.py` | Cut Round 2+ wall `>= 50%` (`<= 60s`) | Zero dropped valid regressions on multi-round tests |
| **5** | **M5** Asymmetric profiles & shared OpenShell | `v2.0-latency` | `compare.py`, `sandbox.py`, `pipeline.py`, `cli.py`, `benchmarks/asymmetric-speed-matrix.example.toml` | `standard` `p50 <= 75s`; zero local GPU `124` timeouts; stage-group barrier | OpenShell single-archive `custody_verified` tests pass |
| **6** | **M5b** In-session host-delegated mode (`--harness host`) | `v2.1-host-mode` | `host_harness.py`, `pipeline.py`, `prompts.py`, `validate.py`, `render.py`, `.agents/`, `.claude/` | No-CLI cloud-session support after `M0`/`M2`/`M5` shared barrier *(or standalone after `M0`)* | Fake-host loop tests (`light`/`standard`/`deep`/mixed) + live session smoke |
| **7** | **M6–M8** Path-scoped contracts, `contract_ref`, charter pre-gate | `v2.2-contracts` | `policy.py`, `verify.py`, `pipeline.py`, `configuration.md` | Catch contract drift automatically; fast out-of-scope exits | Expand `benchmarks/corpus.json` with contract-drift cases |
| **8** | **M9–M10** SQLite FTS5 repo index & isolated provenance lane (`v2.3.0` shipped) | `v2.3-memory-refinement` | `queue_store.py`, `repo_index.py`, `prompts.py` | Surface sibling-PR & stale-evidence issues | Offline unit, isolation & dogfood suites green (`T001`–`T002`) |
| **9** | **M11–M12** Thread replies, risk escalation, verification plans (`v2.3.0` shipped) | `v2.3-memory-refinement` | `github_app.py`, `coordinator.py`, `github_publisher.py`, `pipeline.py`, `policy.py`, `render.py` | Interactive refinement + actionable post-merge plans | Offline webhook/thread, risk/label/audit/plan & dogfood suites green (`T003`–`T004`) |

### Standard Verification Checklist for Every Future PR

Follow [CONTRIBUTING.md](../CONTRIBUTING.md#required-checks) and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml):

```bash
# 1. Core stdlib-only suite (must pass without cryptography installed)
PYTHONPATH=src uv run --no-project --with pytest pytest -q

# 2. Full suite with [github] extra
PYTHONPATH=src uv run --no-project --with pytest --with 'cryptography>=42' pytest -q

# 3. Deterministic validation against the committed v2.1 corpus & baseline receipt
PYTHONPATH=src python3 -m anvil_review validate \
  --manifest benchmarks/corpus.json \
  --eval-receipt benchmarks/v1-ablation-receipt.json \
  --json

# 4. Head-to-head challenger comparison against the frozen Opus 5.5 baseline (when pipeline/prompts change)
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --baseline-receipt benchmarks/v1-ablation-receipt.json \
  --baseline claude-opus-5-5-medium \
  --candidate name=challenger,harness=<harness>,model=<model>,effort=<effort> \
  --out-dir ./compare-v2 \
  --strict --json
```

### Permanent Non-Goals

- **No vector databases, embedding indices, or external graph stores** (`pyproject.toml` `dependencies = []`).
- **No merging `pr_body` prose into code-correctness stages** (`evidence_provenance` stays strictly separated and non-waiving).
- **No auto-approvals, auto-fixes, or silent commits** (`Approve` remains human-gated or explicit operator policy).
- **No live cloud/API calls or host-specific paths in CI tests or tracked fixtures** (always `127.0.0.1` and `example.test`).
