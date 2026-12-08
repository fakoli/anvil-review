# Anvil Review Architecture

## 1. Tiered Adversarial Review DAG

Anvil Review orchestrates a 4-stage pipeline (`pipeline.py`, `prompts.py`, `models.py`) fronted by deterministic merge-base diff collection and trusted-base policy loading:

```
              ┌────────────────────────────────────────────┐
              │ Stage 0: Git Context, Policy & Context Pack│
              │   • merge-base diff + hunk index           │
              │   • .anvil-review.toml & contracts from base│
              │   • Stage 0 Context Pack + auto routing    │
              └─────────────────────┬──────────────────────┘
                                    │
                        (optional Stage 0.5: charter_gate)
                        └─ stop -> Comment (charter_gate_stopped)
                                    │ (proceed / disabled / fail-open)
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
   tier == skip            tier in {light, std}             tier == deep
  (no LLM calls)          (no Stage 1 Explorer)                 │
                                    │                           ▼
                                    │             ┌──────────────────────────┐
                                    │             │ Stage 1: Explorer        │
                                    │             │ (Round 2+: delta amend)  │
                                    │             └─────────────┬────────────┘
                                    └─────────────┬─────────────┘
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Stage 2: Parallel Blind Specialists│
                               │   • light: 2 specialists           │
                               │   • standard: 3 specialists        │
                               │   • deep: 4 specialists            │
                               │   • (+ opt-in evidence_provenance  │
                               │     strictly isolated <pr_body>)   │
                               └──────────────────┬─────────────────┘
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Stage 2.5: Deterministic Pre-Filter│
                               │   • Parse CANDIDATE_CLAIMS_JSON    │
                               │   • Bounds/suppression/±3-ln dedup │
                               │   • Clean-PR fast-path routing     │
                               └──────────────────┬─────────────────┘
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Stage 3: Skeptical Verifier Judge  │
                               │   • Re-opens every cited file:line │
                               │   • Optional medium_high escalation│
                               │   • Emits JUDGE_VERDICT_SCHEMA JSON│
                               └──────────────────┬─────────────────┘
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Stage 4: Deterministic Gate (0 LLM)│
                               │   • Path/blob/line-bounds check    │
                               │   • Hunk eligibility & dedup       │
                               │   • Suppressions & inline cap (5)  │
                               └──────────────────┬─────────────────┘
                                                  ▼
                                   (opt-in Stage 3.5 if Approve:
                                    blind verification_plan)
                                                  │
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Redact + Atomic Case Store +       │
                               │ Static HTML/MD + GitHub Publisher  │
                               └────────────────────────────────────┘
```

### Tier Routing Rules (`auto`)

`_resolve_tier_and_diff_summary` in `src/anvil_review/pipeline.py` routes each review as follows:

1. **Explicit tier override:** `--tier skip` returns `skip` (`status_reason="explicit_skip"`). Explicit `light`, `standard`, or `deep` runs that tier directly (still computing `diff_summary` and filtering `active_files`).
2. **High-risk path detection (`_is_high_risk_path`):** Checked **before** `ignore_paths` and lockfile auto-skip so security-sensitive paths are never skipped:
   - Any path under `.github/workflows/` or `.github/actions/`.
   - Any non-documentation file (suffix not in `{".md", ".rst", ".txt", ".adoc"}`) whose path segments split on `[-_.]+` intersect `{auth, authn, authz, oauth, jwt, security, crypto, rbac, permission, permissions, secret, secrets, credential, credentials, iam}`.
   - Renames/copies check both new and old paths.
3. **Ignored paths & lockfile auto-skip:**
   - Non-high-risk paths matching `.anvil-review.toml` `ignore_paths` globs are placed in `ignored_files` and excluded from `active_files`.
   - Non-high-risk files whose basename is in `_AUTO_SKIP_LOCKFILE_BASENAMES` (`uv.lock`, `poetry.lock`, `pipfile.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lockb`, `bun.lock`, `cargo.lock`, `gemfile.lock`, `composer.lock`, `go.sum`, `flake.lock`, `pubspec.lock`, `packages.lock.json`, `.terraform.lock.hcl`, `npm-shrinkwrap.json`, `pdm.lock`) are excluded from `active_files`.
4. **Automatic skip gates (`tier == "auto"`):**
   - Empty diff (`changed_files` empty) -> `skip` (`empty_diff`)
   - All changed files matched `ignore_paths` -> `skip` (`all_changed_files_ignored`)
   - No `active_files` remain after lockfile filtering -> `skip` (`lockfile_or_generated_only`)
5. **Size & risk thresholds (`TierThresholds` from `.anvil-review.toml`):**
   Let `total_changed_lines = added_lines + deleted_lines` across `active_files` (default `light_max_lines=150`, `light_max_files=3`, `deep_min_lines=1000`, `deep_min_files=15`):
   - **Deep (`deep`):** `high_risk_files` is non-empty, OR `total_changed_lines >= deep_min_lines`, OR `len(active_files) >= deep_min_files`.
   - **Light (`light`):** `total_changed_lines <= light_max_lines` AND `len(active_files) <= light_max_files`.
   - **Standard (`standard`):** Everything in between.

### Specialist Sets & Round Statuses

Default Stage 2 specialist tuples (`TIER_SPECIALISTS` in `src/anvil_review/prompts.py`):

| Resolved Tier | Stage 1 Explorer | Default Stage 2 Specialists |
| --- | --- | --- |
| `skip` | Skipped | None |
| `light` | Skipped | `correctness_invariants`, `contracts_simplicity` |
| `standard` | Skipped by default (opt-in via `run_explorer=True`) | `correctness_invariants`, `contracts_hygiene`, `simplicity_scope` |
| `deep` | Runs | `value_charter`, `subtraction`, `contracts_hygiene`, `correctness_invariants` |

- `--stages` overrides the default Stage 2 specialist list (additional registered specialist prompts include `contracts_gates` and `code_correctness`).
- **Round statuses (`ROUND_STATUSES`):** `completed` (including `status_reason="charter_gate_stopped"` when opt-in Stage 0.5 Charter Gate stops early with `recommendation="Comment"`), `skipped`, `degraded` (partial Stage 2 failure without `--strict-specialists`, or incomplete sandbox custody verification — automatically downgrades `"Approve"` to `"Comment"`), or `failed`.
- **Language hint overlays (`_LANGUAGE_HINT_RULES`):** Unless `--no-language-hints` is passed, deterministic extension-based checklists are added for `.py`, `.rs`, `.ts/.tsx/.js/.jsx/.mjs/.cjs`, `.go`, `.c/.cpp/.cc/.cxx/.h/.hpp/.hh`, `.java/.kt/.kts`, `.sh/.bash`, and `.sql`.

## 2. Incremental Diff, Delta Mode & Blind Isolation

`src/anvil_review/git_context.py` collects read-only git context without mutating the repository:

- **Merge-base diffing:** Computes `merge_base_sha` between `base_sha` and `head_sha` (or `HEAD` when `--head WORKTREE` is used), parses unified diff hunks (`FileDiff`, `Hunk`) including `right_commentable_lines` and `left_commentable_lines`, and prioritizes source files ahead of lockfiles/generated outputs (`_LOCKFILE_NAMES`, `_GENERATED_SUFFIXES`, `_GENERATED_DIRS`) within `MAX_DIFF_CHARS = 120_000` without cutting mid-hunk. Omitted/truncated paths are surfaced in a `Diff Budget Notice`.
- **Round 2+ incremental delta (`delta_mode`) & convergence guard:**
  - `_resolve_prior_round_context` and `verify.build_prior_round_context` inspect prior `completed` or `degraded` rounds (excluding `status_reason == "charter_gate_stopped"` short-circuit rounds) in `case.json` to retrieve `prior_head_sha`, a validated non-error `explorer.md` dossier, active `verified_findings` from the latest full verified round, and deduplicated `resolved_findings`, `suppressed_findings`, and `dropped_judge` records (excluding mechanical `dropped_deterministic` drops and active/resolved/suppressed claim matches, with `compute_dropped_fingerprint` SHA-256[:32] fingerprints) across prior rounds.
  - If `prior_head_sha` is an ancestor of `head_sha`, `_collect_delta_detail` sets `delta_mode = "direct"` and supplies `prior_head_sha..head_sha` to Stage 1 Explorer (when enabled) and to Stage 2/3 via `build_blind_shared_prefix` across `light`, `standard`, and `deep` tiers.
  - If the PR was rebased, amended, or force-pushed (`merge-base --is-ancestor` fails or commit is missing), `_collect_delta_detail` sets `delta_mode = "rebased_fallback"` and attaches `git range-diff` output for Stage 1 Explorer when available, while blind Stage 2/3 prompts omit `range-diff` (to prevent commit subjects/messages from leaking) and direct reviewers to re-verify against the full merge-base diff without crashing.
  - Stage 2 specialists receive `## Stage 2 Incremental Focus` directing adversarial depth onto `delta_diff` hunks and affected callers while preserving unresolved persisting findings; Stage 3 `verifier_judge` receives a bounded, sanitized, dynamically fenced `## Convergence Guard (Prior Decisions & Disproved Claims)` suffix to prevent re-raising previously disproved claims or oscillating across rounds.
- **Blind separation of duties & canonical shared prefix (`context_pack.py`, `prompts.py`):**
  - Stage 0 (`context_pack.build_context_pack`) pre-stages bounded snapshots of small modified files (`<= 250` lines, `<= 24 KB` total), `collect_function_context_diff` (`git diff -W`, `<= 16 KB`) for skipped large files without altering inline `-U3` hunk parsing, stdlib `ast` / regex symbol caller lookups via `git grep` (`<= 20` matches / `<= 12 KB`), and sibling test filenames, wrapped in dynamic-fence `<untrusted_repo_context>` delimiters. `repo_index.py` also populates bounded sibling PR overlaps, recent base commits, and closed-item FTS5 matches inside `<untrusted_repo_activity>` (max `4 KB`) for Stage 1 `explorer` unless `--no-repo-activity` is passed.
  - Only Stage 1 (`explorer`) sees the PR `title` and `commit_log`; only opt-in isolated `evidence_provenance` sees `<untrusted_pr_body>` (zero authority to suppress or downgrade code findings).
  - Stage 2 code specialists, `charter_gate`, `verifier_judge`, `thread_reply`, and Stage 3.5 `verification_plan` stay 100% blind to `pr_body`: `build_blind_shared_prefix` contains only code/diff/policy context (`pr_body` is ignored by `build_stage_prompt` for all blind stages), while `serialize_json_schema` emits canonical `sort_keys=True` schemas and Stage 0/4 `security_audit` telemetry tracks boundary enforcement and neutralized XML markers.

## 3. Stage 2.5 Pre-Filter, Stage 3 Judge Schema & Stage 4 Verification Gate

Stage 2 specialists are instructed to append an optional `CANDIDATE_CLAIMS_JSON` array (`path`, `side`, `line_start`, `line_end`, `severity`, `category`, `title`) alongside concise Markdown analysis. Before launching Stage 3, `pipeline.py` runs zero-LLM Stage 2.5 (`prefilter_candidate_claims` in `src/anvil_review/verify.py`):

1. Parses each specialist's `CANDIDATE_CLAIMS_JSON` block (`parse_candidate_claims`) while falling back to full Markdown whenever structured blocks are absent or malformed.
2. Normalizes paths and validates repository blob existence and line bounds (`_check_claim_repo_grounding`), drops non-existent/binary/empty/out-of-bounds claims, applies trusted-base `.anvil-review.toml` `[[suppressions]]`, and collapses near-duplicate claims on the same `(path, side)` within `+/- 3` lines (`_collapse_near_duplicate_claims`).
3. Passes the sanitized Stage 2.5 summary to Stage 3, and activates the compact clean-PR confirmation Stage 3 prompt (omitting `## Specialist Report:` Markdown blocks while preserving the Stage 2.5 summary and `Convergence Guard`) **only** when zero specialists failed, `len(spec_outputs) == len(active_specialists)`, every active specialist emitted valid structured claims (`all_structured_valid == True`), zero actionable (`blocker`/`should_fix`) candidate claims remain, zero `blocker`/`should_fix` claims were dropped on grounding/schema grounds (`reason != "near_duplicate"`), and no open unfixed `prior_findings` remain from earlier rounds.

Stage 3 (`verifier_judge`) is required to emit a single JSON object conforming to `JUDGE_VERDICT_SCHEMA` (`schema_version = "1.0"`, `recommendation` in `{"Approve", "Changes Requested", "Comment"}`, `summary_markdown`, `findings`, and `dropped_findings`).

Stage 4 (`src/anvil_review/verify.py`) is a zero-LLM deterministic gate consisting of `parse_judge_verdict` and `verify_judge_verdict`:

1. **Verdict & schema parsing (`parse_judge_verdict`):**
   - Accepts direct JSON, fenced JSON (` ```json `), or extracted JSON objects up to `_MAX_JUDGE_OUTPUT_CHARS = 2_000_000`.
   - Enforces required top-level keys (`schema_version`, `recommendation`, `summary_markdown`, `findings`, `dropped_findings`) and per-finding fields (`finding_id`, `severity`, `category`, `path`, `line_start`, `line_end`, `side`, `title`, `evidence`, `why_it_matters`, `suggested_fix`, `verification_proof`, `source_stages`).
   - Invalid individual finding objects are demoted to `dropped_deterministic` rather than discarding valid sibling findings.
2. **Path safety normalization (`_normalize_finding_path`):**
   - Rejects empty paths, NUL bytes, backslashes, leading `/`, control characters, Windows drive prefixes, trailing `/`, and `.`, `..`, or `.git` segments.
3. **Git blob & line-bounds grounding (`_inspect_git_blob` / `_inspect_worktree_file`):**
   - For `side == "RIGHT"`, inspects the blob at `head_sha` (or safely resolves regular non-symlink files inside `repo_path` for `WORKTREE`).
   - For `side == "LEFT"`, inspects `merge_base_sha or base_sha` (resolving `old_path` for `R`/`C` renames/copies).
   - Drops findings pointing to missing paths (`missing_path_at_head` / `missing_path_at_base`), symlinks/non-regular entries (`non_regular_file`), binary files (`binary_file`), empty files (`empty_file`), or out-of-bounds lines (`line_end > blob.line_count` -> `line_out_of_bounds`).
4. **Diff-hunk inline grounding (`_is_inline_eligible_span` via `_check_claim_repo_grounding`):**
   - Checks whether `[line_start, line_end]` falls inside parsed unified diff hunks (`right_lines` / `left_lines` or commentable line sets) to set `finding.inline_eligible`. Findings on existing repository lines outside diff hunks remain verified case findings with `inline_eligible = False`.
5. **Shift-resilient fingerprinting & deduplication (`compute_finding_fingerprint`, `compute_dropped_fingerprint`, `_deduplicate_findings`):**
   - Computes `SHA-256[:32]` over `(norm_path, side, norm_category, norm_title, norm_evidence)` with line-number references normalized out, and `compute_dropped_fingerprint` (`SHA-256[:32]` over normalized `(path, title)`) for every `DroppedFinding`.
   - Groups findings by `(path, side)`, sorts by `(-SEVERITY_RANK[severity], orig_idx)` (`blocker=3, should_fix=2, subtract=1, nit=0`), merges `source_stages` across duplicates (matching fingerprint, or overlapping line range with identical category or normalized title), and moves duplicates to `dropped_deterministic` (`reason="duplicate"`).
6. **Suppressions, cross-round lifecycle & convergence guard (`_apply_suppressions`, `_apply_cross_round_lifecycle`, `build_prior_round_context`):**
   - Applies `.anvil-review.toml` `[[suppressions]]` rules (guarding `title_pattern` with `_is_safe_title_regex`, max length 256), setting `status="suppressed"` and `inline_selected=False`.
   - Marks active findings against prior completed/degraded rounds as `new`, `persisting`, or `resolved`, and emits a deterministic convergence notice in `notes` if a `new` active finding matches a prior dropped claim's fingerprint.
   - Verifies any non-empty `contract_ref` citation strictly as a regular non-symlink blob at `base_sha`, stripping invalid or head-only references to `None` (`stripped_invalid_contract_ref`) while keeping verified code findings intact.
7. **Inline comment selection & recommendation guard (`_select_inline_findings`):**
   - Selects up to `max_inline_comments` (default `5`) `inline_eligible` findings with `severity in {"blocker", "should_fix"}`, sorted by `(-SEVERITY_RANK[severity], path, line_start, line_end, finding_id)`.
   - Upgrades recommendation to `"Changes Requested"` if `blockers > 0`; downgrades `"Changes Requested"` to `"Comment"` if `blockers == 0` and `should_fix == 0` and claims were dropped or suppressed.

## 4. Trusted-Base Policy & Operator-Only Model Pinning

Two trust rules keep a pull request from influencing its own review:

- **Repository policy and contract docs come from the base commit.** `src/anvil_review/policy.py` reads `.anvil-review.toml`, `[labels]` rules, workflow filenames, bounded `AGENTS.md` / `CONTRIBUTING.md` excerpts, `[policy_docs]` (`always_include`, `charter_doc`), and active-file-matched `[[contract_docs]]` exclusively from `base_sha` via `git ls-tree` and `git show`. PR branches cannot inject ignore rules, suppressions, contract prose, charter gates, `[labels]` overrides, or prompt overrides. Policy and contract prose reaches reviewers only inside `<untrusted_repo_policy source="base_sha" ...>` delimiters.
- **Models are pinned by the operator.** Harness, model, and effort bindings come only from CLI flags and operator environment variables, never from repository files. Non-`mock` stages fail closed (exit `2`) unless every stage resolves an explicit model or `--allow-default-model` is set.

The full `.anvil-review.toml` schema, model-precedence rules, and environment variables are documented in [Configuration](configuration.md).

## 5. Defense-in-Depth Confinement Matrix (CLI + OpenShell)

### Layer 1: Read-Only CLI Adapters (`src/anvil_review/harnesses.py`)

Prompts are passed on `stdin` (NDJSON envelope for `agy`, plain/formatted text for `claude`/`codex`/`pi`) rather than argv to avoid OS command-line length caps and secret exposure. Subprocess environments are filtered through `build_sanitized_env` (`_SAFE_ENV_KEYS` + `LC_*`).

| Harness | Binary | `confinement_mode` | `supports_json_schema` | Exact Command Pattern & Read-Only Flags |
| --- | --- | --- | --- | --- |
| `claude` | `claude` | `"restricted"` (if `--restricted` in `--help`) else `"setting-sources"` | Probed (`--json-schema` in `--help`) | `claude -p --output-format {json\|text} --no-session-persistence --permission-mode plan --tools Read,Glob,Grep --disable-slash-commands --strict-mcp-config --mcp-config '{"mcpServers":{}}' [--safe-mode] [--restricted \| --setting-sources user] [--json-schema <schema>] [--model <m>] [--effort <e>]` (preserves user OAuth via stdin; no `--bare`) |
| `codex` | `codex` | `"sandbox-read-only"` | Probed (`--output-schema` in `exec --help`) | `codex exec --sandbox read-only --ephemeral --color never --json --ignore-rules -c project_doc_max_bytes=0 -c features.hooks=false -c features.plugins=false [--skip-git-repo-check] -C <cwd> [-o <tmpfile>] [--output-schema <tmpfile>] [-m <m>] [-c model_reasoning_effort=<json>] -` |
| `agy` | `agy` | `"plan-sandbox"` | Probed (`--json-schema` in `--help`) | `agy --mode plan --sandbox --input-format stream-json --output-format stream-json --disable-slash-commands --settings '{"enableTerminalSandbox":true}' [--json-schema <schema>] [--model <m>] [--effort <e>]` |
| `pi` | `pi` | `"tools-allowlist"` | `False` (fenced JSON instructions in stdin) | `pi -p --no-session --mode text --tools read,grep,find,ls --no-extensions --no-skills --no-context-files --no-prompt-templates --no-approve [--model <m>] [--thinking <e>]` |
| `mock` | `(builtin)` | `"in-memory"` | `False` | In-memory deterministic responder (or custom `executor` / `responder`) |
| `host` | `(in-session)` | `"host-delegated"` | `False` (schema embedded in `tasks/<stage>.md`) | Work-order pause/resume via `host_harness.HostSession` (`anvil-review run` + `--trust trusted` only; excluded from `_REGISTRY`; records `host-attested:<model>`) |

> Note: When running `codex` inside `--sandbox-backend openshell`, `pipeline.py` passes `--skip-git-repo-check -C <workspace_dir>` (`/sandbox/workspace` by default, matching the `.git`-free staged container tree) and appends `JUDGE_VERDICT_SCHEMA` instructions to the stdin prompt instead of passing a host `/tmp` `--output-schema` file path unreachable inside the container.

### Layer 2: Execution Isolation (`src/anvil_review/sandbox.py`)

| Backend | Executor Class | Isolation & Custody Guarantees |
| --- | --- | --- |
| `local` | `LocalExecutor` | Allowlists environment to `DEFAULT_LOCAL_ENV_ALLOWLIST`; executes each stage in a dedicated session/process group (`start_new_session=True`); cancels deterministically via `SIGTERM` then `SIGKILL` (`_ProcessGroupTracker`); records `custody_verified` and `teardown_status` in `SandboxReceipt`. |
| `openshell` | `OpenShellExecutor` | **Fail-closed preflight:** verifies binary on `PATH`, policy file existence, and `openshell status -o json` (`status == "connected"`) without falling back to `local`. **Clean archive staging:** rejects `WORKTREE`, creates `git archive --format=tar` of `<ref>^{tree}`, hashes archive (`staged_archive_sha256`), extracts with `filter="data"`, and verifies `.git` is absent. **Protected sandbox guard:** refuses any sandbox name > 19 chars (`MAX_SANDBOX_NAME_LENGTH`) or matching `DEFAULT_PROTECTED_SANDBOXES` (`default`, `main`, `prod`, `production`, `durable`, `shared`) or `_PROTECTED_KEYWORDS` (`primary`, `live`). **Secret env guard:** rejects env keys matching `AUTHORIZATION` (exact, case-insensitive) or containing `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, or `CREDENTIAL` (must use `--openshell-provider`); `pipeline.py` narrows OpenShell stage env to `LANG`, `LC_ALL`, `LC_CTYPE`, `PI_OFFLINE`. **Shared per-round lifecycle:** `run_review_pipeline` opens one session via `prepare()` + `run_stage_group()` (`create` -> `upload --no-git-ignore <staged_dir> /sandbox` once, shared across Stage 1/2/3 `sandbox exec -n <name> --no-tty --no-login-shell --workdir /sandbox/workspace --timeout <t> -- <cmd>` under read-only CLI flags, then one `stop` + `delete` + `get -o json` custody check in `cleanup()` at round end or on `cancel_event`; standalone `execute()` retains per-call create/upload/exec/teardown). |

## 6. Output, Queueing, Serving & GitHub Publishing Layer

### On-Disk Case File Layout (`case_store.py`, `redact.py`, `render.py`)

Every persisted JSON and Markdown file passes through `redact_text` / `redact_data` (`redact.py`, linear-time scrubbing of PEM private keys, URL userinfo, Bearer/Authorization headers, GitHub tokens, AWS keys, API keys, JWTs, and sensitive mapping keys) and is written under an advisory `.case.lock` (`fcntl.flock` / `msvcrt.locking`) via `fsync` + `os.replace`:

```
<case-dir>/
├── .case.lock
├── case.json
├── case.md
├── case.html
├── pr-comment.md
├── assets/
│   └── style.css
├── rounds/
│   └── round-01/
│       ├── round.json
│       ├── explorer.md
│       ├── correctness_invariants.md
│       ├── contracts_hygiene.md
│       ├── simplicity_scope.md
│       └── verifier_judge.md
└── reports/
    ├── round-01-explorer.html
    ├── round-01-explorer.md
    └── ...
```

### Loopback HTTP Server, SQLite WAL Queue & Coordinator (`github_app.py`, `queue_store.py`, `coordinator.py`)

- **HTTP server (`github_app.py`):** Binds `127.0.0.1` by default (loopback enforced unless `--allow-non-loopback`). Supports **combined** mode (single port serving `POST /webhook`, `GET /healthz`, and `GET /cases/<case_id>/...`) or **split-port** mode (`--cases-bind-port`, isolating read-only static Case Files on a separate port with no `/webhook` route).
  - Webhook verification checks bounded body size (`DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576`), constant-time `X-Hub-Signature-256` HMAC-SHA256, `X-GitHub-Delivery` idempotency, and event routing (`pull_request` actions `opened`, `synchronize`, `reopened`, `ready_for_review` on non-draft PRs; `issue_comment` `created` on PRs from non-bot accounts mentioning `@anvil-review`; `pull_request_review_comment` `created` in-thread replies referencing an App-authored `<!-- anvil-review:finding=<fp> -->` parent marker or `@anvil-review` mention routed to `reply_finding`), with `#anvil-review:ignore` suppressing all three event triggers.
  - Static Case File serving blocks path traversal, dotfile access, encoded slashes/NULs, and symlink escapes, and sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`, and `X-Frame-Options: DENY`.
- **SQLite WAL queue (`queue_store.py`):** Persists `webhook_deliveries`, `review_jobs` (`queued`, `debouncing`, `running`, `superseded`, `completed`, `failed`, plus `check_run_id`, `cleanup_pending`, and `cleanup_attempts`), and recovers orphaned `running` rows on startup via `ReviewCoordinator.recover_interrupted()` (`fail_interrupted_jobs()` + `list_pending_interrupted_cleanups()`, bounded by `MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3`), plus `pr_state` (`case_id`, `living_comment_id`, `last_head_sha`). Concurrent `reply_finding` jobs (`allow_concurrent=True`) bypass PR-level review supersession, deduplicate by `comment.id`, and enforce `DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR = 5` (releasing the delivery ID on cap).
- **Coordinator (`coordinator.py`):** Debounces rapid PR pushes (`debounce_seconds`, default `15.0` in `serve`), supersedes and cancels older in-flight runs for the same `(repo_full_name, pr_number)`, runs cold anti-sycophancy `thread_reply` verification (`run_thread_reply_check` -> `verify_thread_reply_verdict`, defaulting to `verifier_judge` stage config) for `reply_finding` jobs, prepares isolated ephemeral clones/checkouts (`DefaultGitCheckoutManager`), optionally executes `post_render_command`, and rejects non-mock PR reviews unless `sandbox_backend == "openshell"` or `--allow-unsandboxed-reviews` is explicitly enabled (`host` harness is structurally rejected in `serve`, `eval`, and `compare`).

### GitHub REST Client & Publisher (`github_client.py`, `github_publisher.py`)

- **`GitHubAppClient` (`github_client.py`):** Stdlib `urllib.request` client (`Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`) that rejects HTTP redirects carrying auth headers, validates HTTPS/loopback `api_base_url`, lazily imports `cryptography` only to sign `RS256` App JWTs (`[github]` extra), caches installation access tokens, provides `list_check_runs`, `get_pull_request_review_comment`, and `create_pull_request_review_comment_reply`, and retries idempotent `5xx` errors.
- **`GitHubReviewPublisher` (`github_publisher.py`):**
  1. Updates GitHub Check Runs (`queued` -> `in_progress` -> `completed` with conclusion `success`, `action_required`, `neutral`, `failure`, or `cancelled`, persisting `check_run_id` and closing orphaned runs via `on_interrupted`).
  2. Posts at most `max_inline_comments` (default `5`) verified `blocker`/`should_fix` inline comments on `COMMENT` reviews (with hidden `<!-- anvil-review:finding=<fp> -->` markers) and posts evidence-gated replies back to thread root comments (`in_reply_to_id`); if GitHub returns HTTP `422` (unanchorable diff lines), falls back cleanly to summary-only reporting.
  3. Upserts one compact living summary comment per PR keyed by `<!-- anvil-review:case=<case_id> -->` linking to `<public_base_url>/cases/<case_id>/case.html` when `--public-base-url` is configured.

## 7. Evaluation, Comparison & Validation Layer

The second half of the package measures the review engine instead of running it on live PRs. It reuses `run_review_pipeline` unchanged, so measured quality reflects production behavior:

- **`eval_harness.py`** scores verified findings against a frozen corpus of defect-bearing and clean-control PRs using deterministic 1-to-1 bipartite matching, and runs stage-count ablations across built-in profiles (`EVAL_PROFILES`). Optional cross-family adjudication is constrained by `validate_judge_independence` so no model family grades itself. See [Evaluation](evaluation.md) and [Evaluation Results](evaluation-results.md).
- **`compare.py`** runs head-to-head bakeoffs between pinned model/harness candidates on one diff or a corpus, clusters overlapping findings, and selects a winner with fixed gates and tie-breakers. See [Model Comparison](model-comparison.md).
- **`validate.py`** re-checks corpora, receipts, comparison bundles, and Case Files with zero LLM calls, so published numbers can be verified offline.
- **`profile.py`** (`anvil-review profile`) reads Case Files (lock-free via `case_store.read_case`) or evaluation receipts offline with zero LLM calls to compute the Stage 0..4 critical-path waterfall (`RoundRecord.diff_collect_s`, `policy_load_s`, optional `context_pack_s`, `verify_s`, `render_s`), Stage 2 all-specialist barrier (`stage_2_max_s`/`critical_path_s`/`stage_2_failed`, counting non-zero exit codes or empty-output stages as failed) vs completed-specialist straggler skew (`stage_2_min_s`/`stage_2_straggler`/`stage_2_barrier_skew_s`), per-stage `StageTelemetry` token/cache stats (or `None` on pre-M1 artifacts without `telemetry`), `SandboxReceipt.sandbox_setup_s`/`sandbox_teardown_s` rollups, and judge drop ratios.

## 8. CLI Reference

Every subcommand and flag is documented in the [CLI Reference](cli.md).
