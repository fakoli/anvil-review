# Anvil Review Architecture

## 1. Tiered Adversarial Review DAG

Anvil Review orchestrates a 4-stage pipeline (`pipeline.py`, `prompts.py`, `models.py`) fronted by deterministic merge-base diff collection and trusted-base policy loading:

```
              ┌────────────────────────────────────────────┐
              │ Stage 0: Git Context + Trusted-Base Policy │
              │   • merge-base diff + hunk index           │
              │   • .anvil-review.toml from base_sha       │
              │   • auto tier routing (skip/light/std/deep)│
              └─────────────────────┬──────────────────────┘
                                    │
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
                               └──────────────────┬─────────────────┘
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Stage 3: Skeptical Verifier Judge  │
                               │   • Re-opens every cited file:line │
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
- **Round statuses (`ROUND_STATUSES`):** `completed`, `skipped`, `degraded` (partial Stage 2 failure without `--strict-specialists`, or incomplete sandbox custody verification — automatically downgrades `"Approve"` to `"Comment"`), or `failed`.
- **Language hint overlays (`_LANGUAGE_HINT_RULES`):** Unless `--no-language-hints` is passed, deterministic extension-based checklists are added for `.py`, `.rs`, `.ts/.tsx/.js/.jsx/.mjs/.cjs`, `.go`, `.c/.cpp/.cc/.cxx/.h/.hpp/.hh`, `.java/.kt/.kts`, `.sh/.bash`, and `.sql`.

## 2. Incremental Diff, Delta Mode & Blind Isolation

`src/anvil_review/git_context.py` collects read-only git context without mutating the repository:

- **Merge-base diffing:** Computes `merge_base_sha` between `base_sha` and `head_sha` (or `HEAD` when `--head WORKTREE` is used), parses unified diff hunks (`FileDiff`, `Hunk`) including `right_commentable_lines` and `left_commentable_lines`, and prioritizes source files ahead of lockfiles/generated outputs (`_LOCKFILE_NAMES`, `_GENERATED_SUFFIXES`, `_GENERATED_DIRS`) within `MAX_DIFF_CHARS = 120_000` without cutting mid-hunk. Omitted/truncated paths are surfaced in a `Diff Budget Notice`.
- **Round 2+ incremental delta (`delta_mode`):**
  - `_resolve_prior_round_context` inspects the latest `completed` or `degraded` round in `case.json` to retrieve `prior_head_sha`, a validated non-error `explorer.md` dossier, and prior `verified_findings`.
  - If `prior_head_sha` is an ancestor of `head_sha`, `_collect_delta_detail` sets `delta_mode = "direct"` and supplies `prior_head_sha..head_sha` to Stage 1 Explorer.
  - If the PR was rebased, amended, or force-pushed (`merge-base --is-ancestor` fails or commit is missing), `_collect_delta_detail` sets `delta_mode = "rebased_fallback"`, attaches `git range-diff` output when available, and instructs Explorer to re-verify against the full merge-base diff.
- **Blind separation of duties (`prompts.py`):**
  - Only Stage 1 (`explorer`) sees the PR `title` and `commit_log`.
  - Stage 2 specialists and Stage 3 (`verifier_judge`) receive strictly blind context (`base_ref`, `head_ref`, `diff_stat`, optional `explorer_dossier`, `diff_text`, language hints, and untrusted-delimited base policy). `pr_body` is accepted for caller compatibility and intentionally ignored by `build_stage_prompt`.

## 3. Stage 3 Judge Schema & Stage 4 Deterministic Verification Gate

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
4. **Diff-hunk inline grounding (`_is_inline_eligible`):**
   - Checks whether `[line_start, line_end]` falls inside parsed unified diff hunks (`right_lines` / `left_lines` or commentable line sets) to set `finding.inline_eligible`. Findings on existing repository lines outside diff hunks remain verified case findings with `inline_eligible = False`.
5. **Shift-resilient fingerprinting & deduplication (`compute_finding_fingerprint`, `_deduplicate_findings`):**
   - Computes `SHA-256[:32]` over `(norm_path, side, norm_category, norm_title, norm_evidence)` with line-number references normalized out.
   - Groups findings by `(path, side)`, sorts by `(-SEVERITY_RANK[severity], orig_idx)` (`blocker=3, should_fix=2, subtract=1, nit=0`), merges `source_stages` across duplicates (matching fingerprint, or overlapping line range with identical category or normalized title), and moves duplicates to `dropped_deterministic` (`reason="duplicate"`).
6. **Suppressions & cross-round lifecycle (`_apply_suppressions`, `_apply_cross_round_lifecycle`):**
   - Applies `.anvil-review.toml` `[[suppressions]]` rules (guarding `title_pattern` with `_is_safe_title_regex`, max length 256), setting `status="suppressed"` and `inline_selected=False`.
   - Marks active findings against prior completed/degraded rounds as `new`, `persisting`, or `resolved`.
7. **Inline comment selection & recommendation guard (`_select_inline_findings`):**
   - Selects up to `max_inline_comments` (default `5`) `inline_eligible` findings with `severity in {"blocker", "should_fix"}`, sorted by `(-SEVERITY_RANK[severity], path, line_start, line_end, finding_id)`.
   - Upgrades recommendation to `"Changes Requested"` if `blockers > 0`; downgrades `"Changes Requested"` to `"Comment"` if `blockers == 0` and `should_fix == 0` and claims were dropped or suppressed.

## 4. Trusted-Base Policy Schema (`.anvil-review.toml`)

`src/anvil_review/policy.py` loads repository configuration and policy prose **exclusively from `base_ref_or_sha`** via `git ls-tree` and `git show <base_sha>:<relpath>` (skipping symlinks and non-regular blobs). PR branches cannot inject ignore rules, suppressions, or prompt overrides.

### Supported `.anvil-review.toml` Keys

| Key | Type | Default | Constraints & Behavior |
| --- | --- | --- | --- |
| `ignore_paths` | `list[str]` | `[]` | Non-empty glob patterns (`*`, `**`). Excluded from `active_files` unless the file is high-risk. |
| `max_inline_comments` | `int` | `5` | Non-negative integer capping selected inline PR comments per round. |
| `tier_thresholds.light_max_lines` | `int` | `150` | Non-negative integer; max changed lines (`added + deleted`) for `auto` -> `light`. |
| `tier_thresholds.light_max_files` | `int` | `3` | Non-negative integer; max `active_files` count for `auto` -> `light`. |
| `tier_thresholds.deep_min_lines` | `int` | `1000` | Non-negative integer; min changed lines for `auto` -> `deep`. |
| `tier_thresholds.deep_min_files` | `int` | `15` | Non-negative integer; min `active_files` count for `auto` -> `deep`. |
| `suppressions` | `list[table]` | `[]` | Array of `[[suppressions]]` tables; invalid entries emit warnings and are skipped. |

Threshold invariant: `light_max_lines <= deep_min_lines` and `light_max_files <= deep_min_files`; violations fall back to defaults with a `policy_config_invalid_field` warning.

Each `[[suppressions]]` table accepts:
- `path_glob` (`str`, optional)
- `category` (`str`, optional, case-insensitive exact match)
- `severity` (`str`, optional, case-insensitive exact match)
- `title_pattern` (`str`, optional, valid Python regex matched via `re.search` and guarded by `_is_safe_title_regex` at evaluation)
- `reason` (`str`, optional, default `""`)

At least one of `path_glob`, `category`, `severity`, or `title_pattern` is required per rule.

### Explicit Operator-Only Model & Effort Pinning

Model, harness, and reasoning-effort bindings come exclusively from operator CLI flags or operator environment variables—**never** from `.anvil-review.toml` or any repository file—to prevent untrusted branches from downgrading reviewer capability or redirecting inference requests:

- **Precedence per stage `(stage, resolved_harness)`:**
  1. `--stage-model STAGE=MODEL` (`stage_models[stage]`)
  2. `--harness-model HARNESS=MODEL` (`harness_models[resolved_harness]` or `ANVIL_REVIEW_MODEL_<HARNESS>`)
  3. `--model MODEL` (or `ANVIL_REVIEW_MODEL`) **only** when `resolved_harness == --harness` (the default model never leaks across mixed harnesses selected via `--stage-harness`).
- **Effort precedence:** `--stage-effort STAGE=EFFORT` -> `--effort EFFORT` -> harness default.
- **Fail-closed default:** Non-`mock` stages (`explorer`, Stage 2 specialists, Stage 3 `verifier_judge`) reject execution with exit code `2` if no explicit model resolves, unless `--allow-default-model` is explicitly set (`skip` tiers require zero LLM calls and do not trigger the check).
- **Asymmetric allocation & verification independence:** Consistent with two-stage verification systems (ByteDance BitsAI-CR, Anthropic Code Review, SWR-Bench), operators can pin high-recall models/efforts on Stage 2 specialists and a strong adversarial model (or different vendor harness via `--stage-harness verifier_judge=... --harness-model ...`) on Stage 3 `verifier_judge`, while capturing runtime-reported `resolved_model` telemetry in `round.json` and Case File HTML/Markdown tables.
- **Input hygiene:** Model and effort tokens reject empty strings, leading `-` (CLI flag injection), whitespace, and control characters.

| Operator Env Variable | Fallback Target | Precedence |
| --- | --- | --- |
| `ANVIL_REVIEW_MODEL` | Default `--model` | Overridden by `--model` |
| `ANVIL_REVIEW_MODEL_CLAUDE` | `--harness-model claude=...` | Overridden by `--harness-model claude=...` |
| `ANVIL_REVIEW_MODEL_CODEX` | `--harness-model codex=...` | Overridden by `--harness-model codex=...` |
| `ANVIL_REVIEW_MODEL_AGY` | `--harness-model agy=...` | Overridden by `--harness-model agy=...` |
| `ANVIL_REVIEW_MODEL_PI` | `--harness-model pi=...` | Overridden by `--harness-model pi=...` |

### Untrusted Prose Handling

`policy.py` also lists `.github/workflows/*.{yml,yaml}` at `base_sha` and reads `AGENTS.md` and `CONTRIBUTING.md` up to `MAX_POLICY_FILE_BYTES = 8192` per file and `MAX_POLICY_TOTAL_BYTES = 16384` total. `prompts.py` sanitizes control characters / XML-like tags and wraps the metadata and excerpts inside:

```xml
<untrusted_repo_policy source="base_sha" sha="<base_sha>">
...
</untrusted_repo_policy>
```

## 5. Defense-in-Depth Confinement Matrix (CLI + OpenShell)

### Layer 1: Read-Only CLI Adapters (`src/anvil_review/harnesses.py`)

Prompts are passed on `stdin` (NDJSON envelope for `agy`, plain/formatted text for `claude`/`codex`/`pi`) rather than argv to avoid OS command-line length caps and secret exposure. Subprocess environments are filtered through `build_sanitized_env` (`_SAFE_ENV_KEYS` + `LC_*`).

| Harness | Binary | `confinement_mode` | `supports_json_schema` | Exact Command Pattern & Read-Only Flags |
| --- | --- | --- | --- | --- |
| `claude` | `claude` | `"restricted"` (if `--restricted` in `--help`) else `"setting-sources"` | Probed (`--json-schema` in `--help`) | `claude -p --output-format {json\|text} --no-session-persistence --permission-mode plan --tools Read,Glob,Grep --disable-slash-commands --strict-mcp-config --mcp-config '{"mcpServers":{}}' [--safe-mode] [--restricted \| --setting-sources user] [--json-schema <schema>] [--model <m>] [--effort <e>]` (preserves user OAuth via stdin; no `--bare`) |
| `codex` | `codex` | `"sandbox-read-only"` | Probed (`--output-schema` in `exec --help`) | `codex exec --sandbox read-only --ephemeral --color never --ignore-rules -c project_doc_max_bytes=0 -c features.hooks=false -c features.plugins=false -C <cwd> [-o <tmpfile>] [--output-schema <tmpfile>] [-m <m>] [-c model_reasoning_effort=<json>] -` |
| `agy` | `agy` | `"plan-sandbox"` | Probed (`--json-schema` in `--help`) | `agy --mode plan --sandbox --input-format stream-json --output-format stream-json --disable-slash-commands --settings '{"enableTerminalSandbox":true}' [--json-schema <schema>] [--model <m>] [--effort <e>]` |
| `pi` | `pi` | `"tools-allowlist"` | `False` (fenced JSON instructions in stdin) | `pi -p --no-session --mode text --tools read,grep,find,ls --no-extensions --no-skills --no-context-files --no-prompt-templates --no-approve [--model <m>] [--thinking <e>]` |
| `mock` | `(builtin)` | `"in-memory"` | `False` | In-memory deterministic responder (or custom `executor` / `responder`) |

> Note: When running `codex` inside `--sandbox-backend openshell`, `pipeline.py` appends `JUDGE_VERDICT_SCHEMA` instructions to the stdin prompt instead of passing a host `/tmp` `--output-schema` file path unreachable inside the container.

### Layer 2: Execution Isolation (`src/anvil_review/sandbox.py`)

| Backend | Executor Class | Isolation & Custody Guarantees |
| --- | --- | --- |
| `local` | `LocalExecutor` | Allowlists environment to `DEFAULT_LOCAL_ENV_ALLOWLIST`; executes each stage in a dedicated session/process group (`start_new_session=True`); cancels deterministically via `SIGTERM` then `SIGKILL` (`_ProcessGroupTracker`); records `custody_verified` and `teardown_status` in `SandboxReceipt`. |
| `openshell` | `OpenShellExecutor` | **Fail-closed preflight:** verifies binary on `PATH`, policy file existence, and `openshell status -o json` (`status == "connected"`) without falling back to `local`. **Clean archive staging:** rejects `WORKTREE`, creates `git archive --format=tar` of `<ref>^{tree}`, hashes archive (`staged_archive_sha256`), extracts with `filter="data"`, and verifies `.git` is absent. **Protected sandbox guard:** refuses any sandbox name matching `DEFAULT_PROTECTED_SANDBOXES` (`default`, `main`, `prod`, `production`, `durable`, `shared`) or `_PROTECTED_KEYWORDS` (`primary`, `live`). **Secret env guard:** rejects env keys matching `AUTHORIZATION` (exact, case-insensitive) or containing `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, or `CREDENTIAL` (must use `--openshell-provider`); `pipeline.py` narrows OpenShell stage env to `LANG`, `LC_ALL`, `LC_CTYPE`, `PI_OFFLINE`. **Lifecycle:** `openshell sandbox create --name anvil-rev-<hex> --detach --no-tty --no-auto-providers` -> `sandbox upload --no-git-ignore <staged_dir> /workspace` -> `sandbox exec -n <name> --no-tty --no-login-shell --workdir /workspace --timeout <t> -- <cmd>` -> `stop` + `delete` + `get -o json` custody check. |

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
  - Webhook verification checks bounded body size (`DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576`), constant-time `X-Hub-Signature-256` HMAC-SHA256, `X-GitHub-Delivery` idempotency, and event routing (`pull_request` actions `opened`, `synchronize`, `reopened`, `ready_for_review` on non-draft PRs; `issue_comment` `created` on PRs from non-bot accounts mentioning `@anvil-review`), with `#anvil-review:ignore` suppressing both `pull_request` events (when present in the PR body) and `issue_comment` events (when present in the comment body).
  - Static Case File serving blocks path traversal, dotfile access, encoded slashes/NULs, and symlink escapes, and sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`, and `X-Frame-Options: DENY`.
- **SQLite WAL queue (`queue_store.py`):** Persists `webhook_deliveries`, `review_jobs` (`queued`, `debouncing`, `running`, `superseded`, `completed`, `failed`), and `pr_state` (`case_id`, `living_comment_id`, `last_head_sha`).
- **Coordinator (`coordinator.py`):** Debounces rapid PR pushes (`debounce_seconds`, default `15.0` in `serve`), supersedes and cancels older in-flight runs for the same `(repo_full_name, pr_number)`, prepares isolated ephemeral clones/checkouts (`DefaultGitCheckoutManager`), optionally executes `post_render_command`, and rejects external fork PRs unless `sandbox_backend == "openshell"` or `--allow-unsandboxed-forks` is explicitly enabled.

### GitHub REST Client & Publisher (`github_client.py`, `github_publisher.py`)

- **`GitHubAppClient` (`github_client.py`):** Stdlib `urllib.request` client (`Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`) that rejects HTTP redirects carrying auth headers, validates HTTPS/loopback `api_base_url`, lazily imports `cryptography` only to sign `RS256` App JWTs (`[github]` extra), caches installation access tokens, and retries idempotent `5xx` errors.
- **`GitHubReviewPublisher` (`github_publisher.py`):**
  1. Updates GitHub Check Runs (`queued` -> `in_progress` -> `completed` with conclusion `success`, `action_required`, `neutral`, or `failure`).
  2. Posts at most `max_inline_comments` (default `5`) verified `blocker`/`should_fix` inline comments on `COMMENT` reviews; if GitHub returns HTTP `422` (unanchorable diff lines), falls back cleanly to summary-only reporting.
  3. Upserts one compact living summary comment per PR keyed by `<!-- anvil-review:case=<case_id> -->` linking to `<public_base_url>/cases/<case_id>/case.html` when `--public-base-url` is configured.

## 7. Complete CLI Reference

Entrypoint: `anvil-review` (or `PYTHONPATH=src python3 -m anvil_review`).

### `anvil-review harnesses`

Inspect available local CLI harnesses.

| Flag | Default | Description |
| --- | --- | --- |
| `--json` | `False` | Emit JSON output (`probe_harnesses()` dictionary). |

### `anvil-review run`

Run adversarial review and render Case File.

| Flag | Default | Description |
| --- | --- | --- |
| `--repo REPO` | *(required)* | Target git repository path. |
| `--base BASE` | *(required)* | Base git ref/SHA to diff against. |
| `--head HEAD` | `"HEAD"` | Head git ref/SHA or `WORKTREE`. |
| `--out OUT` | *(required)* | Output Case File directory. |
| `--harness HARNESS` | `"claude"` | Default CLI harness (`claude`, `codex`, `agy`, `pi`, `mock`). |
| `--stage-harness STAGE=HARNESS` | `[]` | Override harness for one stage (repeatable). |
| `--model MODEL` | `None` | Explicit model for default harness (or `ANVIL_REVIEW_MODEL`). |
| `--effort EFFORT` | `None` | Optional reasoning/effort override. |
| `--harness-model HARNESS=MODEL` | `[]` | Pin model for a specific harness (repeatable; or `ANVIL_REVIEW_MODEL_<HARNESS>`). |
| `--stage-model STAGE=MODEL` | `[]` | Pin model for a specific pipeline stage (repeatable). |
| `--stage-effort STAGE=EFFORT` | `[]` | Override reasoning/effort for a specific stage (repeatable). |
| `--allow-default-model` | `False` | Allow non-`mock` harnesses to fall back to CLI default models when unpinned. |
| `--title TITLE` | `""` | Optional Case File title. |
| `--timeout TIMEOUT` | `300` | Per-stage timeout seconds. |
| `--max-workers MAX_WORKERS` | `4` | Max parallel specialists. |
| `--tier {auto,skip,light,standard,deep}` | `"auto"` | Review depth tier. |
| `--stages STAGES` | `None` | Comma-separated specialist stages to run in Stage 2 (overrides tier specialists). |
| `--sandbox-backend {local,openshell}` | `"local"` | Execution isolation backend. |
| `--openshell-binary OPENSHELL_BINARY` | `"openshell"` | OpenShell CLI binary name or path. |
| `--openshell-gateway OPENSHELL_GATEWAY` | `None` | Optional OpenShell gateway name. |
| `--openshell-template OPENSHELL_TEMPLATE` | `None` | Optional OpenShell sandbox template. |
| `--openshell-policy OPENSHELL_POLICY` | `None` | Optional OpenShell policy YAML/JSON file path. |
| `--openshell-provider OPENSHELL_PROVIDER` | `[]` | OpenShell provider attachment (repeatable). |
| `--openshell-cpu OPENSHELL_CPU` | `None` | Optional OpenShell CPU allocation. |
| `--openshell-memory OPENSHELL_MEMORY` | `None` | Optional OpenShell memory allocation. |
| `--public-base-url PUBLIC_BASE_URL` | `None` | Optional public HTTP/HTTPS base URL for Case File links. |
| `--no-language-hints` | `False` | Disable language-specific review hint overlays. |
| `--strict-specialists` | `False` | Fail the review round if any Stage 2 specialist fails. |
| `--json` | `False` | Emit JSON summary. |

### `anvil-review render`

Re-render static HTML/Markdown from an existing Case File. Always emits JSON output regardless of `--json`.

| Flag | Default | Description |
| --- | --- | --- |
| `--case-dir CASE_DIR` | *(required)* | Existing Case File directory. |
| `--public-base-url PUBLIC_BASE_URL` | `None` | Optional public HTTP/HTTPS base URL for Case File links. |
| `--json` | `False` | Emit JSON output (accepted for CLI consistency; `render` always outputs JSON). |

### `anvil-review webhook-check`

Dry-run GitHub webhook signature & routing. Always emits JSON output regardless of `--json`.

| Flag | Default | Description |
| --- | --- | --- |
| `--event EVENT` | *(required)* | GitHub event header (e.g. `pull_request`). |
| `--payload PAYLOAD` | *(required)* | Path to JSON payload file. |
| `--signature SIGNATURE` | `None` | Optional `X-Hub-Signature-256` value. |
| `--secret-env SECRET_ENV` | `None` | Env var holding webhook secret. |
| `--bot-mention BOT_MENTION` | `"@anvil-review"` | Bot mention trigger. |
| `--opt-out-tag OPT_OUT_TAG` | `"#anvil-review:ignore"` | Opt-out marker tag. |
| `--json` | `False` | Emit JSON output (accepted for CLI consistency; `webhook-check` always outputs JSON). |

### `anvil-review serve`

Run loopback webhook listener, Case File server, and queue coordinator.

| Flag | Default | Description |
| --- | --- | --- |
| `--bind-host BIND_HOST` | `"127.0.0.1"` | Loopback bind IP. |
| `--bind-port BIND_PORT` | `8787` | Webhook HTTP bind port. |
| `--cases-bind-port CASES_BIND_PORT` | `None` | Optional separate port for read-only static Case File serving. |
| `--allow-non-loopback` | `False` | Allow binding to a non-loopback address. |
| `--public-base-url PUBLIC_BASE_URL` | `None` | Optional public HTTP/HTTPS base URL for Case File links. |
| `--cases-dir CASES_DIR` | `".anvil-review/cases"` | Root directory for rendered Case Files. |
| `--db-path DB_PATH` | `".anvil-review/queue.sqlite3"` | SQLite queue database path. |
| `--debounce-seconds DEBOUNCE_SECONDS` | `15.0` | Per-PR webhook debounce window in seconds. |
| `--max-webhook-body-bytes BYTES` | `1048576` | Maximum allowed webhook request body size in bytes. |
| `--max-workers MAX_WORKERS` | `2` | Maximum concurrent PR review jobs. |
| `--harness HARNESS` | `"claude"` | Default CLI harness. |
| `--stage-harness STAGE=HARNESS` | `[]` | Override harness for one stage (repeatable). |
| `--tier {auto,skip,light,standard,deep}` | `"auto"` | Default review depth tier. |
| `--model MODEL` | `None` | Explicit model for default harness (or `ANVIL_REVIEW_MODEL`). |
| `--effort EFFORT` | `None` | Optional reasoning/effort override. |
| `--harness-model HARNESS=MODEL` | `[]` | Pin model for a specific harness (repeatable; or `ANVIL_REVIEW_MODEL_<HARNESS>`). |
| `--stage-model STAGE=MODEL` | `[]` | Pin model for a specific pipeline stage (repeatable). |
| `--stage-effort STAGE=EFFORT` | `[]` | Override reasoning/effort for a specific stage (repeatable). |
| `--allow-default-model` | `False` | Allow non-`mock` harnesses to fall back to CLI default models when unpinned. |
| `--timeout TIMEOUT` | `300` | Per-stage timeout seconds. |
| `--sandbox-backend {local,openshell}` | `"local"` | Execution isolation backend. |
| `--openshell-binary OPENSHELL_BINARY` | `"openshell"` | OpenShell CLI binary name or path. |
| `--openshell-gateway OPENSHELL_GATEWAY` | `None` | Optional OpenShell gateway name. |
| `--openshell-template OPENSHELL_TEMPLATE` | `None` | Optional OpenShell sandbox template. |
| `--openshell-policy OPENSHELL_POLICY` | `None` | Optional OpenShell policy YAML/JSON file path. |
| `--openshell-provider OPENSHELL_PROVIDER` | `[]` | OpenShell provider attachment (repeatable). |
| `--openshell-cpu OPENSHELL_CPU` | `None` | Optional OpenShell CPU allocation. |
| `--openshell-memory OPENSHELL_MEMORY` | `None` | Optional OpenShell memory allocation. |
| `--allow-unsandboxed-forks` | `False` | Allow reviewing external fork PRs without OpenShell isolation. |
| `--repos-dir REPOS_DIR` | `None` | Optional local bare/mirror repos root. |
| `--repo-url-template TEMPLATE` | `None` | Optional git clone URL template (`{repo_full_name}`, `{owner}`, `{repo}`). |
| `--bot-mention BOT_MENTION` | `"@anvil-review"` | Bot mention trigger. |
| `--opt-out-tag OPT_OUT_TAG` | `"#anvil-review:ignore"` | Opt-out marker tag. |
| `--app-id APP_ID` | `None` | Optional GitHub App ID. |
| `--app-id-env APP_ID_ENV` | `"ANVIL_REVIEW_APP_ID"` | Env var holding GitHub App ID. |
| `--webhook-secret-env WEBHOOK_SECRET_ENV` | `"ANVIL_REVIEW_WEBHOOK_SECRET"` | Env var holding GitHub webhook secret. |
| `--private-key-path PATH` | `None` | Path to GitHub App PEM private key file (or `ANVIL_REVIEW_PRIVATE_KEY_PATH` env). |
| `--private-key-env ENV` | `"ANVIL_REVIEW_PRIVATE_KEY_PEM"` | Env var holding GitHub App PEM private key. |
| `--api-base-url URL` | `"https://api.github.com"` | GitHub REST API base URL. |
| `--check-name CHECK_NAME` | `"Anvil Review"` | GitHub Check Run name. |
| `--max-inline-comments N` | `5` | Maximum inline review comments per round. |
| `--check-config` | `False` | Validate configuration and exit without binding ports. |
| `--json` | `False` | Emit JSON output. |

### `anvil-review eval`

Run empirical corpus evaluation or stage ablation.

| Flag | Default | Description |
| --- | --- | --- |
| `--manifest MANIFEST` | *(required)* | Path to corpus manifest JSON. |
| `--out OUT` | `None` | Optional output JSON receipt path. |
| `--markdown-out MARKDOWN_OUT` | `None` | Optional output Markdown ablation table path (requires `--ablation` or `--profiles`). |
| `--ablation` | `False` | Run multi-profile stage-count ablation. |
| `--profile {single_pass,light_2spec,standard_3spec,deep_4spec,no_explorer_ablation}` | `"standard_3spec"` | Single evaluation profile name. |
| `--profiles PROFILES` | `None` | Comma-separated list of ablation profile names. |
| `--select-profile SELECT_PROFILE` | `None` | Explicitly select a winning ablation profile (requires `--ablation` or `--profiles`). |
| `--harness HARNESS` | `"claude"` | Default review CLI harness. |
| `--model MODEL` | `None` | Explicit review model for default harness (or `ANVIL_REVIEW_MODEL`). |
| `--effort EFFORT` | `None` | Optional reasoning/effort override. |
| `--harness-model HARNESS=MODEL` | `[]` | Pin model for a specific harness (repeatable; or `ANVIL_REVIEW_MODEL_<HARNESS>`). |
| `--stage-model STAGE=MODEL` | `[]` | Pin model for a specific pipeline stage (repeatable). |
| `--stage-effort STAGE=EFFORT` | `[]` | Override reasoning/effort for a specific stage (repeatable). |
| `--allow-default-model` | `False` | Allow non-`mock` harnesses to fall back to CLI default models when unpinned. |
| `--stage-harness STAGE=HARNESS` | `[]` | Override harness for one stage (repeatable). |
| `--judge-harness JUDGE_HARNESS` | `None` | Optional evaluation judge harness. |
| `--judge-model JUDGE_MODEL` | `None` | Optional evaluation judge model. |
| `--no-independent-judge` | `False` | Disable independent-judge enforcement. |
| `--sandbox-backend {local,openshell}` | `"local"` | Execution isolation backend. |
| `--timeout TIMEOUT` | `300` | Per-stage timeout seconds. |
| `--max-workers MAX_WORKERS` | `4` | Max parallel specialists. |
| `--out-dir OUT_DIR` | `None` | Optional evaluation Case Files output dir. |
| `--json` | `False` | Emit JSON output. |
