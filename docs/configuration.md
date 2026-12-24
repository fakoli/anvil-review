# Configuration

Anvil Review separates configuration by **who is trusted to set it**:

| Layer | Who controls it | Where it lives | What it controls |
| --- | --- | --- | --- |
| Repository policy & defaults | Repository maintainers | `.anvil-review.toml`, read **only from the base commit** | Ignored paths, inline comment budget, tier thresholds, suppressions, contract/charter docs, opt-in Charter Gate, `[labels]` taxonomy, and repository `[defaults]` / `[defaults.tiers.*]` review execution settings (harnesses, models, effort, adjudicator, fallback, timeout, tier, concurrency, verification flags) |
| Operator settings | Whoever runs `anvil-review` | `~/.config/anvil-review/config.toml`, CLI flags, and environment variables | Global fallback defaults, explicit per-run CLI/env overrides, and strictly operator-only guardrails (`disabled_harnesses`, `sandbox_backend`, server and GitHub App settings) |

A pull request can never change how it is reviewed: `.anvil-review.toml` is read strictly from `base_sha` (never from the PR head or working tree), and operator-only guardrails (`disabled_harnesses`, `sandbox_backend`, `host` harness, and `serve` OpenShell requirements) cannot be weakened by any repository file.

---

## Repository Policy (`.anvil-review.toml`)

Place `.anvil-review.toml` at the repository root. Every key is optional.

```toml
# .anvil-review.toml — read only from the PR's base commit, never from the PR branch.

# Paths excluded from review (high-risk paths are always reviewed regardless).
ignore_paths = ["docs/**", "**/*.snap", "vendor/**"]

# Maximum inline PR comments per review round (blocker/should_fix only).
max_inline_comments = 5

# Size thresholds for `--tier auto` routing.
[tier_thresholds]
light_max_lines = 150
light_max_files = 3
deep_min_lines = 1000
deep_min_files = 15

# Silence known, accepted findings. Each rule needs at least one matcher.
[[suppressions]]
path_glob = "tests/fixtures/**"
reason = "Fixtures intentionally contain malformed input"

[[suppressions]]
severity = "nit"
title_pattern = "(?i)docstring"
reason = "Docstring style is enforced by the linter"

# Always-included policy/contract docs and opt-in Stage 0.5 Charter Gate (v2.2+).
[policy_docs]
always_include = ["docs/contracts.md"]
charter_doc = "AGENTS.md"

# Path-scoped contract docs matched against active_files and read from base_sha.
[[contract_docs]]
path_globs = ["src/anvil_review/sandbox.py", ".github/workflows/**"]
doc = "docs/contracts.md"
max_bytes = 8192

# Opt-in Stage 0.5 Charter & Scope Early-Stop Gate (disabled by default).
[charter_gate]
enabled = false
tiers = ["light", "standard", "deep"]
max_subsystems = 4

# Optional PR label classification rules (v2.3+): label = [glob, ...].
[labels]
security = ["src/auth/**", ".github/workflows/**"]
docs = ["docs/**", "*.md"]

# Optional repository-level review execution defaults (same schema as ~/.config/anvil-review/config.toml,
# minus operator-only `sandbox_backend` and `disabled_harnesses`). Read strictly from base_sha.
[defaults]
harness = "pi"
model = "anvil/llm.primary"
effort = "low"
concurrency_preset = "local-serialized"
adjudicator_harness = "agy"
adjudicator_model = "gemini-4-neon-medium"
adjudicator_effort = "medium"
adjudicator_fallback_harness = "codex"
adjudicator_fallback_model = "gpt-6.3-astra"
adjudicator_fallback_effort = "medium"
fallback_harness = "agy"
fallback_model = "gemini-helium-medium"
fallback_effort = "medium"
max_cost_usd = 0.50
escalation_stage_model = "anvil/llm.heavy"
evidence_provenance = false
verification_plan = false
strict_specialists = false
include_language_hints = true
no_tools = true
fallback_harness = "agy"
fallback_model = "gemini-helium-medium"
fallback_effort = "medium"
adjudicator_harness = "agy"
adjudicator_model = "gemini-4-neon-medium"
adjudicator_effort = "medium"
adjudicator_fallback_harness = "codex"
adjudicator_fallback_model = "gpt-6.3-astra"
adjudicator_fallback_effort = "medium"
max_cost_usd = 0.50
timeout = 420
tier = "auto"

[defaults.tiers.deep]
effort = "medium"
max_cost_usd = 1.00
timeout = 900
```

Invalid values never abort a review: the loader records a `policy_config_invalid_field` warning and falls back to the default for that key.

### Supported Keys

| Key | Type | Default | Constraints & Behavior |
| --- | --- | --- | --- |
| `ignore_paths` | `list[str]` | `[]` | Non-empty glob patterns (`*`, `**`). Excluded from `active_files` unless the file is high-risk. |
| `max_inline_comments` | `int` | `5` | Non-negative integer capping selected inline PR comments per round. |
| `tier_thresholds.light_max_lines` | `int` | `150` | Non-negative integer; max changed lines (`added + deleted`) for `auto` -> `light`. |
| `tier_thresholds.light_max_files` | `int` | `3` | Non-negative integer; max `active_files` count for `auto` -> `light`. |
| `tier_thresholds.deep_min_lines` | `int` | `1000` | Non-negative integer; min changed lines for `auto` -> `deep`. |
| `tier_thresholds.deep_min_files` | `int` | `15` | Non-negative integer; min `active_files` count for `auto` -> `deep`. |
| `suppressions` | `list[table]` | `[]` | Array of `[[suppressions]]` tables; invalid entries emit warnings and are skipped. |
| `policy_docs.always_include` | `list[str]` | `[]` | Safe repo-relative POSIX paths read from `base_sha` for every review (up to `MAX_CONTRACT_TOTAL_BYTES = 24576` combined with `contract_docs`). |
| `policy_docs.charter_doc` | `str \| null` | `None` | Optional safe repo-relative POSIX path read from `base_sha` (`MAX_POLICY_FILE_BYTES = 8192`) for Stage 0.5 Charter Gate scope review. |
| `contract_docs` | `list[table]` | `[]` | Array of `[[contract_docs]]` rules (`path_globs: list[str]`, `doc: str`, `max_bytes: int = 8192` clamped to `[1, 24576]`), matched against `active_files` and read strictly from `base_sha`. |
| `charter_gate.enabled` | `bool` | `false` | Enables opt-in Stage 0.5 Charter & Scope Early-Stop Gate before Stage 1/2/3. |
| `charter_gate.tiers` | `list[str]` | `["light", "standard", "deep"]` | Subset of `{"light", "standard", "deep"}` on which `charter_gate` runs when enabled. |
| `charter_gate.max_subsystems` | `int \| null` | `None` | Optional positive integer threshold surfaced to Stage 0.5 when assessing surface spread across subsystems. |
| `labels` | `table[str, list[str]]` | `{}` | Optional `[labels]` map of PR label name (`<= 50` chars, no control chars) to non-empty path-glob lists matched against `active_files` (`classify_labels`). |
| `defaults` | `table` | `{}` | Optional repository-level execution defaults (`harness`, `model`, `effort`, `concurrency_preset`, `adjudicator_harness`, `adjudicator_model`, `adjudicator_effort`, `adjudicator_fallback_harness`, `adjudicator_fallback_model`, `adjudicator_fallback_effort`, `fallback_harness`, `fallback_model`, `fallback_effort`, `escalation_stage_model`, `evidence_provenance`, `verification_plan`, `strict_specialists`, `include_language_hints`, `no_tools`, `max_cost_usd`, `timeout`, `tier`) plus `[defaults.tiers.{light,standard,deep}]`. Operator-only keys (`sandbox_backend`, `disabled_harnesses`) and `host` harnesses are rejected with warnings (`policy_config_operator_only_field` / `policy_config_invalid_field`). A repository `max_cost_usd` can tighten (lower) an operator `max_cost_usd` ceiling, never raise it. |

Threshold invariant: `light_max_lines <= deep_min_lines` and `light_max_files <= deep_min_files`; violations fall back to defaults with a `policy_config_invalid_field` warning.

Each `[[suppressions]]` table accepts:

- `path_glob` (`str`, optional)
- `category` (`str`, optional, case-insensitive exact match)
- `severity` (`str`, optional, case-insensitive exact match: `blocker`, `should_fix`, `subtract`, or `nit`)
- `title_pattern` (`str`, optional, valid Python regex matched via `re.search` and guarded by `_is_safe_title_regex` at evaluation)
- `reason` (`str`, optional, default `""`)

At least one of `path_glob`, `category`, `severity`, or `title_pattern` is required per rule.

Suppressed findings stay in the Case File with `status="suppressed"`; they are never posted inline.

### How the Policy Is Loaded

`src/anvil_review/policy.py` reads `.anvil-review.toml` with `git ls-tree` and `git show <base_sha>:<path>`, skipping symlinks and non-regular blobs. Because the file comes from the base commit, a PR that edits `.anvil-review.toml` only takes effect for reviews of *later* PRs, after it merges.

The same loader also collects context for the reviewers:

- `.github/workflows/*.{yml,yaml}` filenames at `base_sha`.
- `AGENTS.md` and `CONTRIBUTING.md`, up to `MAX_POLICY_FILE_BYTES = 8192` per file and `MAX_POLICY_TOTAL_BYTES = 16384` total.
- `policy_docs.always_include` and `active_files`-matched `[[contract_docs]]` entries, deduplicated against `AGENTS.md`/`CONTRIBUTING.md`, up to `MAX_CONTRACT_FILE_BYTES = 8192` per rule default (clamped up to `MAX_CONTRACT_TOTAL_BYTES = 24576` total), plus `policy_docs.charter_doc` (`MAX_POLICY_FILE_BYTES = 8192`), all verified as regular non-symlink blobs at `base_sha`. Invalid paths, missing files, non-regular blobs, and truncations emit non-fatal warnings (`policy_invalid_path`, `policy_missing_contract_doc`, `policy_non_regular_file`, `policy_contract_doc_truncated`).

This prose is treated as untrusted data, not instructions. `prompts.py` strips control characters and XML-like tags, then wraps it:

```xml
<untrusted_repo_policy source="base_sha" sha="<base_sha>">
...
</untrusted_repo_policy>
```

---

## Operator Defaults (`~/.config/anvil-review/config.toml`) & Precedence

Operator-wide CLI defaults live outside any target repository in `~/.config/anvil-review/config.toml` (overridden by `ANVIL_REVIEW_CONFIG` or `XDG_CONFIG_HOME/anvil-review/config.toml`, and disabled via `--no-user-config` or `ANVIL_REVIEW_NO_USER_CONFIG=1`). Repository `[defaults]` live in `base_sha:.anvil-review.toml` (disabled via `--no-repo-config` or `ANVIL_REVIEW_NO_REPO_CONFIG=1`).

```toml
[defaults]
harness = "pi"
model = "anvil/llm.primary"
effort = "low"
concurrency_preset = "local-serialized"
sandbox_backend = "local"
adjudicator_harness = "agy"
adjudicator_model = "gemini-4-neon-medium"
adjudicator_effort = "medium"
adjudicator_fallback_harness = "codex"
adjudicator_fallback_model = "gpt-6.3-astra"
adjudicator_fallback_effort = "medium"
fallback_harness = "agy"
fallback_model = "gemini-helium-medium"
fallback_effort = "medium"
max_cost_usd = 0.50
escalation_stage_model = "anvil/llm.heavy"
evidence_provenance = false
verification_plan = false
strict_specialists = false
include_language_hints = true
no_tools = false
disabled_harnesses = ["claude"]
timeout = 300
tier = "auto"

[defaults.tiers.light]
effort = "low"

[defaults.tiers.standard]
effort = "low"

[defaults.tiers.deep]
effort = "medium"
timeout = 420
```

**Resolution order on `anvil-review run` (lowest to highest):**

1. Built-in CLI defaults.
2. Global `~/.config/anvil-review/config.toml` `[defaults]` -> `[defaults.tiers.<resolved_tier>]`.
3. Repository `base_sha:.anvil-review.toml` `[defaults]` -> `[defaults.tiers.<resolved_tier>]`.
4. Environment variables (`ANVIL_REVIEW_MODEL`, `ANVIL_REVIEW_MODEL_<HARNESS>`).
5. Explicit CLI flags.

**Resolution order on `anvil-review serve` (lowest to highest):**

1. Server startup CLI flags / environment variables (the daemon's multi-repo baseline).
2. Repository `base_sha:.anvil-review.toml` `[defaults]` -> `[defaults.tiers.<resolved_tier>]` (unless `--no-repo-config` or `ANVIL_REVIEW_NO_REPO_CONFIG=1` is set).
3. Per-PR trigger overrides (such as `@anvil-review deep` or `@anvil-review test-plan`).

**Operator-only guardrails and cross-harness isolation:**

- `disabled_harnesses` and `sandbox_backend` are strictly operator-only and ignored with a `policy_config_operator_only_field` warning if present in `.anvil-review.toml`. Global `disabled_harnesses` continues to block any matching harness requested by a repository across `run` and `serve` (and marks them `"disabled": true` in `anvil-review harnesses --json`) unless `--no-user-config` or `ANVIL_REVIEW_NO_USER_CONFIG=1` is set.
- `host` is rejected in `.anvil-review.toml` for `harness`, `adjudicator_harness`, and `fallback_harness`. In `serve`, a repository switching from a `mock`-configured server to a non-`mock` harness still fails closed under `external_review_requires_openshell` unless `--sandbox-backend openshell` or `--allow-unsandboxed-reviews` is configured by the operator.
- Switching `harness`, `adjudicator_harness`, or `fallback_harness` across layers (global -> repo -> tier -> CLI) clears lower-layer model/effort/escalation/fallback settings scoped to the previous harness so incompatible model IDs never leak across harnesses, while preserving an explicitly configured independent `adjudicator_harness`.
- On `anvil-review run`, explicit `--max-workers` keeps `concurrency_preset` untouched unless explicitly overridden, `--harness mock` or `--harness host` bypasses config defaults completely, and `ANVIL_REVIEW_MODEL` overrides `[defaults].model`.

---

## Case File hosting

Configure the reader URL (`--public-base-url`) on the service. To upload reports to an existing S3 or R2 bucket, also set `--case-remote` on the service command. The named remote and its credentials belong to the operator’s rclone configuration. Repository policy cannot select a destination. [Choose a report host](github-app.md#choose-where-readers-open-reports).

## Model and Effort Pinning

Model, harness, and reasoning-effort bindings come from operator CLI flags, environment variables, `~/.config/anvil-review/config.toml`, or repository `base_sha:.anvil-review.toml` `[defaults]` (never from an unmerged PR head, and always constrained by operator `disabled_harnesses` and sandboxing rules):

- **Precedence per stage `(stage, resolved_harness)`:**
  1. `--stage-model STAGE=MODEL` (`stage_models[stage]`)
  2. `--harness-model HARNESS=MODEL` (`harness_models[resolved_harness]` or `ANVIL_REVIEW_MODEL_<HARNESS>`)
  3. `--model MODEL` (or `ANVIL_REVIEW_MODEL`) **only** when `resolved_harness == --harness` (the default model never leaks across mixed harnesses selected via `--stage-harness`).
- **Effort precedence:** `--stage-effort STAGE=EFFORT` -> `--effort EFFORT` -> harness default.
- **Fail-closed default:** Non-`mock` stages (`explorer`, Stage 2 specialists, opt-in `evidence_provenance`, Stage 3 `verifier_judge`, Stage 3.5 `verification_plan`, plus `serve`'s `thread_reply` stage which falls back to `verifier_judge` when unset) reject execution with exit code `2` if no explicit model resolves, unless `--allow-default-model` is explicitly set (`skip` tiers require zero LLM calls and do not trigger the check). Explicit `--escalation-stage-model` validates model-name hygiene and overrides Stage 3 `verifier_judge` only on deterministic `medium_high` risk rounds when `verifier_judge` uses the default `--harness` (and neither `--stage-model verifier_judge=...` nor `host` is set).
- **Operator-declared primary-harness fallback:** Set `--fallback-harness`, `--fallback-model`, and optional `--fallback-effort` (or `[defaults].fallback_*` in operator config) to fail over stages assigned to the default primary harness when that harness fails (nonzero exit, empty output, or harness error). Fallback requires an explicit model pin for non-`mock` harnesses unless `--allow-default-model` is set, rejects `host`, leaves overridden stages (such as Stage 3 `verifier_judge` on `agy`) untouched, never masks `SandboxError`, `HostProtocolError`, or cancellation, and becomes sticky for the remainder of the round. `round.json` records actual executed `stage_harnesses`, `stage_models`, `stage_efforts`, and `diff_summary.fallback_activated`.
- **Asymmetric allocation & verification independence:** Consistent with two-stage verification systems (ByteDance BitsAI-CR, Anthropic Code Review, SWR-Bench), operators can run fast/medium models on Stage 2 specialists and route Stage 3 `verifier_judge` to an independent frontier adjudicator via `--adjudicator-harness`, `--adjudicator-model`, and `--adjudicator-effort` (shorthand for `--stage-harness verifier_judge=...`, `--stage-model verifier_judge=...`, `--stage-effort verifier_judge=...`; see [`benchmarks/asymmetric-speed-matrix.example.toml`](../benchmarks/asymmetric-speed-matrix.example.toml)), while capturing runtime-reported `resolved_model` and `adjudicator_independent` telemetry in `round.json`, `diff_summary`, and Case File HTML/Markdown tables.
- **Persistent Round 2+ case directory:** Omitting `--out` on `anvil-review run` uses a deterministic per-branch directory under the OS temp dir so successive commits preserve prior Case File history and activate Round 2+ delta review and the Convergence Guard (pass `--fresh` to restart cleanly at Round 1).
- **Local-endpoint concurrency presets:** Pass `--concurrency-preset local-serialized` (or set `concurrency_preset = "local-serialized"` in a comparison matrix / `--candidate`) when targeting single-GPU local inference endpoints (`anvil/`, `local/`, `ollama/`, `vllm/`, `sglang/`, `llamacpp/`, `llama.cpp/`, `lmstudio/`, `mlx/`, `127.0.0.1`, `::1`) to serialize Stage 2 (`max_workers = 1`); omitted `max_workers` in matrix candidates auto-serializes when Stage 2 targets a local endpoint, and running local endpoints with `max_workers > 2` emits a concurrency warning.
- **Host-delegated pinning (`run --harness host`):** `host` follows the exact same per-stage CLI/explicit model and effort pinning rules (`--model`, `--harness-model host=...`, `--stage-model`, `--stage-effort`) and requires `--trust trusted` (default) without `--sandbox-backend openshell`.
- **Input hygiene:** Model and effort tokens reject empty strings, leading `-` (CLI flag injection), whitespace, and control characters.

| Operator Env Variable | Fallback Target | Precedence |
| --- | --- | --- |
| `ANVIL_REVIEW_MODEL` | Default `--model` | Overridden by `--model` |
| `ANVIL_REVIEW_MODEL_CLAUDE` | `--harness-model claude=...` | Overridden by `--harness-model claude=...` |
| `ANVIL_REVIEW_MODEL_CODEX` | `--harness-model codex=...` | Overridden by `--harness-model codex=...` |
| `ANVIL_REVIEW_MODEL_AGY` | `--harness-model agy=...` | Overridden by `--harness-model agy=...` |
| `ANVIL_REVIEW_MODEL_PI` | `--harness-model pi=...` | Overridden by `--harness-model pi=...` |

### Example: Cross-Vendor Judge

Run specialists on one vendor and the Stage 3 judge on another, so no model family verifies its own hypotheses:

```bash
anvil-review run \
  --repo . --base origin/main --out ./case-out \
  --harness claude --model claude-opus-5-5 --effort medium \
  --stage-harness verifier_judge=codex \
  --harness-model codex=gpt-6-astra
```

---

## Environment Variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `ANVIL_REVIEW_CONFIG` | `run`, `serve`, `eval`, `compare`, `harnesses` | Override operator config TOML path (default `~/.config/anvil-review/config.toml`). |
| `ANVIL_REVIEW_NO_USER_CONFIG` | `run`, `serve`, `eval`, `compare`, `harnesses` | Disable operator config loading when set to `1`/`true`/`yes` (`--no-user-config`). |
| `ANVIL_REVIEW_NO_REPO_CONFIG` | `run`, `serve` | Disable repository `base_sha:.anvil-review.toml` `[defaults]` overrides when set to `1`/`true`/`yes` (`--no-repo-config`). |
| `ANVIL_REVIEW_MODEL` | `run`, `serve`, `eval` | Default model for `--harness` (overridden by `--model`). |
| `ANVIL_REVIEW_MODEL_<HARNESS>` | `run`, `serve`, `eval` | Per-harness model pin (overridden by `--harness-model`). |
| `ANVIL_REVIEW_WEBHOOK_SECRET` | `serve`, `webhook-check` | GitHub webhook HMAC secret (name configurable with `--webhook-secret-env` / `--secret-env`). |
| `ANVIL_REVIEW_APP_ID` | `serve` | GitHub App ID. |
| `ANVIL_REVIEW_PRIVATE_KEY_PATH` | `serve` | Path to the GitHub App PEM private key (preferred). |
| `ANVIL_REVIEW_PRIVATE_KEY_PEM` | `serve` | GitHub App PEM private key contents (fallback). |

See [GitHub App deployment](github-app.md#3-secrets-credential-loading) for secret-handling rules. Harness subprocesses receive an allowlisted environment (`build_sanitized_env`), so unrelated tokens in your shell are not forwarded to coding-agent CLIs.
