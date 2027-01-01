# CLI Reference

This is the canonical reference for every `anvil-review` subcommand and flag. For task-oriented walkthroughs, see [Getting Started](getting-started.md), [Model Comparison](model-comparison.md), [Evaluation](evaluation.md), and [GitHub App deployment](github-app.md).

Entrypoint: `anvil-review` (installed console script) or `PYTHONPATH=src python3 -m anvil_review` from a source checkout.

| Subcommand | Purpose |
| --- | --- |
| [`harnesses`](#anvil-review-harnesses) | Probe installed coding-agent CLIs (`claude`, `codex`, `agy`, `pi`, `mock`) and run `--doctor` MCP/config preflight checks. |
| [`init`](#anvil-review-init) | Interactive six-step setup wizard deploying `.anvil-review.toml`, skills, and read-only `anvil-reviewer` agent specs across five harnesses. |
| [`run`](#anvil-review-run) | Run one tiered adversarial review round against a git diff and render a Case File. |
| [`render`](#anvil-review-render) | Re-render static HTML/Markdown from an existing Case File. |
| [`webhook-check`](#anvil-review-webhook-check) | Dry-run GitHub webhook signature verification and event routing against a saved payload. |
| [`serve`](#anvil-review-serve) | Run the loopback webhook listener, Case File server, review queue, and GitHub publisher. |
| [`eval`](#anvil-review-eval) | Score review quality against a frozen PR corpus, or run a stage-count ablation. |
| [`compare`](#anvil-review-compare) | Run a head-to-head bakeoff between pinned model/harness candidates on one diff or a corpus. |
| [`validate`](#anvil-review-validate) | Run zero-LLM deterministic checks on corpora, receipts, comparisons, and Case Files. |
| [`profile`](#anvil-review-profile) | Summarize execution waterfall, token/cache stats, and judge drop ratio from Case Files or eval receipts offline. |

## Exit Codes

All subcommands share one exit-code contract:

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Execution or gate failure: a failed review round, a failed `harnesses --doctor` check (or warning under `--strict`), a failed webhook check, an eval receipt with `status == "failed"`, a failed `compare --strict` gate, a failed `validate` check, a failed `profile --check-regressions` gate, or a runtime error (git, sandbox, harness, GitHub API). |
| `2` | Invalid arguments or configuration, including a missing explicit model pin (see [Model pinning](configuration.md#model-and-effort-pinning)) or a `HostProtocolError` / `--trust untrusted` / `openshell` guard failure. |
| `3` | Host-delegated pause (`run` only): missing or stale host answers emitted `"status": "awaiting_host"` JSON with work-order paths before persisting `case.json`/`round.json` or running `--public-base-url` render. |
| `130` | Interrupted by `SIGINT`/`SIGTERM` (or cancelled in interactive `anvil-review init`). |

Errors are printed to stderr as a redacted JSON envelope: `{"ok": false, "error": "..."}`.

## Repeatable `KEY=VALUE` Flags

Flags such as `--stage-harness`, `--harness-model`, `--stage-model`, and `--stage-effort` take `KEY=VALUE` pairs and may be passed more than once:

```bash
anvil-review run ... \
  --harness claude --model claude-opus-5-5 \
  --stage-harness verifier_judge=codex \
  --harness-model codex=gpt-6-astra \
  --stage-effort verifier_judge=high
```

Stage names are `charter_gate`, `explorer`, the Stage 2 specialist names (for example `correctness_invariants`), opt-in isolated `evidence_provenance`, `verifier_judge`, Stage 3.5 `verification_plan`, and (on `serve` PR review-thread replies) `thread_reply` (which falls back to `verifier_judge` when unset). See [Configuration](configuration.md#model-and-effort-pinning) for precedence rules.

---

### `anvil-review harnesses`

Inspect available local CLI harnesses, or pass `--doctor` to run a zero-LLM preflight covering operator and repository `[defaults]`, cross-vendor reviewer/judge separation, explicit `max_cost_usd` pricing coverage, cold-fetching MCP launcher anti-patterns (`npx ...@latest`), and bounded headless stdio MCP `initialize` + `tools/list` handshakes under `ANVIL_REVIEW_HEADLESS=1`. Any harness listed in `[defaults].disabled_harnesses` in `~/.config/anvil-review/config.toml` is marked `"disabled": true` (and `disabled=True` in text output).

| Flag | Default | Description |
| --- | --- | --- |
| `--doctor` | `False` | Run zero-LLM headless MCP preflight, launcher lint, and config/pricing checks (exits `1` on failed checks, or on warnings with `--strict`). |
| `--repo REPO` | `None` | Optional git repository path to audit `base_sha:.anvil-review.toml` alongside operator defaults (`--doctor` only). |
| `--base BASE` | `"HEAD"` | Base git ref/SHA when `--repo` is passed with `--doctor`. |
| `--no-repo-config` | `False` | Ignore repository `[defaults]` when `--repo` is passed with `--doctor`. |
| `--home-dir PATH` | `None` | Override user home directory for config and MCP discovery (`--doctor` only). |
| `--mcp-timeout SECONDS` | `3.0` | Per-server headless MCP handshake timeout in seconds (`(0, 60]`, `--doctor` only). |
| `--skip-mcp-probe` | `False` | Run static config and launcher audit without spawning stdio MCP server probes (`--doctor` only). |
| `--canary` | `False` | Run an opt-in live 1-turn latency canary across configured role targets (`--doctor` only). |
| `--canary-timeout SECONDS` | `45` | Per-role timeout in seconds for `--canary` (`[1, 600]`, requires `--canary`). |
| `--strict` | `False` | Treat doctor warnings as gate failures (`--doctor` only). |
| `--no-user-config` | `False` | Ignore operator config (`~/.config/anvil-review/config.toml`). |
| `--json` | `False` | Emit JSON output (`probe_harnesses()` dictionary, or the `run_harness_doctor()` report when `--doctor` is set). |

### `anvil-review init`

Run the interactive six-step setup wizard (or non-interactive deployer with `--yes` / `--json`) to write `.anvil-review.toml` and install `anvil-review` skills and read-only `anvil-reviewer` agent specs across Claude Code, Codex, Antigravity, Pi, and Hermes. Refuses silent overwrites unless confirmed or passed `--force`.

| Flag | Default | Description |
| --- | --- | --- |
| `--repo REPO` | `"."` | Target repository directory (used when scope is `repo` or `both`). |
| `--scope {both,repo,global}` | `"both"` | Deploy to global user dirs, repository files, or both. |
| `--harnesses HARNESSES` | `"all"` | Comma-separated harnesses (`claude,codex,agy,pi,hermes`), `all`, or `none`. |
| `--always-include DOC` | *(auto)* | Always-included repo policy or contract doc path (repeatable, or `none`). |
| `--charter-doc DOC` | *(auto)* | Optional charter doc path read from `base_sha` (or `none`). |
| `--contract-doc SPEC` | *(auto)* | Path-scoped contract doc rule `GLOB1,GLOB2=DOC[:MAX_BYTES]` (repeatable, or `none`). |
| `--ignore-path GLOB` | *(auto)* | Glob pattern excluded from auto reviews (repeatable, or `none`). |
| `--label SPEC` | *(auto)* | PR label rule `LABEL=GLOB1,GLOB2` (repeatable, or `none`). |
| `--max-inline-comments N` | `5` | Maximum inline PR comments per round (`>= 0`). |
| `--enable-charter-gate` | `False` | Enable opt-in Stage 0.5 Charter Gate in `.anvil-review.toml`. |
| `--charter-max-subsystems N` | `None` | Optional positive `max_subsystems` threshold for `[charter_gate]`. |
| `--home-dir PATH` | `None` | Override user home directory for global skill paths. |
| `--hermes-home PATH` | `None` | Override Hermes home directory (defaults to `$HERMES_HOME` or `~/.hermes`). |
| `--no-comparison-skill` | `False` | Skip installing `anvil-review-model-comparison` in global scope. |
| `--no-hermes-profiles` | `False` | Skip installing into detected Hermes profile subdirectories. |
| `--dry-run` | `False` | Preview planned file actions and generated `.anvil-review.toml` without writing. |
| `-y`, `--yes` | `False` | Skip interactive prompts and apply flags with detected repository defaults. |
| `--force` | `False` | Atomically overwrite differing existing files (never mutates symlink targets). |
| `--json` | `False` | Emit JSON summary (`dry_run` / `written` / `unchanged` / `skipped` / `policy_toml`). |

### `anvil-review run`

Run adversarial review and render Case File.

> Note: The `host` harness is supported on `anvil-review run` only (for operator-trusted sessions; rejected with exit `2` on `serve`, `eval`, and `compare`, with `--trust untrusted`, with `--sandbox-backend openshell`, or with in-repo `--out`/`--host-dir`). On `run`, main-thread `SIGINT`/`SIGTERM` handlers forward cancellation for cooperative process-group or OpenShell teardown; the first `SIGINT` or `SIGTERM` restores its prior handler (so a second Ctrl-C unwinds via `KeyboardInterrupt` preserving `finally` cleanup, while a second `SIGTERM` with the default handler terminates immediately if OpenShell teardown hangs).

| Flag | Default | Description |
| --- | --- | --- |
| `--repo REPO` | *(required)* | Target git repository path. |
| `--base BASE` | *(required)* | Base git ref/SHA to diff against. |
| `--head HEAD` | `"HEAD"` | Head git ref/SHA or `WORKTREE`. |
| `--out OUT` | `None` | Output Case File directory (defaults to a persistent per-branch dir under the OS temp dir so follow-up runs enable Round 2+ delta review and Convergence Guard; must be outside `--repo` when `host` is used). |
| `--fresh` | `False` | Clear an existing Case File directory (requires existing `case.json` if non-empty) and restart at Round 1. |
| `--harness HARNESS` | `"claude"` | Default harness (`claude`, `codex`, `agy`, `pi`, `mock`, `host`). |
| `--stage-harness STAGE=HARNESS` | `[]` | Override harness for one stage (repeatable). |
| `--model MODEL` | `None` | Explicit model for default harness (or `ANVIL_REVIEW_MODEL`). |
| `--effort EFFORT` | `None` | Optional reasoning/effort override. |
| `--fallback-harness HARNESS` | `None` | Fallback CLI harness used when the primary reviewer harness fails (`host` rejected). |
| `--fallback-model MODEL` | `None` | Explicit model for `--fallback-harness` (required for non-`mock` unless `--allow-default-model`). |
| `--fallback-effort EFFORT` | `None` | Optional reasoning/effort override for `--fallback-harness`. |
| `--adjudicator-fallback-harness HARNESS` | `None` | Dedicated fallback CLI harness used when Stage 3 `verifier_judge` fails (`host` rejected). |
| `--adjudicator-fallback-model MODEL` | `None` | Explicit model for `--adjudicator-fallback-harness` (required for non-`mock` unless `--allow-default-model`). |
| `--adjudicator-fallback-effort EFFORT` | `None` | Optional reasoning/effort override for `--adjudicator-fallback-harness`. |
| `--max-cost-usd USD` | `None` | Optional per-round USD spend cap (`>= 0`). Stops launching new stages or fallback retries once exceeded. |
| `--harness-model HARNESS=MODEL` | `[]` | Pin model for a specific harness (repeatable; or `ANVIL_REVIEW_MODEL_<HARNESS>`). |
| `--stage-model STAGE=MODEL` | `[]` | Pin model for a specific pipeline stage (repeatable). |
| `--stage-effort STAGE=EFFORT` | `[]` | Override reasoning/effort for a specific stage (repeatable). |
| `--adjudicator-harness HARNESS` | `None` | Independent Stage 3 adjudicator harness (shorthand for `--stage-harness verifier_judge=HARNESS`). |
| `--adjudicator-model MODEL` | `None` | Stage 3 adjudicator model (shorthand for `--stage-model verifier_judge=MODEL`). |
| `--adjudicator-effort EFFORT` | `None` | Stage 3 adjudicator reasoning/effort (shorthand for `--stage-effort verifier_judge=EFFORT`). |
| `--allow-default-model` | `False` | Allow non-`mock` harnesses to fall back to CLI default models when unpinned. |
| `--title TITLE` | `""` | Optional Case File title. |
| `--timeout TIMEOUT` | `300` | Per-stage timeout seconds. |
| `--max-workers MAX_WORKERS` | `4` | Max parallel specialists. |
| `--concurrency-preset {auto,local-serialized,parallel}` | `"auto"` | Stage 2 concurrency preset (`local-serialized` forces `max_workers=1`; targeting local endpoints with `max_workers > 2` emits a stderr/notes warning). |
| `--tier {auto,skip,light,standard,deep}` | `"auto"` | Review depth tier. |
| `--stages STAGES` | `None` | Comma-separated specialist stages to run in Stage 2 (overrides tier specialists). |
| `--sandbox-backend {local,openshell}` | `"local"` | Execution isolation backend. |
| `--openshell-binary OPENSHELL_BINARY` | `"openshell"` | OpenShell CLI binary name or path. |
| `--openshell-gateway OPENSHELL_GATEWAY` | `None` | Optional OpenShell gateway name. |
| `--openshell-template OPENSHELL_TEMPLATE` | `None` | Optional OpenShell sandbox template (mutually exclusive with `--openshell-from`). |
| `--openshell-from OPENSHELL_FROM` | `None` | Optional OpenShell sandbox container image reference or rootfs archive (`.tar`/`.tar.gz`/`.tgz`; mutually exclusive with `--openshell-template`). |
| `--openshell-policy OPENSHELL_POLICY` | `None` | Optional OpenShell policy YAML/JSON file path. |
| `--openshell-provider OPENSHELL_PROVIDER` | `[]` | OpenShell provider attachment (repeatable). |
| `--openshell-cpu OPENSHELL_CPU` | `None` | Optional OpenShell CPU allocation. |
| `--openshell-memory OPENSHELL_MEMORY` | `None` | Optional OpenShell memory allocation. |
| `--public-base-url PUBLIC_BASE_URL` | `None` | Optional public HTTP/HTTPS base URL for Case File links. |
| `--no-language-hints` | `False` | Disable language-specific review hint overlays. |
| `--pi-answer-reserve TOKENS` | `4096` locally | Reserve part of each local Pi `anvil/llm.primary` response for the answer. Set `0` to disable the reserve. |
| `--no-tools` | `False` | Disable interactive tools for Pi (`--no-tools`), keeping review single-shot from the diff and Stage 0 Context Pack. |
| `--evidence-provenance` | `False` | Enable opt-in isolated `evidence_provenance` pass comparing `pr_body` against `diff_ctx` facts (blind stages still exclude `pr_body`). |
| `--escalation-stage-model MODEL` | `None` | Optional escalated model for Stage 3 `verifier_judge` on `medium_high` risk rounds (`high_risk_files`, `total_changed_lines >= 400`, `active_files >= 10`, `subsystems >= 3` non-root directories, or `prefilter_blockers > 0`) when `verifier_judge` uses the default `--harness`. |
| `--verification-plan` | `False` | Generate a blind Stage 3.5 post-`Approve` live/hardware verification plan when `blockers == 0`. |
| `--strict-specialists` | `False` | Fail the review round if any Stage 2 specialist fails. |
| `--host-dir HOST_DIR` | `None` | Work-order directory for `host`-delegated stages (default: `<out>/.host`; must be outside `--repo` and must not equal or enclose `--repo` or `--out`). |
| `--trust {trusted,untrusted}` | `"trusted"` | Input trust classification (`untrusted` rejects `--harness host` with exit `2`). |
| `--no-user-config` | `False` | Ignore operator defaults from `~/.config/anvil-review/config.toml` (`ANVIL_REVIEW_NO_USER_CONFIG=1`). |
| `--no-repo-config` | `False` | Ignore repository `[defaults]` execution settings from `base_sha:.anvil-review.toml` (`ANVIL_REVIEW_NO_REPO_CONFIG=1`). |
| `--json` | `False` | Emit JSON summary. |

#### Pi answer limits and failures

With a 65,536-token output limit, the default reserve leaves at most 61,440 tokens for reasoning.
The total stays at 65,536. The route must support `thinking_budget`.
The reserve applies to each request, including calls after tool use.
Other models, `--effort off`, and OpenShell skip the hook.
An explicit positive reserve with OpenShell is an error.

If Pi stops for length, the stage fails even when it returned partial text.
The terminal shows the failed stage and the available token counts.
Use `run --json` or inspect `case.json` for `diff_summary.stage_failures`.
Each failed attempt keeps its reason and telemetry, even if a fallback completes the stage.
An unexpected CLI failure exits with code `1` and writes a JSON error with `error_code` set to `internal_error` on standard error.

### `anvil-review render`

Re-render static HTML/Markdown from an existing Case File. Always emits JSON output regardless of `--json`.

| Flag | Default | Description |
| --- | --- | --- |
| `--case-dir CASE_DIR` | *(required)* | Existing Case File directory. |
| `--public-base-url PUBLIC_BASE_URL` | `None` | Optional public HTTP/HTTPS base URL for Case File links. |
| `--case-remote REMOTE:BUCKET[/PREFIX]` | `None` | Upload an existing Case File to a named rclone remote after rendering. Requires `rclone` and `--public-base-url`. |
| `--json` | `False` | Emit JSON output (accepted for CLI consistency; `render` always outputs JSON). |

### `anvil-review webhook-check`

Dry-run GitHub webhook signature & routing. Always emits JSON output regardless of `--json`.

| Flag | Default | Description |
| --- | --- | --- |
| `--event EVENT` | *(required)* | GitHub event header (e.g. `pull_request`). |
| `--payload PAYLOAD` | *(required)* | Path to JSON payload file. |
| `--signature SIGNATURE` | `None` | Optional `X-Hub-Signature-256` value. |
| `--secret-env SECRET_ENV` | `None` | Env var holding webhook secret. |
| `--bot-mention BOT_MENTION` | `"@anvil-review"` | Bot mention trigger (also sets the trusted `<slug>[bot]` author for parent finding markers). |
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
| `--case-remote REMOTE:BUCKET[/PREFIX]` | `None` | Upload each review to a named rclone remote before publishing its completed GitHub review. Requires `rclone` and `--public-base-url`. |
| `--cases-dir CASES_DIR` | `".anvil-review/cases"` | Root directory for rendered Case Files. |
| `--db-path DB_PATH` | `".anvil-review/queue.sqlite3"` | SQLite queue database path. |
| `--debounce-seconds DEBOUNCE_SECONDS` | `15.0` | Per-PR webhook debounce window in seconds. |
| `--max-webhook-body-bytes BYTES` | `1048576` | Maximum allowed webhook request body size in bytes. |
| `--max-workers MAX_WORKERS` | `2` | Maximum concurrent PR review jobs. |
| `--harness HARNESS` | `"claude"` | Default CLI harness. |
| `--stage-harness STAGE=HARNESS` | `[]` | Override harness for one stage (repeatable; `serve` also supports `thread_reply=HARNESS`, falling back to `verifier_judge`). |
| `--tier {auto,skip,light,standard,deep}` | `"auto"` | Default review depth tier. |
| `--model MODEL` | `None` | Explicit model for default harness (or `ANVIL_REVIEW_MODEL`). |
| `--effort EFFORT` | `None` | Optional reasoning/effort override. |
| `--fallback-harness HARNESS` | `None` | Fallback CLI harness used when the primary reviewer harness fails (`host` rejected). |
| `--fallback-model MODEL` | `None` | Explicit model for `--fallback-harness` (required for non-`mock` unless `--allow-default-model`). |
| `--fallback-effort EFFORT` | `None` | Optional reasoning/effort override for `--fallback-harness`. |
| `--adjudicator-fallback-harness HARNESS` | `None` | Dedicated fallback CLI harness used when Stage 3 `verifier_judge` fails (`host` rejected). |
| `--adjudicator-fallback-model MODEL` | `None` | Explicit model for `--adjudicator-fallback-harness` (required for non-`mock` unless `--allow-default-model`). |
| `--adjudicator-fallback-effort EFFORT` | `None` | Optional reasoning/effort override for `--adjudicator-fallback-harness`. |
| `--max-cost-usd USD` | `None` | Optional per-round USD spend cap (`>= 0`). Stops launching new stages or fallback retries once exceeded. |
| `--harness-model HARNESS=MODEL` | `[]` | Pin model for a specific harness (repeatable; or `ANVIL_REVIEW_MODEL_<HARNESS>`). |
| `--stage-model STAGE=MODEL` | `[]` | Pin model for a specific pipeline stage (repeatable; `serve` also supports `thread_reply=MODEL`, falling back to `verifier_judge`). |
| `--stage-effort STAGE=EFFORT` | `[]` | Override reasoning/effort for a specific stage (repeatable; `serve` also supports `thread_reply=EFFORT`, falling back to `verifier_judge`). |
| `--adjudicator-harness HARNESS` | `None` | Independent Stage 3 adjudicator harness (shorthand for `--stage-harness verifier_judge=HARNESS`). |
| `--adjudicator-model MODEL` | `None` | Stage 3 adjudicator model (shorthand for `--stage-model verifier_judge=MODEL`). |
| `--adjudicator-effort EFFORT` | `None` | Stage 3 adjudicator reasoning/effort (shorthand for `--stage-effort verifier_judge=EFFORT`). |
| `--allow-default-model` | `False` | Allow non-`mock` harnesses to fall back to CLI default models when unpinned. |
| `--timeout TIMEOUT` | `300` | Per-stage timeout seconds. |
| `--sandbox-backend {local,openshell}` | `"local"` | Execution isolation backend. |
| `--openshell-binary OPENSHELL_BINARY` | `"openshell"` | OpenShell CLI binary name or path. |
| `--openshell-gateway OPENSHELL_GATEWAY` | `None` | Optional OpenShell gateway name. |
| `--openshell-template OPENSHELL_TEMPLATE` | `None` | Optional OpenShell sandbox template (mutually exclusive with `--openshell-from`). |
| `--openshell-from OPENSHELL_FROM` | `None` | Optional OpenShell sandbox container image reference or rootfs archive (`.tar`/`.tar.gz`/`.tgz`; mutually exclusive with `--openshell-template`). |
| `--openshell-policy OPENSHELL_POLICY` | `None` | Optional OpenShell policy YAML/JSON file path. |
| `--openshell-provider OPENSHELL_PROVIDER` | `[]` | OpenShell provider attachment (repeatable). |
| `--openshell-cpu OPENSHELL_CPU` | `None` | Optional OpenShell CPU allocation. |
| `--openshell-memory OPENSHELL_MEMORY` | `None` | Optional OpenShell memory allocation. |
| `--allow-unsandboxed-reviews` | `False` | Allow running non-mock `serve` PR reviews without OpenShell isolation (all-`mock` configs are exempt; otherwise exits `2`). |
| `--repos-dir REPOS_DIR` | `None` | Optional local bare/mirror repos root. |
| `--repo-url-template TEMPLATE` | `None` | Optional git clone URL template (`{repo_full_name}`, `{owner}`, `{repo}`). |
| `--bot-mention BOT_MENTION` | `"@anvil-review"` | Bot mention trigger (also sets the trusted `<slug>[bot]` author for parent finding markers). |
| `--opt-out-tag OPT_OUT_TAG` | `"#anvil-review:ignore"` | Opt-out marker tag. |
| `--app-id APP_ID` | `None` | Optional GitHub App ID. |
| `--app-id-env APP_ID_ENV` | `"ANVIL_REVIEW_APP_ID"` | Env var holding GitHub App ID. |
| `--webhook-secret-env WEBHOOK_SECRET_ENV` | `"ANVIL_REVIEW_WEBHOOK_SECRET"` | Env var holding GitHub webhook secret. |
| `--private-key-path PATH` | `None` | Path to GitHub App PEM private key file (or `ANVIL_REVIEW_PRIVATE_KEY_PATH` env). |
| `--private-key-env ENV` | `"ANVIL_REVIEW_PRIVATE_KEY_PEM"` | Env var holding GitHub App PEM private key. |
| `--api-base-url URL` | `"https://api.github.com"` | GitHub REST API base URL. |
| `--check-name CHECK_NAME` | `"Anvil Review"` | GitHub Check Run name. |
| `--max-inline-comments N` | `5` | Maximum inline review comments per round. |
| `--no-repo-activity` | `False` | Disable bounded Stage 0 repo activity / overlap surfacing in explorer prompts. |
| `--no-tools` | `False` | Disable interactive tools for Pi (`--no-tools`), keeping review single-shot from the diff and Stage 0 Context Pack. |
| `--escalation-stage-model MODEL` | `None` | Optional escalated model for Stage 3 `verifier_judge` on `medium_high` risk rounds when using the default `--harness`. |
| `--check-config` | `False` | Validate configuration (OpenShell enforcement, `host` harness rejection, model pinning, and GitHub App credentials) and exit without binding ports (`2` on invalid config). |
| `--no-user-config` | `False` | Ignore operator config (`~/.config/anvil-review/config.toml`). |
| `--no-repo-config` | `False` | Ignore repository `[defaults]` execution settings from `base_sha:.anvil-review.toml` (`ANVIL_REVIEW_NO_REPO_CONFIG=1`). |
| `--json` | `False` | Emit JSON output. |

### `anvil-review eval`

Run empirical corpus evaluation or stage ablation. See the [Evaluation guide](evaluation.md) for corpus format, metrics, and receipt structure. Passing `host` via `--harness`, `--stage-harness`, `--harness-model`, or `--judge-harness` exits `2`.

| Flag | Default | Description |
| --- | --- | --- |
| `--manifest MANIFEST` | *(required)* | Path to corpus manifest JSON. |
| `--out OUT` | `None` | Optional output JSON receipt path. |
| `--markdown-out MARKDOWN_OUT` | `None` | Optional output Markdown ablation table path (requires `--ablation` or `--profiles`). |
| `--ablation` | `False` | Run multi-profile stage-count ablation across all built-in profiles. |
| `--profile {single_pass,light_2spec,standard_3spec,deep_4spec,no_explorer_ablation}` | `"standard_3spec"` | Single evaluation profile name. |
| `--profiles PROFILES` | `None` | Comma-separated list of ablation profile names (implies ablation mode). |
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
| `--judge-model JUDGE_MODEL` | `None` | Optional evaluation judge model (requires `--judge-harness`). |
| `--judge-effort JUDGE_EFFORT` | `None` | Optional evaluation judge reasoning/effort level. |
| `--adjudicate-unmatched` | `False` | Use an independent cross-family judge to adjudicate unmatched `blocker`/`should_fix` findings on defect PRs. Clean controls are never adjudicated. |
| `--no-independent-judge` | `False` | Disable independent-judge enforcement (recorded as `"independent_judge": false` in the receipt; debugging only). |
| `--sandbox-backend {local,openshell}` | `"local"` | Execution isolation backend. |
| `--timeout TIMEOUT` | `300` | Per-stage timeout seconds. |
| `--max-workers MAX_WORKERS` | `4` | Max parallel specialists. |
| `--concurrency-preset {auto,local-serialized,parallel}` | `"auto"` | Stage 2 concurrency preset (`local-serialized` forces `max_workers=1`; targeting local endpoints with `max_workers > 2` emits a warning). |
| `--out-dir OUT_DIR` | `None` | Optional directory to retain per-profile/per-case Case Files. |
| `--no-user-config` | `False` | Ignore operator config (`~/.config/anvil-review/config.toml`). |
| `--json` | `False` | Emit full receipt JSON to stdout. |

### `anvil-review compare`

Run a side-by-side bakeoff on either a single PR diff (`--repo` + `--base`) or a frozen corpus (`--manifest`). Writes `comparison.json`, `comparison.md`, `comparison.html`, and one Case File per candidate. See [Model Comparison](model-comparison.md) for workflows and promotion rules. Passing `host` in `--candidate` or `--judge-harness`/matrix `judge.harness` exits `2`.

| Flag | Default | Description |
| --- | --- | --- |
| `--repo REPO` | `None` | Target git repository for single-diff comparison. |
| `--base BASE` | `None` | Base git ref/SHA (required with `--repo`). |
| `--head HEAD` | `"HEAD"` | Head git ref/SHA or `WORKTREE` (with `--repo`). |
| `--manifest MANIFEST` | `None` | Frozen corpus manifest JSON for corpus comparison. |
| `--matrix MATRIX` | `None` | TOML/JSON candidate matrix (see [`benchmarks/model-matrix.example.toml`](../benchmarks/model-matrix.example.toml) and [`benchmarks/asymmetric-speed-matrix.example.toml`](../benchmarks/asymmetric-speed-matrix.example.toml)). |
| `--candidate SPEC` | `[]` | Repeatable candidate spec: `name=...,harness=...,model=...,effort=...,concurrency_preset=...,max_workers=...,timeout=...`. |
| `--baseline BASELINE` | `None` | Candidate name to compute deltas against. |
| `--baseline-receipt PATH` | `None` | Measured eval receipt to load as a frozen baseline instead of re-running it (`--manifest` mode only; corpus digests must match). |
| `--baseline-profile PROFILE` | `None` | Profile name inside `--baseline-receipt`. |
| `--title TITLE` | `""` | Comparison report title. |
| `--out-dir OUT_DIR` | `None` | Output directory for candidate Case Files and `comparison.{json,md,html}`. |
| `--out OUT` | `None` | Optional comparison receipt JSON path. |
| `--markdown-out PATH` | `None` | Optional Markdown report path. |
| `--html-out PATH` | `None` | Optional HTML report path. |
| `--line-tolerance N` | `5` (diff) / `3` (corpus) | Line distance tolerance for matching findings. |
| `--adjudicate`, `--adjudicate-unmatched` | `False` | Run cross-family judge adjudication. |
| `--judge-harness HARNESS` | `None` | Cross-family judge CLI harness. |
| `--judge-model MODEL` | `None` | Cross-family judge model. |
| `--judge-effort EFFORT` | `None` | Cross-family judge reasoning/effort. |
| `--allow-default-model` | `False` | Allow unpinned candidates to use CLI default models. |
| `--no-independent-judge` | `False` | Disable independent-judge enforcement. |
| `--no-language-hints` | `False` | Disable language hint overlays (diff mode). |
| `--min-precision N` | `75` | Corpus gate: minimum precision %. |
| `--min-recall N` | `50` | Corpus gate: minimum recall %. |
| `--max-clean-fpr N` | `10` | Corpus gate: maximum clean-PR false-positive rate %. |
| `--max-p50-latency N` | `360` | Corpus gate: maximum p50 latency in seconds. |
| `--max-failed-cases N` | `0` | Corpus gate: maximum failed cases. |
| `--allow-degraded` | `False` | Do not fail the comparison gate on degraded runs. |
| `--strict` | `False` | Exit `1` if the comparison gate does not pass. |
| `--no-user-config` | `False` | Ignore operator config (`~/.config/anvil-review/config.toml`). |
| `--json` | `False` | Emit JSON output. |

### `anvil-review validate`

Zero-LLM deterministic validation. Pass one or more targets; exits `0` only when every check passes.

| Flag | Default | Description |
| --- | --- | --- |
| `--manifest MANIFEST` | `None` | Corpus manifest JSON to validate. |
| `--eval-receipt PATH` | `None` | Evaluation/ablation receipt JSON to validate. |
| `--comparison-receipt PATH` | `None` | Model comparison receipt JSON to validate. |
| `--case-dir CASE_DIR` | `None` | Rendered Case File directory to validate. |
| `--check-repos` | `False` | Resolve local corpus refs and verify zero `fix_sha` leakage. |
| `--profile PROFILE` | `None` | Specific ablation profile to validate in an eval receipt. |
| `--candidate CANDIDATE` | `None` | Specific candidate to validate in a comparison receipt. |
| `--min-defect-prs N` | `15` | Minimum defect PRs in the corpus manifest. |
| `--min-clean-prs N` | `5` | Minimum clean-control PRs in the corpus manifest. |
| `--min-precision N` | `75` | Minimum precision % gate. |
| `--min-recall N` | `50` | Minimum recall % gate. |
| `--max-clean-fpr N` | `10` | Maximum clean-PR false-positive rate % gate. |
| `--max-p50-latency N` | `360` | Maximum p50 latency (seconds) gate. |
| `--max-failed-cases N` | `0` | Maximum failed cases in an eval receipt. |
| `--max-adjudication-errors N` | `0` | Maximum adjudication errors in an eval receipt. |
| `--allow-simulated` | `False` | Allow mock/simulated eval receipts. |
| `--allow-non-independent` | `False` | Allow receipts recorded without independent judging. |
| `--allow-degraded` | `False` | Allow degraded rounds in Case Files and comparisons. |
| `--allow-host-delegated` | `False` | Allow host-delegated or mixed rounds in Case Files. |
| `--require-winner` | `False` | Require a selected winner in a corpus comparison. |
| `--skip-redaction-check` | `False` | Skip the secret-redaction scan on Case Files. |
| `--out OUT` | `None` | Optional output validation report JSON path. |
| `--json` | `False` | Emit JSON output. |

### `anvil-review profile`

Zero-LLM profiling of critical-path latency, Stage 2 straggler skew, token/cache counts, sandbox setup/teardown overhead, and judge drop ratio from rendered Case Files or evaluation receipts. For Case Files, `stage_2_max_s`, `critical_path_s`, and `stage_2_failed` account for all persisted Stage 2 specialists (treating a specialist as failed on `exit_code != 0` or empty output `telemetry.output_chars == 0`), while `stage_2_min_s`, `stage_2_straggler`, and `stage_2_barrier_skew_s` measure completed (`exit_code == 0` with non-empty output) specialists only; pre-M1 artifacts without `telemetry` deserialize with `telemetry: null` (`0` character totals, `null` token counts, exit-code-only failure detection), while M1 plain-text stages record `prompt_chars`/`output_chars` only.

| Flag | Default | Description |
| --- | --- | --- |
| `--case-dir CASE_DIR` | `None` | Rendered Case File directory to profile. |
| `--round N` | `None` | Specific round number inside `--case-dir` (defaults to latest round). |
| `--eval-receipt PATH` | `None` | Evaluation or ablation receipt JSON to profile. |
| `--profile PROFILE` | `None` | Specific ablation profile name inside `--eval-receipt`. |
| `--top N` | `5` | Number of slowest cases to include per evaluation profile. |
| `--check-regressions` | `False` | Exit `1` (`"ok": false`) on a startup stall, stage timeout or fallback, output budget exhaustion, internal stage failure, parallel cold-cache stampede, unpriced cloud stage, or evaluation regression. |
| `--out OUT` | `None` | Optional output profile report JSON path. |
| `--json` | `False` | Emit JSON output. |

---

## Examples

```bash
# Run interactive setup wizard across repo policy and all detected harnesses
anvil-review init

# Preview non-interactive setup without modifying files
anvil-review init --repo . --scope both --harnesses claude,codex,hermes --dry-run --yes --json

# Re-render a Case File with public links (for example after moving it behind a web server)
anvil-review render --case-dir ./case-out --public-base-url https://reviews.example.test

# Dry-run webhook signature verification and routing for a saved payload
anvil-review webhook-check \
  --event pull_request \
  --payload event.json \
  --secret-env ANVIL_REVIEW_WEBHOOK_SECRET

# Validate GitHub App server configuration without binding ports or writing files
ANVIL_REVIEW_WEBHOOK_SECRET=replace-me \
  anvil-review serve --check-config --db-path :memory: --harness mock --json

# Run a review inside a disposable NVIDIA OpenShell sandbox
anvil-review run \
  --repo /path/to/repo --base origin/main --head HEAD \
  --harness codex --model gpt-6-astra \
  --sandbox-backend openshell \
  --out ./case-out

# Re-verify the committed benchmark receipt offline (zero LLM calls)
anvil-review validate \
  --manifest benchmarks/corpus.json \
  --eval-receipt benchmarks/v1-ablation-receipt.json

# Run zero-LLM harness, headless MCP handshake, and config/pricing preflight
anvil-review harnesses --doctor --repo . --base origin/main --json

# Gate a rendered Case File against pre-turn MCP stalls, timeouts, or cache stampedes
anvil-review profile --case-dir ./case-out --check-regressions --json

# Profile latency, stage calls, and judge drops on an existing Case File or receipt
anvil-review profile \
  --eval-receipt benchmarks/v1-ablation-receipt.json \
  --profile no_explorer_ablation \
  --json
```
