# AGENTS.md — Anvil Review

`anvil-review` is a standalone, stdlib-first Python (`>=3.12`) adversarial code-review engine, static Case File publisher, and GitHub App review service in the Anvil product family.

## Working Conventions

- **Stdlib-only core + optional `[github]` boundary:** Keep `src/anvil_review/` free of third-party runtime dependencies (`dependencies = []` in `pyproject.toml`). The sole approved optional dependency is `cryptography>=42` under `[project.optional-dependencies] github`, imported lazily inside `src/anvil_review/github_client.py` (`_sign_rs256`) only for `RS256` GitHub App JWT signing (`pytest` is test-only). All core subcommands (`harnesses`, `run`, `render`, `webhook-check`, `eval`, `compare`, `validate`, `profile`, and `serve` without GitHub App publishing) must remain runnable without `cryptography` installed.
- **Direct ToS-compliant CLI invocation & OpenShell confinement:** Shell out directly to installed first-party CLIs (`claude`, `codex`, `agy`, `pi`) in strict read-only modes via stdin prompts and allowlisted subprocess environments (`build_sanitized_env` / `LocalExecutor`). Never bypass authentication, scrape private UIs, or bind non-IP loopback hostnames (always use `127.0.0.1`). When `sandbox_backend="openshell"`, stage clean `git archive` snapshots (without `.git`), fail closed if OpenShell preflight fails (never fall back to local execution), and refuse protected sandbox names. In `serve`, all non-mock PR reviews require `openshell` unless `--allow-unsandboxed-reviews` is explicitly set.
- **Blind separation of duties & untrusted repo data:** Stage 2 specialists and the Stage 3 judge inspect the repository and diff cold without PR title, PR body (`pr_body` is excluded from all stage prompts), or commit rationale. Load `.anvil-review.toml`, workflow filenames, and `AGENTS.md`/`CONTRIBUTING.md` policy prose exclusively from `base_sha` via `git` (`policy.py`) and keep untrusted prose wrapped in `<untrusted_repo_policy source="base_sha" ...>` delimiters.
- **Public-safe hygiene:** Zero personal home paths, private hostnames, tailnet addresses, or literal credentials in tracked files or Case Files. Always use `127.0.0.1` for local loopback URLs and synthetic domains (`example.test`, `reviews.example.test`) for examples. Keep library modules return-value driven (`cli.py` handles terminal and JSON printing), and pass persisted/logged strings through `redact.py`.
- **Docs stay in sync:** `docs/cli.md` is the single source of truth for CLI flags and defaults; `docs/configuration.md` owns the `.anvil-review.toml` schema and model-pinning rules. Update them in the same change as the code (see the table in `CONTRIBUTING.md`). Keep `README.md` a landing page: link to `docs/` instead of duplicating reference material.
- **Contracts, research traceability & frozen baseline parity:** Keep `docs/contracts.md` in sync whenever adding or changing fail-closed invariants, schemas, or security boundaries, and cite newly adopted code-review papers/studies in `docs/research-and-references.md` with module traceability. Use `--baseline-receipt benchmarks/v1-ablation-receipt.json` (or `benchmarks/opus-baseline-matrix.example.toml`) to benchmark challengers against the frozen Claude Opus 5.5 `v2.1` baseline without re-running Opus.
- **Verification:** Always pass `--no-project` with `uv run` in this stdlib-only repo (to avoid creating stray `.venv/` or `uv.lock` files). Run both offline test modes, deterministic receipt validation, and CLI help checks after edits:
  ```bash
  PYTHONPATH=src uv run --no-project --with pytest pytest -q
  PYTHONPATH=src uv run --no-project --with pytest --with 'cryptography>=42' pytest -q
  PYTHONPATH=src python3 -m anvil_review --help
  PYTHONPATH=src python3 -m anvil_review validate --manifest benchmarks/corpus.json --eval-receipt benchmarks/v1-ablation-receipt.json --json
  ```

## Module Map (`src/anvil_review/`)

| Module | Responsibility |
| --- | --- |
| `__init__.py`, `__main__.py` | Package exports and `python3 -m anvil_review` entrypoint. |
| `cli.py` | Thin `argparse` dispatcher (`harnesses`, `run`, `render`, `webhook-check`, `serve`, `eval`, `compare`, `validate`, `profile`) and JSON/summary output formatting. |
| `models.py` | Versioned dataclasses (`SCHEMA_VERSION = "1.0"`): `ReviewTarget`, `StageTelemetry`, `HarnessResult`, `StageArtifact`, `ReviewSummary`, `RoundRecord`, `CaseRecord`, `WebhookAction`. |
| `git_context.py` | Read-only merge-base diff collection, unified diff hunk parsing (`FileDiff`, `Hunk`), bounded function-context diff (`collect_function_context_diff`), diff character budgeting (`MAX_DIFF_CHARS = 120_000`), and Round 2+ delta / `range-diff` fallback. |
| `context_pack.py` | Stage 0 deterministic Context Pack builder (`FileSnapshot`, `CallerMatch`, `ContextPack`, `extract_modified_symbols`, `build_context_pack`, `format_context_pack_markdown`) with `24 KB`/`250`-line snapshot caps, `-W` large-file fallback, `git grep` callers (`12 KB`/`20` matches), sibling tests, symlink-safe `head_sha`/`WORKTREE` reads, and `<untrusted_repo_context>` fencing. |
| `policy.py` | Trusted-base `base_sha` reader for `.anvil-review.toml` (`ignore_paths`, `max_inline_comments`, `tier_thresholds`, `suppressions`), `.github/workflows/`, and bounded untrusted prose excerpts. |
| `harnesses.py` | Read-only CLI adapters (`ClaudeHarness`, `CodexHarness`, `AgyHarness`, `PiHarness`, `MockHarness`), capability probing, `reject_host_harness`, and allowlisted `build_sanitized_env`. |
| `host_harness.py` | In-session host-delegated work-order engine (`HostSession`, `HostHarness`, `HostProtocolError`, `StageKey`, `resolve_host_dir`, `cleanup_host_dir`, `tree_snapshot`) for `run --harness host` only. |
| `sandbox.py` | `LocalExecutor` (process-group isolation + env allowlist) and `OpenShellExecutor` (`git archive` staging, protected sandbox guard, fail-closed preflight, shared per-round `prepare()`/`cleanup()` lifecycle, teardown custody verification). |
| `prompts.py` | Tier specialist mappings (`TIER_SPECIALISTS`), `JUDGE_VERDICT_SCHEMA`, canonical `serialize_json_schema`, language hint rules, untrusted policy wrapping, canonical `build_blind_shared_prefix`, Stage 2 `CANDIDATE_CLAIMS_JSON` / clean-PR fast path, Round 2+ delta/prior summaries, Stage 3 `Convergence Guard`, and blind prompt construction with sorted `specialist_reports`. |
| `pipeline.py` | Tiered multi-stage DAG orchestrator (`auto`/`skip`/`light`/`standard`/`deep`), reusable `run_stage_group` barrier, Stage 2.5 pre-filter wiring, `CONCURRENCY_PRESETS`/`resolve_concurrency_settings`, cancellation forwarding, and round persistence. |
| `verify.py` | Stage 2.5 pre-filter (`parse_candidate_claims`, `prefilter_candidate_claims`) and Stage 4 zero-LLM deterministic gate (`parse_judge_verdict`, path/blob/line-bounds verification, hunk inline eligibility, SHA-256 fingerprinting, deduplication, suppressions, `build_prior_round_context`, and `verify_judge_verdict`). |
| `redact.py` | Linear-time `redact_text` and `redact_data` scrubbing for PEM keys, bearer/API tokens, JWTs, URL userinfo, and sensitive mapping keys. |
| `case_store.py` | Advisory `.case.lock` (`fcntl`/`msvcrt`) and atomic writes for `case.json`, `rounds/round-NN/round.json`, and stage Markdown artifacts. |
| `render.py` | Static `case.html`, `case.md`, `pr-comment.md`, `assets/style.css`, and per-stage `reports/round-NN-<stage>.{html,md}` bundle generator. |
| `github_app.py` | Constant-time `X-Hub-Signature-256` verification, `pull_request` / `issue_comment` event routing, bounded webhook reader, loopback HTTP server, and traversal-hardened static `/cases/...` server. |
| `github_client.py` | Stdlib GitHub REST client (`urllib.request`, redirect rejection) with lazy `cryptography` `RS256` App JWT signing and cached installation tokens. |
| `github_publisher.py` | `GitHubReviewPublisher`: Check Runs lifecycle, compact living summary comment upsert, and bounded inline PR review comments with HTTP 422 summary-only fallback. |
| `queue_store.py` | Thread-safe SQLite WAL queue for webhook delivery idempotency (`webhook_deliveries`), debounced/superseded jobs (`review_jobs`), and PR living-comment state (`pr_state`). |
| `coordinator.py` | `ReviewCoordinator`: background worker pool, per-PR debounce, supersede-in-flight cancellation, ephemeral clone/checkout manager (`git clone --no-checkout` + `git checkout --detach`, not `git worktree`), all-PR OpenShell isolation guard, and `post_render_command` hook. |
| `eval_harness.py` | Empirical corpus evaluation and multi-profile stage-count ablation engine (`EVAL_PROFILES`, precision/recall/clean-PR FPR/latency metrics, independent-judge enforcement). |
| `compare.py` | Repeatable multi-model/harness bakeoffs on a single diff (`run_diff_comparison`) or frozen corpus (`run_corpus_comparison`), declarative `.toml`/`.json` matrix loader, overlap clustering, and HTML/Markdown bundle writer. |
| `validate.py` | Zero-LLM deterministic validation suite (`validate_corpus_manifest`, `validate_eval_receipt`, `validate_comparison_receipt`, `validate_case_dir`). |
| `profile.py` | Zero-LLM latency, token-cache, straggler, sandbox-overhead, and judge-efficiency profiler (`profile_case_dir`, `profile_eval_receipt`, `format_profile_text`). |
