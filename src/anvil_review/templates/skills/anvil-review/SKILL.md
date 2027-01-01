---
name: anvil-review
description: Run adversarial, evidence-verified code reviews from Claude Code, Codex, Antigravity, Pi, or Hermes using either direct CLI execution (anvil-review run --harness claude|codex|agy|pi) or operator-trusted in-session host delegation (--harness host). Use when reviewing branches, uncommitted worktrees, PRs, or running multi-stage audits inside any coding-agent harness.
---

# Anvil Review

Run cleanroom, multi-stage adversarial code reviews that force every finding through independent blind review, a skeptical verification judge, and a deterministic zero-LLM git gate before publishing a Case File (`case.html`, `case.md`, `pr-comment.md`, `reports/`).

Choose **Mode A (Direct CLI)** when `anvil-review` can shell out to an installed CLI (`claude`, `codex`, `agy`, `pi`), or **Mode B (Host-Delegated In-Session)** inside trusted interactive sessions without nested CLI binaries (such as Hermes, cloud sessions, or pure subagent loops).

## Mode A — Direct CLI Review (Claude, Codex, Antigravity, Pi)

1. Discover installed CLIs and pick a harness + pinned model:
   ```bash
   anvil-review harnesses --json
   ```
   Model ids are account- and client-dependent, and similar-looking ids can be different releases, not aliases (`gpt-6-astra` is GPT-6 Astra; `gpt-6.3-astra` is GPT-6.3 Astra). If Codex rejects `gpt-6.3-astra` with `model_not_found` / `model_not_in_accessible_catalog`, do not silently downgrade to `gpt-6-astra`: verify `codex --version` and upgrade `codex-cli` to `>= 0.180.0` (or route through an approved provider that accepts the exact id). Pin the verified id explicitly and record the actual model used.
2. Run a deterministic zero-LLM smoke check or real review (omit `--out` to use the persistent per-branch Case File directory, or pass `--out` outside `--repo`):
   ```bash
   # Cost-optimized multi-vendor stack (local Pi primary + Helium backup + Neon medium judge + Astra 6.3 backup):
   anvil-review run \
     --repo . \
     --base origin/main \
     --head HEAD \
     --harness pi \
     --model anvil/llm.primary \
     --effort low \
     --concurrency-preset parallel \
     --no-tools \
     --fallback-harness agy \
     --fallback-model gemini-helium-medium \
     --fallback-effort medium \
     --adjudicator-harness agy \
     --adjudicator-model gemini-4-neon-medium \
     --adjudicator-effort medium \
     --adjudicator-fallback-harness codex \
     --adjudicator-fallback-model gpt-6.3-astra \
     --adjudicator-fallback-effort medium \
     --max-cost-usd 0.50 \
     --json
   ```
   When `~/.config/anvil-review/config.toml` and/or `base_sha:.anvil-review.toml` set `[defaults]` (`harness`, `model`, `effort`, `concurrency_preset`, `no_tools`, `fallback_*`, `adjudicator_*`, `adjudicator_fallback_*`, `max_cost_usd`, and operator-only `sandbox_backend` / `disabled_harnesses`), you can run `anvil-review run --repo . --base origin/main --head HEAD --json` directly without repeating flags (use `--no-user-config` or `--no-repo-config` only when explicitly needed). Recommended cost-optimized stack (`v0.2.5-beta.1+`): primary reviewer `pi` (`anvil/llm.primary`, `effort = "low"`, `no_tools = true`, `parallel`), reviewer fallback `agy` (`gemini-helium-medium`), adjudicator `agy` (`gemini-4-neon-medium`), adjudicator fallback `codex` (`gpt-6.3-astra`, `medium`), and cost cap `max_cost_usd = 0.50` (`1.00` on `deep`). After editing `config.toml`, verify it parses cleanly with `load_user_review_defaults()` and `anvil-review harnesses --json` (on Windows PowerShell, always write `config.toml` as UTF-8 **without BOM** via `[System.Text.UTF8Encoding]::new($false)` so `tomllib` does not fail).
   **Always reuse the same `--out` directory (or omit `--out`) across follow-up rounds of a PR** so Round 2+ delta review and the Convergence Guard engage; do not delete or wipe `--out` between rounds unless `--fresh` is intentionally requested.
3. Useful flags:
   - `--concurrency-preset parallel` runs independent specialists together. The judge waits for every specialist. Use `--max-workers 2` to limit parallel requests on a shared endpoint.
   - `--tier auto|skip|light|standard|deep`: control specialist breadth.
   - `--adjudicator-harness <harness>` / `--adjudicator-model <model>` / `--adjudicator-effort <effort>`: route Stage 3 `verifier_judge` to an independent frontier adjudicator.
   - `--fallback-harness <harness>` / `--fallback-model <model>` / `--fallback-effort <effort>`: fail over primary reviewer stages when the default harness fails (for example `agy` / `gemini-helium-medium` / `medium`).
   - `--adjudicator-fallback-harness <harness>` / `--adjudicator-fallback-model <model>` / `--adjudicator-fallback-effort <effort>`: dedicated backup when Stage 3 `verifier_judge` fails (for example `codex` / `gpt-6.3-astra` / `medium`).
   - `--no-tools`: single-shot Pi mode (disables Pi interactive tools and appends a no-tools prompt guard to prevent raw XML/DSML tool markup).
   - `--max-cost-usd <usd>`: per-round USD budget cap (repo `.anvil-review.toml` can only tighten an operator ceiling, never raise it).
   - `--no-repo-config`: ignore `[defaults]` from `base_sha:.anvil-review.toml` (required on single-harness OpenShell `anvil-review serve` daemons whose container only ships `pi`, so repo defaults referencing `agy`/`codex` cannot break inside the sandbox).
   - `--fresh`: reset an existing Case File directory and restart at Round 1.
   - `--evidence-provenance`: add isolated PR-description claim-vs-diff checking (never waives code defects).
   - `--escalation-stage-model <model>`: escalate Stage 3 `verifier_judge` on medium/high-risk diffs.
   - `--verification-plan`: synthesize a post-`Approve` live verification checklist.
   - `--sandbox-backend openshell`: required when reviewing untrusted code/PRs.
4. Profile stage timings/tokens/cost or validate Case Files offline:
   ```bash
   anvil-review profile --case-dir ../anvil-review-case
   anvil-review validate --case-dir ../anvil-review-case --json
   ```

## Mode B — Host-Delegated In-Session Mode (`--harness host`)

### 1. Preconditions & Trust Boundary

- **Operator-trusted inputs only:** Never use `--harness host` on untrusted PRs or fork code (`--trust untrusted`, `--sandbox-backend openshell`, `anvil-review serve`, `anvil-review eval`, and `anvil-review compare` reject `host` with exit `2`). Host runtimes can auto-load working-tree agent configuration from `HEAD`.
- **Outside-repo output paths:** Both `--out` and `--host-dir` (default `<out>/.host/`) MUST point outside `--repo`. In-repo paths fail closed with exit `2`.
- **Explicit model pin:** Always pin a model (`--model <model>`, `--harness-model`, or `--stage-model`).
- **Frozen working tree:** Never edit, stage, delete, or create files inside `--repo` (including untracked files or dirty `WORKTREE` changes) while awaiting resume. `tree_snapshot` hashes repo state across pause/resume and aborts modified runs (`status = "failed"`, exit `1`).

### 2. Pause / Resume Loop

Run the review command with JSON output:

```bash
anvil-review run \
  --repo <repo> \
  --base <base-ref> \
  --head <head-ref-or-WORKTREE> \
  --harness host \
  --model <model> \
  --out <outside-repo-out-dir> \
  --json
```

Branch on exit code:

- **`0` (Completed):** Case File rendered in `<out>` and `<host-dir>` removed. Verify offline with:
  ```bash
  anvil-review validate --case-dir <outside-repo-out-dir> --allow-host-delegated --json
  ```
- **`1` (Execution / Tree-Mutation Failure):** Review failed (for example, mid-review tree mutation). Inspect stderr/output before retrying.
- **`2` (Protocol / Guard Error):** Configuration, boundary, or `HostProtocolError` violation. Fix and restart cleanly.
- **`3` (`status == "awaiting_host"`):** Parse stdout JSON (including `stale_stages` and `pending_tasks`) and execute every pending stage before resuming.

### 3. Executing Pending Stages (`exit 3`)

Run independent stages in the same pending group concurrently, up to the worker limit. Wait for every answer in the group before resuming the review.

1. Read `tasks/<stage>.json` (`prompt_abs_path`, `prompt_lines`, `prompt_bytes`, `prompt_sha256`, `required_model`, `effort`, `answer_abs_path`, `answer_meta_abs_path`).
2. Spawn a **fresh, non-forked**, read-only `anvil-reviewer` subagent (`.claude/agents/anvil-reviewer.md` / `.codex/agents/anvil-reviewer.toml`) pinned to `required_model`:
   - Never fork or reuse a subagent across stages.
   - Pass ONLY `prompt_abs_path`, `prompt_lines`, and `prompt_bytes` — never PR titles, descriptions, commit rationale, or parent hypotheses.
   - Instruct it to read `prompt_abs_path` from line 1 to EOF using paginated reads so full diffs and trailing schemas are never truncated.
3. Write the subagent's **exact verbatim final output** to `answer_abs_path` (`answers/<stage>.md`). Never paraphrase or strip JSON/Markdown fences.
4. Write `answer_meta_abs_path` (`answers/<stage>.json`) containing exact `prompt_sha256`, `model` matching `required_model` (plus `"effort"` whenever `effort` is non-null).
5. Re-run the **exact same** `anvil-review run ...` command unchanged to advance until exit `0`.

## Reading a Run Outcome

Before acting on a review, check both the process exit code and the rendered Case File `Status`/`Verdict`. A run can exit `1` with `Status: failed` and `Verdict: Error` because a stage returned empty output (for example Stage 3 `verifier_judge`) or exceeded `--max-cost-usd`, while its counts still report 0 blockers / 0 should-fix. That is no verdict: rerun the review for the final head rather than landing or citing the partial output. Only exit `0` with completion status and a real `Approve` or `Changes Requested` verdict gates landing.

## Head Fidelity

A review verdict is bound to the exact head commit it examined. When findings are fixed, commit the fixes, re-run the task verification, then run `anvil-review` again against the new head (or steer hand-run reviewer subagents to the new SHA). Do not reuse a verdict from a superseded commit as approval, and if a run was cancelled mid-stage on an old head, discard it and review the final head.

Set `--base` to the reviewed worktree branch's merge-base with the current mainline (`B=$(git merge-base main HEAD)`), not a fixed older commit. A stale base includes already-landed changes from other branches and floods the review with out-of-scope findings; compute the merge-base fresh before every round and confirm the clean worktree HEAD.

## Prohibitions

- Never modify `--repo` between `exit 3` and `exit 0` in `--harness host` mode.
- Never place `--out` or `--host-dir` inside `--repo` when running `--harness host`.
- Never wipe or delete `--out` between follow-up rounds of the same PR (reuse the directory or omit `--out` so Round 2+ Convergence Guard activates).
- Never fork or reuse stage subagents, paraphrase verbatim answers, or pass `host` against untrusted PRs.
