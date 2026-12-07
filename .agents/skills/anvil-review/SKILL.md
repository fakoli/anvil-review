---
name: anvil-review
description: Run operator-trusted host-delegated code reviews with anvil-review run --harness host using fresh, non-forked read-only subagents. Use when running Anvil Review inside an interactive coding session without nested CLI binaries.
---

# Anvil Review (Host-Delegated Mode)

Use this workflow to drive `anvil-review run --harness host` (or mixed `--stage-harness STAGE=host`) from an interactive coding session without invoking nested agent CLIs.

## 1. Preconditions & Trust Boundary

- **Operator-trusted inputs only:** Never use `--harness host` on untrusted PRs or fork code (`--trust untrusted`, `--sandbox-backend openshell`, `serve`, `eval`, and `compare` reject `host` with exit `2`). Host runtimes can auto-load working-tree agent configuration from `HEAD`.
- **Outside-repo output paths:** Both `--out` and `--host-dir` (default `<out>/.host/`) MUST point outside `--repo`. In-repo paths fail closed with exit `2`.
- **Explicit model pin:** Always pin a model (`--model <model>`, `--harness-model`, or `--stage-model`).
- **Frozen working tree:** Never edit, stage, delete, or create files inside `--repo` (including untracked files or already-dirty `WORKTREE` changes) while a review is awaiting resume. `tree_snapshot` hashes repo state and content bytes across pause/resume and aborts modified runs (`status = "failed"`, exit `1`).

## 2. Pause / Resume Loop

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

Branch on the process exit code:

- **`0` (Completed):** The Case File is rendered in `<out>` and `<host-dir>` has been removed. To verify the bundle offline, pass `--allow-host-delegated`:
  ```bash
  anvil-review validate --case-dir <outside-repo-out-dir> --allow-host-delegated --json
  ```
- **`1` (Execution / Tree-Mutation Failure):** The round failed (for example, mid-review working-tree modification). `<host-dir>` is purged on terminal failure; inspect the error output before retrying.
- **`2` (Protocol / Guard Error):** Configuration, boundary, or `HostProtocolError` violation (in-repo `--out`/`--host-dir`, `host` + `openshell`, `--trust untrusted`, missing/mismatched model, malformed `answers/<stage>.json`, empty answer body, or `session.json` binding mismatch). Fix the violation and restart cleanly.
- **`3` (`status == "awaiting_host"`):** Parse the stdout JSON payload (including any `stale_stages`) and execute every pending stage in the current group before resuming.

## 3. Executing Pending Stages (`exit 3`)

Pending stages returned in the same `awaiting_host` payload (such as parallel Stage 2 specialists) may run concurrently. For each pending stage:

1. Read the work-order JSON (`tasks/<stage>.json`) to get `prompt_abs_path`, `prompt_lines`, `prompt_bytes`, `prompt_sha256`, `required_model`, `effort`, `answer_abs_path`, and `answer_meta_abs_path`.
2. Spawn a **fresh, non-forked**, read-only `anvil-reviewer` subagent (`.claude/agents/anvil-reviewer.md`) using `required_model`:
   - Never fork from the parent session or reuse a subagent across stages.
   - Pass ONLY the work-order prompt path and pagination bounds (`prompt_abs_path`, `prompt_lines`, `prompt_bytes`). Do NOT pass PR titles, PR descriptions, commit rationale, or parent-session hypotheses.
   - Instruct the subagent to read `prompt_abs_path` (`tasks/<stage>.md`) from line 1 to EOF using paginated `Read` calls so large diffs and trailing instructions/schemas are never truncated.
3. Write the subagent's **exact, verbatim final output** to `answer_abs_path` (`answers/<stage>.md`). Never paraphrase, summarize, edit, or strip JSON/Markdown blocks.
4. Write the attestation metadata JSON to `answer_meta_abs_path` (`answers/<stage>.json`) containing the exact `prompt_sha256` and `model` matching `required_model` from `tasks/<stage>.json` (plus matching `"effort"` whenever `effort` is non-null).
5. Re-run the **exact same** `anvil-review run ...` command with every flag unchanged (including `--repo`, `--base`, `--head`, `--out`, `--host-dir`, `--harness`, `--stage-harness`, `--model`, `--harness-model`, `--stage-model`, `--effort`, `--stage-effort`, and `--tier`) to advance through the remaining stage groups until exit `0`.

## 4. Prohibitions

- **No mid-review tree edits:** Do not touch tracked or untracked files in `--repo` between exit `3` and exit `0`.
- **No in-repo `--out` or `--host-dir`:** Keep all work-order and Case File directories outside `--repo`.
- **No forked or reused subagents:** Every stage must execute cold to preserve blind separation of duties.
- **No paraphrased answers:** Copy the subagent's verbatim final message directly to `answer_abs_path`.
- **No untrusted PR inputs:** Never run `--harness host` against untrusted PRs or with `--sandbox-backend openshell`.
