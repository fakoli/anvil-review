# Getting started

This guide walks you from a clean Python 3.12+ environment to running `anvil-review` across your coding-agent harnesses and repositories.

> **Beta status (`v0.2.3-beta.1`).** Core offline tests, deterministic receipt validation, and repository integrations pass. Full 21-PR live corpus re-benchmarking against the frozen Opus 5.5 receipt precedes a stable release.

## 1. Install `anvil-review`

Install the CLI tool with `uv`:

```bash
# Core stdlib-only CLI (zero runtime dependencies)
uv tool install "git+https://github.com/fakoli/anvil-review.git"

# Full CLI with GitHub App RSA JWT signing ([github] extra)
uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git"
```

Verify the install and detect installed agent CLIs:

```bash
anvil-review --help
anvil-review harnesses --json
```

`anvil-review --help` lists all 10 subcommands (`harnesses`, `init`, `run`, `render`, `webhook-check`, `serve`, `eval`, `compare`, `validate`, `profile`).

## 2. Run the setup wizard (`anvil-review init`)

Run `anvil-review init` from inside any Git repository. The interactive six-step Text UI installs skills and read-only subagent definitions for your harnesses and writes a validated `.anvil-review.toml` policy file:

```bash
cd /path/to/your-repo
anvil-review init
```

The wizard walks you through six steps:

1. **Deployment scope and target repository.** Choose `both` (global user skills plus repository files), `repo` (`.anvil-review.toml` plus repository skills and agents), or `global` (global harness directories only).
2. **Harnesses to deploy.** Auto-detects `claude`, `codex`, `agy`, `pi`, and `hermes`, installs `anvil-review` skills (plus `anvil-review-model-comparison` in global scope), and writes read-only `anvil-reviewer` agent specs for `claude` and `codex`.
3. **Target docs and contracts.** Suggests root and `docs/*.md` files for `[policy_docs]` (`always_include`, `charter_doc`) and optional `[[contract_docs]]` path-glob mappings.
4. **Ignore paths and Charter Gate.** Configures `ignore_paths`, `max_inline_comments`, and the optional Stage 0.5 Charter Gate.
5. **PR label rules.** Suggests `[labels]` path mappings from detected directories (`docs/`, `tests/`, `.github/workflows/`).
6. **Preview and confirm.** Lists every file status (`CREATE`, `UNCHANGED`, or `OVERWRITE`) and refuses silent overwrites unless confirmed or passed `--force`.

For CI or non-interactive runs, preview with `--dry-run` or apply directly with `--yes`:

```bash
# Preview changes without touching disk
anvil-review init --repo . --scope both --harnesses claude,codex,agy,pi,hermes --dry-run --yes

# Write .anvil-review.toml and deploy all five supported harnesses
anvil-review init --repo . --scope both --harnesses all --yes
```

Commit `.anvil-review.toml` and the generated repo files to your base branch so reviews read policy from `base_sha` rather than untrusted PR heads. See the [Configuration reference](configuration.md) for every `.anvil-review.toml` key.

## 3. Run a review

Keep `--out` outside the Git repository you are reviewing. Outside-repo output paths are enforced strictly in `--harness host` mode.

Run a review against a branch commit (`HEAD`) or uncommitted changes (`WORKTREE`) using any installed CLI:

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head WORKTREE \
  --harness claude \
  --model claude-opus-5-5 \
  --effort medium \
  --out ../anvil-case-live \
  --json
```

To use a different vendor as Stage 3 `verifier_judge`, override the judge stage harness:

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head HEAD \
  --harness codex \
  --model gpt-5.6-terra \
  --stage-harness verifier_judge=claude \
  --harness-model claude=claude-opus-5-5 \
  --effort medium \
  --out ../anvil-case-live \
  --json
```

Inspect the rendered outputs and offline latency metrics when the run completes:

```bash
cat ../anvil-case-live/pr-comment.md
anvil-review profile --case-dir ../anvil-case-live
```

Open `../anvil-case-live/case.html` in your browser to inspect verified findings, dropped claims with reasons, verified `contract_ref` citations, and the `Untrusted-Content Audit` status line. Re-running against the same `--out` directory tracks findings across pushes as `new`, `persisting`, or `resolved`.

## 4. Activate across all five harnesses

`anvil-review init` installs both skill files and read-only reviewer agent files into each harness's native location:

| Harness | Global skills | Repo skills | Read-only reviewer agent | Execution modes |
| --- | --- | --- | --- | --- |
| **Claude Code (`claude`)** | `~/.claude/skills/` | `.claude/skills/` | `~/.claude/agents/anvil-reviewer.md` and `.claude/agents/anvil-reviewer.md` | Direct CLI (`--harness claude`), Host (`--harness host`) |
| **Codex (`codex`)** | `~/.codex/skills/` | `.agents/skills/` | `.codex/agents/anvil-reviewer.toml` | Direct CLI (`--harness codex`), Host (`--harness host`) |
| **Antigravity (`agy`)** | `~/.agents/skills/` | `.agents/skills/` | Session read-only subagent | Direct CLI (`--harness agy`), Host (`--harness host`) |
| **Pi (`pi`)** | `~/.pi/agent/skills/` | `.agents/skills/` | Session read-only subagent | Direct CLI (`--harness pi`), Host (`--harness host`) |
| **Hermes (`hermes`)** | `~/.hermes/skills/` and `profiles/*/skills/` | `.agents/skills/` | Fresh non-forked read-only subagent | Host (`--harness host`), or Direct CLI via installed CLIs |

Ask any active session to review your branch using the `anvil-review` skill. Use Claude Code's `/anvil-review`, Codex's `$anvil-review`, or name `anvil-review` in Antigravity, Pi, or Hermes.

## 5. Run host-delegated mode (`--harness host`)

Host-delegated mode lets an interactive session execute every blind stage through fresh, non-forked read-only `anvil-reviewer` subagents without shelling out to nested CLIs.

Preconditions:

1. Use `--harness host` only on operator-trusted branches. Never pass `--trust untrusted` or `--sandbox-backend openshell`.
2. Keep `--out` and `--host-dir` outside `--repo`.
3. Leave the repository working tree untouched between pause (`exit 3`) and completion (`exit 0`).

Start the review:

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head WORKTREE \
  --harness host \
  --model claude-opus-5-5 \
  --out ../anvil-host-case \
  --json
```

When `anvil-review` exits with code `3` (`"status": "awaiting_host"`):

1. Open each `tasks/<stage>.json` listed under `pending_tasks` inside `../anvil-host-case/.host/`.
2. Spawn a fresh, non-forked read-only `anvil-reviewer` subagent pinned to `required_model`, passing only `prompt_abs_path`, `prompt_lines`, and `prompt_bytes`.
3. Have the subagent read the prompt file in slices to EOF and write its verbatim response to `answer_abs_path`.
4. Write `answer_meta_abs_path` with matching `prompt_sha256`, `model` (and `effort` if non-null).
5. Re-run the exact `anvil-review run` command until exit code `0`.

Verify the completed host-attested Case File offline:

```bash
anvil-review validate --case-dir ../anvil-host-case --allow-host-delegated --json
```

## 6. Validate benchmarks and next steps

Re-verify the committed 21-PR baseline receipt with zero LLM calls:

```bash
anvil-review validate \
  --manifest benchmarks/corpus.json \
  --eval-receipt benchmarks/v1-ablation-receipt.json \
  --json
```

From here, explore:

- [Architecture](architecture.md) for the multi-stage verification design and confinement layers.
- [Configuration](configuration.md) for `.anvil-review.toml` rules, thresholds, and suppressions.
- [CLI Reference](cli.md) for every flag on `init`, `run`, `serve`, `eval`, `compare`, `validate`, and `profile`.
- [GitHub App Deployment](github-app.md) for automated PR webhook serving inside NVIDIA OpenShell.
- [Model Comparison](model-comparison.md) for head-to-head model evaluation against the frozen baseline.
