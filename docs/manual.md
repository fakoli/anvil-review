# Instruction Manual (`v0.2.3-beta.1`)

Welcome to **Anvil Review** — an adversarial, evidence-verified code-review engine. Every step below is copy-paste executable and includes a concrete check so you can step through from fresh install to multi-harness reviews, policy customization, and offline benchmark verification.

!!! note "Beta status (`v0.2.3-beta.1`)"
    This guide targets the **`v0.2.3-beta.1`** (`0.2.3b1`) pre-1.0 beta release. Core offline tests, deterministic receipt validation, and repository integrations are verified; full 21-PR live corpus re-benchmarking precedes a stable release.

---

## Step 1 — Install the Beta CLI and Verify Harnesses

### 1.1 Install `anvil-review`

Choose the isolated `uv tool` install (recommended). Include `[github]` if you want GitHub App JWT signing (`cryptography>=42`):

```bash
# Core stdlib-only CLI (0 runtime dependencies)
uv tool install "git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"

# Full CLI including GitHub App RSA JWT signing ([github] extra)
uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"
```

From a local clone (editable development install):

```bash
uv tool install --force --editable --with 'cryptography>=42' /path/to/anvil-review
```

### 1.2 Verify installation and detected harnesses

```bash
anvil-review --help
anvil-review harnesses --json
```

**Expected result:**

- `anvil-review --help` exits `0` listing `harnesses`, `run`, `render`, `webhook-check`, `serve`, `eval`, `compare`, `validate`, and `profile`.
- `anvil-review harnesses --json` reports `"ok": true` and shows `available: true` for installed CLIs (`claude`, `codex`, `agy`, `pi`), plus `mock` and `host`.

---

## Step 2 — Run Your First Review (Offline Smoke, Then Live)

Keep Case File output directories **outside** the repository (for example in `../cases/` or `/tmp/anvil-review-cases/`), or ignore `.anvil-review-cases/` if using scratch folders. For `--harness host`, outside-repo `--out` is enforced strictly.

### 2.1 Zero-cost dry run with `mock`

Test Stage 0 git context collection, `.anvil-review.toml` policy parsing, and Case File rendering without making any LLM call:

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head WORKTREE \
  --harness mock \
  --model mock-v1 \
  --out ../anvil-case-smoke \
  --json
```

**Verify this step:** Exit code is `0`, `../anvil-case-smoke/case.html` and `../anvil-case-smoke/case.md` exist, and offline validation passes:

```bash
anvil-review validate --case-dir ../anvil-case-smoke --json
```

### 2.2 Live review on a branch or uncommitted changes

Pin your chosen CLI (`claude`, `codex`, `agy`, or `pi`) and explicit model ID (`--model`). Using a second model/vendor for Stage 3 `verifier_judge` gives cross-model adversarial independence:

```bash
# Uncommitted local changes: --head WORKTREE
# Committed feature branch:  --head HEAD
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

Cross-vendor judge example (fast specialists + independent frontier judge):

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

### 2.3 Inspect the Case File and latency profile

```bash
# Print compact PR comment summary to terminal
cat ../anvil-case-live/pr-comment.md

# Inspect per-stage TTFT, tokens, prompt cache hits, and Stage 2.5 drops
anvil-review profile --case-dir ../anvil-case-live
```

Open `../anvil-case-live/case.html` in a browser to inspect every stage report, verified vs. dropped findings, `contract_ref` citations, `Untrusted-Content Audit` status, and rendered badges.

---

## Step 3 — Configure Repository Policy (`.anvil-review.toml`)

Anvil Review loads `.anvil-review.toml` strictly from `base_sha` so a pull request can never weaken its own review rules.

### 3.1 Create `.anvil-review.toml` at your repo root

```toml
# .anvil-review.toml — loaded strictly from base_sha, never from PR head.
ignore_paths = ["site/**", "**/*.snap", "vendor/**"]
max_inline_comments = 5

[tier_thresholds]
light_max_lines = 150
light_max_files = 3
deep_min_lines = 1000
deep_min_files = 15

# Always include key normative specs and optional Charter Gate doc
[policy_docs]
always_include = ["docs/contracts.md"]
charter_doc = "AGENTS.md"

# Inject extra contract specs only when matching paths change
[[contract_docs]]
path_globs = ["src/router/**", "src/auth/**"]
doc = "docs/contracts.md"
max_bytes = 8192

# Opt-in Stage 0.5 Charter & Scope Early-Stop Gate (disabled by default)
[charter_gate]
enabled = false
tiers = ["deep"]
max_subsystems = 5

# Optional PR label routing (v2.3+)
[labels]
security = ["src/auth/**", ".github/workflows/**"]
docs = ["docs/**", "*.md"]
```

### 3.2 Verify zero policy warnings

Commit `.anvil-review.toml` to your base branch (or test a commit containing it) and verify with Python:

```bash
python3 -c "from anvil_review.policy import load_repo_policy; p = load_repo_policy('.', 'HEAD'); errs = [w for w in p.warnings if not w.startswith(('policy_prose_truncated:', 'policy_contract_doc_truncated:'))]; assert not errs, errs; print('POLICY_OK:', p.base_sha)"
```

**Verify this step:** Output prints `POLICY_OK:` with no missing-file, symlink, or invalid-field warnings. See [Configuration](configuration.md) for every schema field.

---

## Step 4 — Activate Across Your Coding Harnesses

You can trigger `anvil-review` from **Claude Code**, **Codex**, **Antigravity**, **Pi**, and **Hermes** using shared skills and read-only subagents.

### Quick activation check

- **Direct CLI harnesses (`claude`, `codex`, `agy`, `pi`):** Ask your session to *"run anvil-review on this branch against `origin/main`"* or run `anvil-review run` directly.
- **Host-delegated harnesses (Hermes, or in-session `claude` / `codex` / `agy` / `pi` without shelling out):** Ask your session to *"run anvil-review in `--harness host` mode using the `anvil-review` skill"*.

For full symlink, profile, and agent-definition setup across all 5 harnesses (including Hermes profiles), see [Harness Setup & Activation](harnesses.md).

---

## Step 5 — Step Through Host-Delegated Mode (`--harness host`)

Host-delegated mode lets an interactive coding session run every blind stage using fresh, non-forked read-only subagents (`anvil-reviewer`), with zero nested CLI logins.

> **Important preconditions:**
> 1. Use **only on operator-trusted local branches/repos** (never on untrusted external fork PRs).
> 2. Keep `--out` (and `--host-dir`) strictly **outside** `--repo`.
> 3. **Do not modify, create, or delete files inside `--repo`** between pause (`exit 3`) and completion (`exit 0`).

### 5.1 Start the round (`exit 3`)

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

**Expected result:** The command exits with code **`3`** and prints JSON with `"status": "awaiting_host"` and `"pending_tasks": [...]`.

### 5.2 Execute each pending stage cold

For each item in `pending_tasks` (stages in the same group may run in parallel):

1. Open `tasks/<stage>.json` inside `<host-dir>` (`../anvil-host-case/.host/`) and note `prompt_abs_path`, `prompt_lines`, `prompt_bytes`, `prompt_sha256`, `required_model`, `effort`, `answer_abs_path`, and `answer_meta_abs_path`.
2. Spawn a **fresh, non-forked**, read-only `anvil-reviewer` subagent pinned to `required_model`. Pass **only** `prompt_abs_path`, `prompt_lines`, and `prompt_bytes` (never pass PR titles, PR descriptions, or parent hypotheses).
3. Have the subagent read `prompt_abs_path` in slices all the way to EOF.
4. Write the subagent's **exact verbatim output** to `answer_abs_path`.
5. Write `answer_meta_abs_path`:

```json
{
  "prompt_sha256": "<exact sha256 from tasks/<stage>.json>",
  "model": "<exact required_model>"
}
```

*(Include `"effort": "<effort>"` whenever `tasks/<stage>.json` has a non-null `effort`.)*

### 5.3 Resume until exit `0`

Re-run the **exact same command** with identical flags. You will iterate through Stage 1 (if `deep`), Stage 2 specialists, and Stage 3 `verifier_judge` until exit **`0`**:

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

### 5.4 Validate the host-attested Case File

Because `--harness host` cannot assert container OS isolation, `validate --case-dir` requires an explicit `--allow-host-delegated` opt-in:

```bash
anvil-review validate --case-dir ../anvil-host-case --allow-host-delegated --json
```

**Verify this step:** Returns `"ok": true` with zero failed checks, and `../anvil-host-case/.host/` has been cleaned up automatically.

---

## Step 6 — Use Multi-Round Convergence and M9–M12 Capabilities

### 6.1 Multi-round incremental review after fixing findings

Fix code issues on your branch, then re-run against the **same `--out` directory**:

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head HEAD \
  --harness claude \
  --model claude-opus-5-5 \
  --out ../anvil-case-live \
  --json
```

Stage 0 collects the delta (`prior_head_sha..head_sha`), carries forward `new` / `persisting` / `resolved` status, and invokes Stage 3's **Convergence Guard** so already-disproved false positives do not bounce back unless touched lines reopened them.

### 6.2 Optional isolated provenance audit (`--evidence-provenance`)

Check PR description claims (such as stale commit SHAs or missing caveats) **without leaking `pr_body` into any blind code reviewer or letting provenance waive a code defect**:

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head HEAD \
  --pr-body-file /tmp/pr-body.md \
  --evidence-provenance \
  --harness claude \
  --model claude-opus-5-5 \
  --out ../anvil-case-live \
  --json
```

### 6.3 Risk-based Stage 3 escalation & post-`Approve` verification plans

Route routine diffs through a fast model and escalate medium/high-risk diffs (`--escalation-stage-model`) plus generate a repo-grounded verification plan when a round ends `Approve` with zero blockers (`--verification-plan`):

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head HEAD \
  --harness codex \
  --model gpt-5.6-terra \
  --escalation-stage-model gpt-6-astra \
  --verification-plan \
  --out ../anvil-case-live \
  --json
```

---

## Step 7 — Self-Hosted GitHub App & OpenShell Sandboxing

For automated PR reviews (including external forks), run `anvil-review serve` behind **NVIDIA OpenShell**:

```bash
anvil-review serve \
  --bind-host 127.0.0.1 \
  --bind-port 8787 \
  --app-id "$ANVIL_REVIEW_APP_ID" \
  --private-key-path "$ANVIL_REVIEW_KEY_PATH" \
  --webhook-secret "$ANVIL_REVIEW_WEBHOOK_SECRET" \
  --cases-dir /var/lib/anvil-review/cases \
  --repos-dir /var/lib/anvil-review/repos \
  --sandbox-backend openshell \
  --openshell-sandbox my-review-sandbox \
  --harness codex \
  --model gpt-5.6-terra \
  --escalation-stage-model gpt-6-astra \
  --public-base-url https://reviews.example.test
```

Interactive PR commands unlocked in `serve` mode:

- Reply directly to any inline finding thread (carrying `<!-- anvil-review:finding=<fingerprint> -->`): triggers a cold anti-sycophancy verification pass at `head_sha`. Findings withdraw **only** with a verified `file:line` unreachability path.
- Comment `@anvil-review` to re-run, or `@anvil-review test-plan` on a passing PR to synthesize a post-`Approve` verification plan.

See [GitHub App Deployment](github-app.md) for Cloudflare Tunnel/Access, secrets, and OpenShell setup templates.

---

## Step 8 — Offline Validation, Benchmarking & Troubleshooting

### 8.1 Re-verify the committed 21-PR baseline offline (zero LLM calls)

```bash
anvil-review validate \
  --manifest benchmarks/corpus.json \
  --eval-receipt benchmarks/v1-ablation-receipt.json \
  --json
```

### 8.2 Compare candidate models against the frozen baseline

```bash
anvil-review compare \
  --manifest benchmarks/corpus.json \
  --baseline-receipt benchmarks/v1-ablation-receipt.json \
  --baseline claude-opus-5-5-medium \
  --candidate name=fast,harness=codex,model=gpt-5.6-terra,effort=medium \
  --out-dir /tmp/anvil-compare \
  --strict \
  --json
```

See [Model Comparison](model-comparison.md) and [Evaluation Guide](evaluation.md) for matrix files and statistical thresholds.

### 8.3 Exit code reference

| Exit code | Meaning | Next action |
| :---: | --- | --- |
| `0` | Review / command completed | Inspect `case.html`, `pr-comment.md`, or stdout JSON |
| `1` | Stage execution, tree mutation, or validation failure | Read error in JSON/stderr; if `host`, restart on clean tree |
| `2` | Invalid flags, missing model pin, untrusted/in-repo guard violation | Fix CLI flags/paths and re-run |
| `3` | `awaiting_host` checkpoint (`--harness host`) | Fulfill every task in `pending_tasks` and resume identically |
| `130` | Interrupted by `SIGINT` / `SIGTERM` | Children/sandboxes cleaned up; restart when ready |
