# Anvil Review

Cleanroom, harness-neutral adversarial code-review engine, stateful Case File publisher, and GitHub App review service in the Anvil family.

`anvil-review` executes a tiered, read-only multi-stage review DAG directly through local ToS-compliant coding-agent CLIs — **Claude Code** (`claude`), **Codex CLI** (`codex`), **Antigravity CLI** (`agy`), **Pi** (`pi`), or an offline `mock` harness — optionally confined inside disposable **NVIDIA OpenShell** (`openshell`) sandboxes.

- **Stdlib-only core (`>=3.12`):** Zero third-party Python runtime dependencies (`dependencies = []`) for all local CLI reviews, Case File rendering, webhook routing, SQLite WAL queueing, and corpus evaluation.
- **Optional `[github]` extra:** `cryptography>=42` (`pip install 'anvil-review[github]'`) is used solely for `RS256` GitHub App JWT signing in `github_client.py`.

## How the Tiered Pipeline Works

1. **Stage 0 — Git Context, Trusted-Base Policy & Tier Routing (`auto` | `skip` | `light` | `standard` | `deep`):**
   - Computes the merge-base diff (`git_context.py`) and loads `.anvil-review.toml`, workflow filenames, and bounded `AGENTS.md` / `CONTRIBUTING.md` policy excerpts strictly from `base_sha` (`policy.py`).
   - In `auto` mode, skips empty, all-ignored, or lockfile-only diffs; routes small changes (`<= 150` changed lines and `<= 3` active files) to `light`, high-risk paths (`.github/workflows/`, `.github/actions/`, or auth/crypto/security/secret tokens) or large diffs (`>= 1000` changed lines or `>= 15` active files) to `deep`, and everything else to `standard`.
2. **Stage 1 — Explorer / Incremental Amendment (`explorer`, `standard` and `deep` tiers):**
   - **Round 1** builds a factual dossier directly from the diff and repository (callers, callees, fallback paths, validation boundaries, config/wire surfaces, docs, and tests).
   - **Round 2+** receives the previous completed round's verified dossier plus the `prior_head..head` delta (with `range-diff` fallback after rebases/force-pushes) and emits an amendment-only update.
3. **Stage 2 — Blind Parallel Specialists:**
   - Receive strictly blind diff context without PR title, PR body prose, or commit log rationale:
     - `light`: `correctness_invariants`, `contracts_simplicity`
     - `standard`: `correctness_invariants`, `contracts_hygiene`, `simplicity_scope`
     - `deep`: `value_charter`, `subtraction`, `contracts_hygiene`, `correctness_invariants`
4. **Stage 3 — Skeptical Verification Judge (`verifier_judge`):**
   - Inspects cited `file:line` locations cold in the repository, drops false positives into `dropped_findings`, and emits structured JSON conforming to `JUDGE_VERDICT_SCHEMA`.
5. **Stage 4 — Zero-LLM Deterministic Verification Gate (`verify.py`):**
   - Validates schema fields, normalizes repo-relative paths, verifies blob existence and line bounds at `head_sha` (or `base_sha`/`merge_base_sha` for `LEFT`), marks `inline_eligible` hunks, computes shift-resilient SHA-256 fingerprints, deduplicates findings, applies `.anvil-review.toml` suppressions, tracks cross-round lifecycle (`new`, `persisting`, `resolved`), and caps inline PR comments (`max_inline_comments`, default `5`).
6. **Redacted Case File & GitHub Publisher:**
   - Redacts secrets (`redact.py`) and atomically renders `case.json`, `case.html`, `case.md`, `pr-comment.md`, `assets/style.css`, and per-stage `reports/round-NN-<stage>.{html,md}`.

## Installation

```bash
# Core engine (100% stdlib, Python >= 3.12)
pip install -e .

# With GitHub App RS256 JWT publishing support (cryptography>=42)
pip install -e '.[github]'
```

You can also run directly from a checkout with `PYTHONPATH=src python3 -m anvil_review ...`.

## Quick Start

```bash
# 1. Inspect available local CLI harnesses and confinement modes
PYTHONPATH=src python3 -m anvil_review harnesses --json

# 2. Run a local review against HEAD compared to origin/main
PYTHONPATH=src python3 -m anvil_review run \
  --repo /path/to/repo \
  --base origin/main \
  --head HEAD \
  --harness claude \
  --tier auto \
  --out ./case-out

# 3. Run inside a disposable NVIDIA OpenShell sandbox
PYTHONPATH=src python3 -m anvil_review run \
  --repo /path/to/repo \
  --base origin/main \
  --head HEAD \
  --harness codex \
  --sandbox-backend openshell \
  --out ./case-out

# 4. Re-render static HTML/Markdown from an existing Case File
PYTHONPATH=src python3 -m anvil_review render \
  --case-dir ./case-out \
  --public-base-url https://reviews.example.test

# 5. Dry-run GitHub webhook HMAC-SHA256 verification and event routing
PYTHONPATH=src python3 -m anvil_review webhook-check \
  --event pull_request \
  --payload event.json \
  --secret-env ANVIL_REVIEW_WEBHOOK_SECRET \
  --json

# 6. Validate GitHub App server configuration without binding ports
ANVIL_REVIEW_WEBHOOK_SECRET=replace-me \
PYTHONPATH=src python3 -m anvil_review serve --check-config --json

# 7. Run empirical corpus evaluation or multi-profile stage ablation
PYTHONPATH=src python3 -m anvil_review eval \
  --manifest corpus.json \
  --ablation \
  --harness mock \
  --out eval-receipt.json \
  --markdown-out ablation.md
```

## CLI Subcommands

| Subcommand | Purpose |
| --- | --- |
| `harnesses` | Probe installed local CLI adapters (`claude`, `codex`, `agy`, `pi`, `mock`), versions, schema support, and confinement modes. |
| `run` | Execute a tiered adversarial review round (locally or in OpenShell) and render the Case File bundle. |
| `render` | Re-render `case.html`, `case.md`, `pr-comment.md`, `assets/style.css`, and stage reports from an existing Case File. |
| `webhook-check` | Dry-run GitHub `X-Hub-Signature-256` verification and `pull_request` / `issue_comment` routing against a JSON payload file. |
| `serve` | Run the loopback (`127.0.0.1`) webhook listener, optional split-port static Case File server, SQLite WAL queue coordinator, and GitHub publisher. |
| `eval` | Run corpus precision/recall/FPR evaluation or multi-profile stage-count ablation against a corpus manifest. |

## Documentation

- [Architecture, Policy Schema, Confinement Matrix & Full CLI Reference](docs/architecture.md)
- [GitHub App Deployment, Cloudflare Tunnel & OpenShell Operations](docs/github-app.md)
- [Empirical Evaluation & Stage-Count Ablation Guide](docs/evaluation.md)
