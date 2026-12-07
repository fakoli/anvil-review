# Anvil Review

Cleanroom, harness-neutral adversarial code-review engine, static Case File publisher, model-comparison suite, and GitHub App review service in the Anvil family.

`anvil-review` executes a tiered, read-only multi-stage review DAG directly through local ToS-compliant coding-agent CLIs — **Claude Code** (`claude`), **Codex CLI** (`codex`), **Antigravity CLI** (`agy`), **Pi** (`pi`), or an offline `mock` harness — optionally confined inside disposable **NVIDIA OpenShell** (`openshell`) sandboxes.

- **Stdlib-only core (`>=3.12`):** Zero third-party Python runtime dependencies (`dependencies = []`) for all local CLI reviews, Case File rendering, webhook routing, SQLite WAL queueing, corpus evaluation, multi-model comparison, and deterministic validation.
- **Optional `[github]` extra:** `cryptography>=42` (`pip install 'anvil-review[github]'`) is used solely for `RS256` GitHub App JWT signing in `github_client.py`.

## Two Product Pillars

1. **Pillar 1 — Adversarial Code-Review Engine & Case File Publisher (`run`, `render`, `serve`, `webhook-check`):**
   - Runs a blind, separation-of-duties multi-stage DAG against git diffs, verifies citations cold at Stage 3 and Stage 4, redacts secrets, and renders deterministic HTML/Markdown Case Files or posts GitHub PR Check Runs & living comments.
2. **Pillar 2 — Model Comparison & Deterministic Validation Suite (`eval`, `compare`, `validate`):**
   - Evaluates review quality (`precision_pct`, `recall_pct`, `f1_pct`, `clean_pr_fpr_pct`, `p50`/`p95` latency) against frozen PR corpora with optional independent cross-family adjudication, runs reproducible head-to-head bakeoffs (`compare`) across harnesses/models/efforts on either a single diff or a full corpus, and enforces zero-LLM deterministic acceptance gates (`validate`).

## How the Tiered Pipeline Works

1. **Stage 0 — Git Context, Trusted-Base Policy & Tier Routing (`auto` | `skip` | `light` | `standard` | `deep`):**
   - Computes the merge-base diff (`git_context.py`) and loads `.anvil-review.toml`, workflow filenames, and bounded `AGENTS.md` / `CONTRIBUTING.md` policy excerpts strictly from `base_sha` (`policy.py`).
   - In `auto` mode, skips empty, all-ignored, or lockfile-only diffs; routes small changes (`<= 150` changed lines and `<= 3` active files) to `light`, high-risk paths (`.github/workflows/`, `.github/actions/`, or auth/crypto/security/secret tokens) or large diffs (`>= 1000` changed lines or `>= 15` active files) to `deep`, and everything else to `standard`.
2. **Stage 1 — Explorer / Incremental Amendment (`explorer`, enabled by default in `deep` and Round 2+ deltas):**
   - In `deep` (and whenever `run_explorer=True`), **Round 1** builds a factual dossier directly from the diff and repository (callers, callees, fallback paths, validation boundaries, config/wire surfaces, docs, and tests). **`standard`** and **`light`** default to skipping Stage 1 (`run_explorer=False`) based on empirical v1 ablation results (`P=96%`, `R=61%`, `F1=74%`, `FPR=0%`, `p50=130s`).
   - **Round 2+** receives the previous completed round's state plus the `prior_head..head` delta (with `range-diff` fallback after rebases/force-pushes).
3. **Stage 2 — Blind Parallel Specialists:**
   - Receive strictly blind diff context without PR title, PR body prose, or commit log rationale:
     - `light`: `correctness_invariants`, `contracts_simplicity`
     - `standard`: `correctness_invariants`, `contracts_hygiene`, `simplicity_scope`
     - `deep`: `value_charter`, `subtraction`, `contracts_hygiene`, `correctness_invariants`
4. **Stage 3 — Skeptical Verification Judge (`verifier_judge`):**
   - Inspects cited `file:line` locations cold in the repository, enforces changed-call-site anchoring and strict Clean-PR exclusions, drops false positives into `dropped_findings`, and emits structured JSON conforming to `JUDGE_VERDICT_SCHEMA`.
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
  --model claude-opus-5-5 \
  --effort medium \
  --tier auto \
  --out ./case-out

# 3. Compare two models head-to-head on a single PR diff
PYTHONPATH=src python3 -m anvil_review compare \
  --repo /path/to/repo \
  --base main \
  --head HEAD \
  --candidate name=claude-base,harness=claude,model=claude-opus-5-5,effort=medium \
  --candidate name=pi-local,harness=pi,model=anvil/llm.primary,effort=high,max_workers=1,timeout=900 \
  --baseline claude-base \
  --out-dir ./compare-diff-out \
  --json

# 4. Run a declarative multi-model matrix comparison over a frozen corpus
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --matrix benchmarks/model-matrix.example.toml \
  --out-dir ./compare-corpus-out \
  --strict --json

# 5. Compare a new challenger model directly against the frozen Opus 5.5 baseline receipt
PYTHONPATH=src python3 -m anvil_review compare \
  --manifest benchmarks/corpus.json \
  --baseline-receipt benchmarks/v1-ablation-receipt.json \
  --baseline claude-opus-5-5-medium \
  --candidate name=pi-local,harness=pi,model=anvil/llm.primary,effort=high,max_workers=1,timeout=900 \
  --out-dir ./compare-vs-opus \
  --strict --json

# 6. Run deterministic zero-LLM validation gates
PYTHONPATH=src python3 -m anvil_review validate \
  --manifest benchmarks/corpus.json \
  --eval-receipt benchmarks/v1-ablation-receipt.json \
  --json

# 7. Run inside a disposable NVIDIA OpenShell sandbox
PYTHONPATH=src python3 -m anvil_review run \
  --repo /path/to/repo \
  --base origin/main \
  --head HEAD \
  --harness codex \
  --model gpt-6-astra \
  --sandbox-backend openshell \
  --out ./case-out

# 8. Run empirical corpus evaluation or multi-profile stage ablation
PYTHONPATH=src python3 -m anvil_review eval \
  --manifest benchmarks/corpus.json \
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
| `compare` | Compare multiple pinned model/harness candidates side-by-side on one PR diff or a frozen corpus, emit JSON/Markdown/HTML comparison bundles, and rank winners against quality/latency gates. |
| `validate` | Run zero-LLM deterministic checks on corpus manifests, eval receipts, model comparison receipts, and Case File directories. |

## Documentation

- [Core Architecture, Policy Schema & Confinement](docs/architecture.md)
- [System Contracts & Invariants](docs/contracts.md)
- [Research Foundations & Implementation Attribution](docs/research-and-references.md)
- [Model Comparison & Validation Suite Playbook](docs/model-comparison.md)
- [CLI & Python API Reference](docs/api-reference.md)
- [Empirical Evaluation & Stage-Count Ablation Guide](docs/evaluation.md)
- [Measured v1 Ablation Results](docs/evaluation-results.md)
- [GitHub App Deployment, Cloudflare Tunnel & OpenShell Operations](docs/github-app.md)
