# Anvil Review

Cleanroom, harness-neutral adversarial code-review engine, stateful Case File publisher, and GitHub App webhook foundation for the Anvil family.

`anvil-review` runs a multi-stage read-only review DAG directly through local ToS-compliant coding-agent CLIs — **Claude Code** (`claude`), **Codex CLI** (`codex`), **Antigravity CLI** (`agy`), **Pi** (`pi`), or an offline `mock` harness — with zero Python runtime dependencies outside the standard library.

## Pipeline Overview

1. **Stage 1 — Explorer / Incremental Amendment (`explorer`):**
   - **Round 1** builds a factual dossier directly from the diff and repository (callers, callees, `#[default]` / fallback paths, validation boundaries, config/wire surfaces, docs, and test coverage).
   - **Round 2+** receives the previous round's verified dossier plus the commit delta and emits an **amendment-only** update re-verifying changed citations.
2. **Stage 2 — Four Blind Parallel Specialists:**
   - `value_charter` — scope fit, novelty, maintenance burden vs. benefit.
   - `subtraction` — dead code, redundant wrappers/`Option`s, duplicate lookups, and weak assertions.
   - `contracts_gates` — API/CLI/wire compatibility, doc parity, formatting, and honest test provenance.
   - `code_correctness` — adversarial input tracing (zero divisors, integer casts, malformed payloads, default-variant short-circuits, state ordering).
3. **Stage 3 — Skeptical Verification Judge (`verifier_judge`):**
   - Opens every cited `file:line` in the repository, drops false positives under `## Dropped on verification`, and classifies verified findings into `Blockers`, `Should Fix`, `Subtract / Simplify`, and `Nits`.
4. **Static Case File & PR Comment Publisher:**
   - Persists `case.json` and per-round artifacts, then renders self-contained HTML and Markdown reports (`case.html`, `case.md`, `pr-comment.md`, and `reports/round-NN-<stage>.{html,md}`).

## Quick Start

```bash
# Inspect installed local harnesses
PYTHONPATH=src python3 -m anvil_review harnesses

# Run a review against HEAD compared to origin/main
PYTHONPATH=src python3 -m anvil_review run \
  --repo /path/to/repo \
  --base origin/main \
  --head HEAD \
  --harness claude \
  --out ./case-out

# Re-render HTML/Markdown from an existing Case File
PYTHONPATH=src python3 -m anvil_review render --case-dir ./case-out

# Dry-run GitHub App webhook verification & routing
PYTHONPATH=src python3 -m anvil_review webhook-check --event pull_request --payload event.json
```

See [docs/architecture.md](docs/architecture.md) for the stage DAG, Case File schema, harness confinement flags, and GitHub App deployment model.
