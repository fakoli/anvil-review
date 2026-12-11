<p align="center">
  <img src="docs/img/logo.svg" alt="Anvil Review logo" width="64" height="64">
</p>

<h1 align="center">Anvil Review</h1>

<p align="center">
  <strong>Adversarial, evidence-verified code review that runs on the coding-agent CLIs you already use.</strong>
</p>

<p align="center">
  <a href="https://github.com/fakoli/anvil-review/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fakoli/anvil-review/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/fakoli/anvil-review/releases"><img alt="Release" src="https://img.shields.io/badge/release-v0.2.4--beta.1%20(Beta)-orange"></a>
  <a href="pyproject.toml"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-blue?logo=python&logoColor=white"></a>
  <a href="pyproject.toml"><img alt="Runtime dependencies: 0" src="https://img.shields.io/badge/runtime%20deps-0-brightgreen"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/fakoli/anvil-review"></a>
</p>

<p align="center">
  <a href="#why-anvil-review">Why</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#measured-results">Results</a> ·
  <a href="#installation">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/getting-started.md">Getting started</a> ·
  <a href="https://fakoli.github.io/anvil-review/">Documentation site</a> ·
  <a href="https://fakoli.github.io/anvil-review/#demo">Watch the narrated PR demo</a> ·
  <a href="https://fakoli.github.io/anvil-review/github-app/#install-the-app-on-a-repository">Set up the GitHub App</a>
</p>

<p align="center">
  <img src="docs/img/hero-banner.png" alt="Anvil Review hero banner" width="760">
</p>

---

**Anvil Review** puts every AI-generated code finding on trial before it reaches a pull request. Independent blind specialists inspect code changes without seeing the PR description, a skeptical judge verifies each claim against live files, and a zero-LLM gate validates every file path and line against git. Only verified findings are reported.

Anvil Review drives installed first-party CLIs (**Claude Code**, **Codex CLI**, **Antigravity CLI**, **Pi**, and **Hermes**) in read-only mode, runs as a self-hosted GitHub App inside disposable **NVIDIA OpenShell** sandboxes, and depends solely on the Python standard library.

## Why Anvil Review

Single-pass review bots tend to fail in four ways:

| Problem | What goes wrong | How Anvil Review responds |
| --- | --- | --- |
| **Noise** | Speculative comments, invented line numbers, and long nit lists slow merges ([research](docs/research-and-references.md)). | Claims pass a skeptical judge and a zero-LLM git gate. Inline comments are capped at 5 `blocker` or `should_fix` findings. |
| **Persuasion** | Reviewers that read PR descriptions can be talked out of catching bugs ([32 of 33 CVE scenarios](docs/research-and-references.md)). | Code specialists and the judge never read the PR title, description, or commit messages. |
| **Untrusted input** | PR files can carry prompt injections or attempt credential exfiltration. | `.anvil-review.toml` loads strictly from `base_sha`. Harnesses run read-only with allowlisted env vars, and `serve` requires OpenShell by default. |
| **Unmeasured quality** | Few reviewers measure precision or compare candidate models reproducibly. | Built-in `eval`, `compare`, `validate`, and `profile` commands ship with a committed [benchmark corpus](docs/evaluation-results.md). |

## How It Works

<p align="center">
  <img src="docs/img/how-it-works.png" alt="Block diagram of the PR Review Pipeline connecting PR Diff through Stage 0 Route and Policy, Stage 1-2 Blind Review, Stage 3 Skeptical Judge, and Stage 4 Zero-LLM Gate" width="840">
</p>

1. **Route (Stage 0).** Computes `merge_base(base, head)...head`, reads `.anvil-review.toml` from `base_sha`, builds a bounded Context Pack, and selects `skip`, `light`, `standard`, or `deep`.
2. **Inspect cold (Stages 1–2).** Parallel specialists examine the diff and read-only repo state with zero PR narrative.
3. **Disprove (Stage 3).** A skeptical judge checks every `file:line` claim against the codebase and emits strict JSON.
4. **Verify (Stage 4).** Without any LLM call, verifies paths, git blobs, line bounds, and hunk anchors, applies suppressions, deduplicates, and tracks `new`, `persisting`, and `resolved` status across pushes.
5. **Publish.** Redacts secrets and writes `case.html`, `case.md`, `pr-comment.md`, and stage reports, or posts Check Runs and bounded PR comments via GitHub App.

| Tier | Selected automatically when | Explorer | Specialists | LLM calls |
| --- | --- | :---: | :---: | :---: |
| `skip` | Empty diff, all paths ignored, or lockfiles only | – | – | 0 |
| `light` | ≤ 150 changed lines and ≤ 3 files | – | 2 | 3 |
| `standard` | Medium-sized diffs | – | 3 | 4 |
| `deep` | ≥ 1000 lines, ≥ 15 files, or high-risk paths | ✓ | 4 | 6 |

Thresholds are configurable in [`.anvil-review.toml`](docs/configuration.md). See [Architecture](docs/architecture.md) for the complete stage diagram and isolation details.

## Measured Results

On **21 public PRs** (15 with known defects and 6 clean controls), the `standard` topology was measured against single-pass review on `claude-opus-5-5` (medium effort), adjudicated cross-vendor by `codex` (`gpt-6-astra`):

| Topology | LLM calls | Precision | Recall | F1 | Clean-PR false positives | p50 latency |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| Single pass | 1 | 100% | 26% | 41% | 0 / 6 | 32 s |
| **Anvil `standard`** | 4 | **96%** | **61%** | **74%** | **0 / 6** | 130 s |

Anvil `standard` more than doubled recall while holding clean-PR false positives at `0 / 6`. Re-verify the frozen receipt offline with zero LLM calls:

```bash
anvil-review validate --manifest benchmarks/corpus.json --eval-receipt benchmarks/v1-ablation-receipt.json
```

See [Evaluation Results](docs/evaluation-results.md) for per-PR methodology and outcomes.

## Installation

**Requirements:** Python **3.12+**, `git`, and at least one installed coding-agent CLI (`claude`, `codex`, `agy`, or `pi`). Optional: `cryptography>=42` (`[github]` extra for GitHub App JWT signing) and [NVIDIA OpenShell](docs/github-app.md#7-nvidia-openshell-sandbox--review-isolation-policy).

Anvil Review is currently in public beta (`v0.2.4-beta.1` / `0.2.4b1`) and is not yet published to PyPI. Install directly from GitHub `main` (or substitute a pinned release tag when cutting production images):

```bash
# Core stdlib-only CLI (0 runtime dependencies)
uv tool install "git+https://github.com/fakoli/anvil-review.git"

# Full CLI including GitHub App RSA JWT signing ([github] extra)
uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git"
```

## Quick Start

**1. Run the interactive setup wizard**

```bash
cd /path/to/your-repo
anvil-review init
```

`anvil-review init` walks you step-by-step through deployment scope, harnesses (`claude`, `codex`, `agy`, `pi`, `hermes`), target docs, ignore globs, PR labels, and dry-run confirmation before writing `.anvil-review.toml` and installing skills/agents. Pass `--yes` for non-interactive setups.

**2. Run a review against `main`**

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --head HEAD \
  --harness claude \
  --model claude-opus-5-5 \
  --effort medium \
  --out ../anvil-case
```

Model selection is always explicit (`--model`, `--harness-model`, or `ANVIL_REVIEW_MODEL`). Use `--head WORKTREE` for uncommitted edits.

**3. Inspect the Case File**

Open `../anvil-case/case.html` in a browser or read `../anvil-case/pr-comment.md`. For step-by-step setup across all five harnesses and `--harness host` mode, see [Getting Started](docs/getting-started.md).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Getting Started](docs/getting-started.md) | Beta install, `anvil-review init` setup, 5-harness activation, host mode, and smoke checks |
| [Architecture](docs/architecture.md) | Block diagram, tier routing, Context Pack, Stage 4 gate, confinement layers, and serving |
| [Configuration](docs/configuration.md) | `.anvil-review.toml` schema, model pinning, and environment variables |
| [CLI Reference](docs/cli.md) | All 10 subcommands, flags, defaults, and exit codes |
| [GitHub App Deployment](docs/github-app.md) | Webhook secrets, Cloudflare Tunnel/Access, and OpenShell sandbox setup |
| [Model Comparison](docs/model-comparison.md) | Multi-model bakeoffs and promotion gates |
| [Evaluation Guide](docs/evaluation.md) | Corpus format, metrics, ablation profiles, and cross-family judging |
| [Evaluation Results](docs/evaluation-results.md) | Measured baseline metrics and per-PR outcomes |
| [System Contracts](docs/contracts.md) | Security, verification, and serving invariants |
| [Python API & Schemas](docs/api-reference.md) | Readable Python API tables and versioned JSON schemas |
| [Research & References](docs/research-and-references.md) | Empirical papers behind the architecture |
| [Roadmap](docs/roadmap.md) | Latency diagnosis and v2 engineering milestones |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for offline test commands, the stdlib-only core rule, and public hygiene standards.

## Security

**Do not open public issues for security vulnerabilities.** Report issues privately through [GitHub Security Advisories](https://github.com/fakoli/anvil-review/security/advisories/new).

## License

[MIT](LICENSE) © Anvil Contributors
